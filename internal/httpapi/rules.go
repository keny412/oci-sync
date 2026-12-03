// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/registry"
	"ocisync/internal/rules"
	"ocisync/internal/schedule"
)

const (
	maxRules   = 500 // per project
	maxPreview = 500 // tags per list
)

// ruleSpec is a rule as stored in its history.
type ruleSpec struct {
	RegistryID      uuid.UUID    `json:"registryId"`
	Repository      string       `json:"repository"`
	RepositoryRegex bool         `json:"repositoryRegex,omitempty"`
	Filter          rules.Filter `json:"filter"`
	Cron            string       `json:"cron"`
	Enabled         bool         `json:"enabled"`
}

func fromFilter(f oas.Filter) rules.Filter {
	var out rules.Filter
	set := func(dst *[]string, src *[]string) {
		if src != nil && len(*src) > 0 {
			*dst = *src
		}
	}
	set(&out.Include, f.Include)
	set(&out.Exclude, f.Exclude)
	set(&out.Architectures, f.Architectures)
	out.Semver = strings.TrimSpace(str(f.Semver))
	if f.LatestN != nil {
		out.LatestN = *f.LatestN
	}
	if f.MaxAgeDays != nil {
		out.MaxAgeDays = *f.MaxAgeDays
	}
	if f.Pins != nil {
		for _, p := range *f.Pins {
			out.Pins = append(out.Pins, rules.Pin{Tag: p.Tag, Digest: p.Digest})
		}
	}
	return out
}

func toFilter(f rules.Filter) oas.Filter {
	var out oas.Filter
	if len(f.Include) > 0 {
		out.Include = &f.Include
	}
	if len(f.Exclude) > 0 {
		out.Exclude = &f.Exclude
	}
	if len(f.Architectures) > 0 {
		out.Architectures = &f.Architectures
	}
	out.Semver = opt(f.Semver)
	if f.LatestN > 0 {
		out.LatestN = &f.LatestN
	}
	if f.MaxAgeDays > 0 {
		out.MaxAgeDays = &f.MaxAgeDays
	}
	if len(f.Pins) > 0 {
		pins := []oas.Pin{}
		for _, p := range f.Pins {
			pins = append(pins, oas.Pin{Tag: p.Tag, Digest: p.Digest})
		}
		out.Pins = &pins
	}
	return out
}

func fromSpec(s oas.RuleSpec) ruleSpec {
	return ruleSpec{RegistryID: s.RegistryId, Repository: strings.TrimSpace(s.Repository),
		RepositoryRegex: s.RepositoryRegex != nil && *s.RepositoryRegex, Filter: fromFilter(s.Filter), Cron: s.Cron, Enabled: s.Enabled}
}

func (r ruleSpec) oas() oas.RuleSpec {
	out := oas.RuleSpec{RegistryId: r.RegistryID, Repository: r.Repository, Filter: toFilter(r.Filter), Cron: r.Cron, Enabled: r.Enabled}
	if r.RepositoryRegex {
		out.RepositoryRegex = &r.RepositoryRegex
	}
	return out
}

func specOf(r gen.Rule) (ruleSpec, error) {
	f, err := rules.Decode(r.Filter)
	return ruleSpec{r.RegistryID, r.Repository, r.RepositoryRegex, f, r.Cron, r.Enabled}, err
}

// usable returns a registry the project may use right now.
func usable(ctx context.Context, q *gen.Queries, project, id uuid.UUID) (gen.Registry, error) {
	reg, err := q.UsableRegistry(ctx, gen.UsableRegistryParams{ProjectID: project, ID: id})
	if db.IsNotFound(err) {
		err = errNotAllowed
	}
	return reg, err
}

func checkRepository(reg gen.Registry, repository string, regex bool) error {
	if regex {
		if _, err := rules.MatchRepositories(repository, nil); err != nil {
			return unprocessable("invalid_repository", err.Error())
		}
		return nil
	}
	if err := registry.ValidRepository(reg.Type, reg.Url, repository); err != nil {
		return unprocessable("invalid_repository", err.Error())
	}
	return nil
}

// selection is a filter evaluated against what is cached, for saving and for
// the preview alike.
type selection struct {
	state, message string
	cachedAt       *time.Time
	refreshing     bool
	repositories   []string
	tagCount       int
	matched        []oas.PreviewTag
	excluded       []oas.PreviewTag
	ignored        []oas.PreviewTag
	allTags        []string
	agePending     bool
}

// lookup reads the tag cache. The preview's also queues refreshes; saving only reads.
type lookup func(repository string) (cachedTags, error)

func cacheOnly(ctx context.Context, q *gen.Queries, id uuid.UUID) lookup {
	return func(repository string) (cachedTags, error) {
		row, err := q.CachedTags(ctx, gen.CachedTagsParams{RegistryID: id, Repository: repository})
		if db.IsNotFound(err) {
			return cachedTags{}, nil
		}
		return cachedTags{row: &row}, err
	}
}

func choose(get lookup, repository string, regex bool, f rules.Filter, now time.Time) (*selection, error) {
	compiled, err := f.Compile()
	if err != nil {
		return nil, unprocessable("invalid_filter", err.Error())
	}
	sel := &selection{state: "ok", repositories: []string{}, matched: []oas.PreviewTag{}, excluded: []oas.PreviewTag{}, ignored: []oas.PreviewTag{}}
	// known records the state of one cached list, and reports whether its tags
	// can be used. A temporary error keeps the last list usable.
	known := func(c cachedTags) bool {
		sel.refreshing = sel.refreshing || c.refreshing
		if c.row == nil {
			sel.state = "uncached"
			return false
		}
		if c.row.Status != "ok" {
			sel.state, sel.message = c.row.Status, c.row.Message
		}
		if c.row.FetchedAt != nil && (sel.cachedAt == nil || c.row.FetchedAt.Before(*sel.cachedAt)) {
			sel.cachedAt = c.row.FetchedAt
		}
		return c.row.FetchedAt != nil
	}

	names := []string{repository}
	if regex {
		c, err := get("")
		if err != nil {
			return nil, err
		}
		if !known(c) {
			return sel, nil
		}
		if names, err = rules.MatchRepositories(repository, c.row.Tags); err != nil {
			return nil, unprocessable("invalid_repository", err.Error())
		}
		sel.repositories = names
	}
	for _, name := range names {
		c, err := get(name)
		if err != nil {
			return nil, err
		}
		if !known(c) {
			continue
		}
		res, err := compiled.Evaluate(c.row.Tags, now, nil)
		if err != nil {
			return nil, err
		}
		sel.tagCount += len(c.row.Tags)
		sel.allTags = append(sel.allTags, c.row.Tags...)
		sel.agePending = sel.agePending || res.AgePending
		for _, m := range res.Matched {
			sel.matched = append(sel.matched, oas.PreviewTag{Repository: name, Tag: m.Tag, Digest: opt(m.Digest)})
		}
		for _, tag := range res.Excluded {
			sel.excluded = append(sel.excluded, oas.PreviewTag{Repository: name, Tag: tag})
		}
		for _, i := range res.Ignored {
			sel.ignored = append(sel.ignored, oas.PreviewTag{Repository: name, Tag: i.Tag, Reason: &i.Reason})
		}
	}
	return sel, nil
}

// validate checks a rule before it is saved, and returns its normalized cron
// and next run.
func (s *server) validate(ctx context.Context, q *gen.Queries, project uuid.UUID, r *ruleSpec) (next *time.Time, err error) {
	reg, err := usable(ctx, q, project, r.RegistryID)
	if err != nil {
		return nil, err
	}
	if err := checkRepository(reg, r.Repository, r.RepositoryRegex); err != nil {
		return nil, err
	}
	if reg.Type == registry.Helm && len(r.Filter.Architectures) > 0 {
		return nil, unprocessable("invalid_filter", "charts have no architecture")
	}
	if reg.Type == registry.Helm && len(r.Filter.Pins) > 0 {
		return nil, unprocessable("invalid_filter", "charts from a classic repository cannot be pinned by digest")
	}
	sched, err := schedule.Parse(r.Cron)
	if err != nil {
		return nil, unprocessable("invalid_schedule", err.Error())
	}
	r.Cron = sched.Expr
	now := time.Now()
	sel, err := choose(cacheOnly(ctx, q, reg.ID), r.Repository, r.RepositoryRegex, r.Filter, now)
	if err != nil {
		return nil, err
	}
	switch {
	case sel.state == "not_found", sel.state == "denied":
		return nil, unprocessable("no_access", sel.message)
	case len(sel.matched) > rules.MaxMatched:
		return nil, unprocessable("too_many", fmt.Sprintf("this rule selects %d tags; the limit is %d", len(sel.matched), rules.MaxMatched))
	case sel.cachedAt != nil && sel.state != "uncached" && len(sel.matched) == 0:
		return nil, unprocessable("no_match", fmt.Sprintf("none of the %d cached tags match", sel.tagCount))
	}
	if r.Enabled {
		t := sched.Next(now)
		next = &t
	}
	return next, nil
}

func toSchedule(expr string) oas.Schedule {
	out := oas.Schedule{Cron: expr, Description: expr, NextRuns: []time.Time{}}
	if s, err := schedule.Parse(expr); err == nil {
		out.Cron, out.Description, out.NextRuns = s.Expr, s.Describe(), s.NextN(time.Now(), 3)
	}
	return out
}

func toRun(r gen.SyncRun) oas.Run {
	return oas.Run{Id: r.ID, RuleVersion: r.RuleVersion, Trigger: oas.RunTrigger(r.Trigger), RequestedBy: opt(r.RequestedBy),
		Status: oas.RunStatus(r.Status), Message: r.Message, TagsSeen: r.TagsSeen, CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt}
}

// ruleCards loads a project's rules with their registry and last run.
func (s *server) ruleCards(ctx context.Context, project uuid.UUID) ([]oas.Rule, error) {
	p, err := s.Store.ProjectByID(ctx, project)
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.ListRules(ctx, project)
	if err != nil {
		return nil, err
	}
	runs, err := s.Store.LastRuns(ctx, project)
	if err != nil {
		return nil, err
	}
	last := map[uuid.UUID]oas.Run{}
	for _, r := range runs {
		last[r.RuleID] = toRun(r)
	}
	out := []oas.Rule{}
	for _, row := range rows {
		spec, err := specOf(row.Rule)
		if err != nil {
			return nil, err
		}
		dest := s.RegistryHost + "/" + p.Slug + "/" + row.Alias + "/…"
		if !spec.RepositoryRegex {
			dest = s.RegistryHost + "/" + registry.Destination(p.Slug, row.Alias, row.Url, spec.Repository)
		}
		rule := oas.Rule{Id: row.Rule.ID, Version: row.Rule.Version, Spec: spec.oas(), RegistryName: row.RegistryName, RegistryAlias: row.Alias,
			RegistryUsable: row.RegistryEnabled && row.RegistryAllowed, Destination: dest, Schedule: toSchedule(spec.Cron), NextRunAt: row.Rule.NextRunAt}
		if run, ok := last[rule.Id]; ok {
			rule.LastRun = &run
		}
		out = append(out, rule)
	}
	return out, nil
}

func (s *server) ruleCard(ctx context.Context, project, id uuid.UUID) (oas.Rule, error) {
	all, err := s.ruleCards(ctx, project)
	if err != nil {
		return oas.Rule{}, err
	}
	for _, r := range all {
		if r.Id == id {
			return r, nil
		}
	}
	return oas.Rule{}, errNotFound
}

func (s *server) ListRules(ctx context.Context, r oas.ListRulesRequestObject) (oas.ListRulesResponseObject, error) {
	out, err := s.ruleCards(ctx, r.ProjectId)
	return oas.ListRules200JSONResponse(out), err
}

func (s *server) GetRule(ctx context.Context, r oas.GetRuleRequestObject) (oas.GetRuleResponseObject, error) {
	out, err := s.ruleCard(ctx, r.ProjectId, r.RuleId)
	return oas.GetRule200JSONResponse(out), err
}

// recheck repeats the permission check under the project lock, so a project
// that just restricted rules to owners cannot be raced.
func recheckEditor(ctx context.Context, p gen.Project) error {
	if caller := principal(ctx); p.OwnersOnlyRules && !caller.Owns(p.ID) {
		return errForbidden
	}
	return nil
}

func (s *server) lockForRules(ctx context.Context, q *gen.Queries, project uuid.UUID) error {
	p, err := lockActive(ctx, q, project)
	if err != nil {
		return err
	}
	return recheckEditor(ctx, p)
}

func addVersion(ctx context.Context, q *gen.Queries, r gen.Rule, spec ruleSpec, from *int32) error {
	raw, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	return q.AddRuleVersion(ctx, gen.AddRuleVersionParams{RuleID: r.ID, Version: r.Version, Spec: raw, Author: audit.MetaFrom(ctx).Actor, RestoredFrom: from})
}

func (s *server) CreateRule(ctx context.Context, r oas.CreateRuleRequestObject) (oas.CreateRuleResponseObject, error) {
	spec := fromSpec(*r.Body)
	var id uuid.UUID
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if err := s.lockForRules(ctx, q, r.ProjectId); err != nil {
			return nil, err
		}
		if n, err := q.CountRules(ctx, r.ProjectId); err != nil {
			return nil, err
		} else if n >= maxRules {
			return nil, apiError{http.StatusConflict, "too_many_rules", fmt.Sprintf("a project has at most %d rules", maxRules)}
		}
		next, err := s.validate(ctx, q, r.ProjectId, &spec)
		if err != nil {
			return nil, err
		}
		filter, err := json.Marshal(spec.Filter)
		if err != nil {
			return nil, err
		}
		row, err := q.CreateRule(ctx, gen.CreateRuleParams{ProjectID: r.ProjectId, RegistryID: spec.RegistryID, Repository: spec.Repository,
			RepositoryRegex: spec.RepositoryRegex, Filter: filter, Cron: spec.Cron, Enabled: spec.Enabled, NextRunAt: next})
		if err != nil {
			return nil, err
		}
		id = row.ID
		return &audit.Entry{Project: &r.ProjectId, Action: "rule.created", Target: spec.Repository, After: spec}, addVersion(ctx, q, row, spec, nil)
	})
	if err != nil {
		return nil, err
	}
	out, err := s.ruleCard(ctx, r.ProjectId, id)
	return oas.CreateRule201JSONResponse(out), err
}

var errStale = apiError{http.StatusConflict, "stale", "someone else changed this rule; reload it and try again"}

// save replaces a rule's spec. expect is the version being edited, or 0 for any.
func (s *server) save(ctx context.Context, project, id uuid.UUID, expect int32, action string, load func(*gen.Queries) (ruleSpec, *int32, error)) error {
	return audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if err := s.lockForRules(ctx, q, project); err != nil {
			return nil, err
		}
		old, err := q.LockProjectRule(ctx, gen.LockProjectRuleParams{ID: id, ProjectID: project})
		if err != nil {
			return nil, err
		}
		if expect != 0 && old.Version != expect {
			return nil, errStale
		}
		before, err := specOf(old)
		if err != nil {
			return nil, err
		}
		after, from, err := load(q)
		if err != nil {
			return nil, err
		}
		next, err := s.validate(ctx, q, project, &after)
		if err != nil {
			return nil, err
		}
		if reflect.DeepEqual(before, after) {
			return nil, nil
		}
		if before.Cron == after.Cron && before.Enabled && after.Enabled {
			next = old.NextRunAt // an edit does not postpone a run that is due
		}
		filter, err := json.Marshal(after.Filter)
		if err != nil {
			return nil, err
		}
		row, err := q.UpdateRule(ctx, gen.UpdateRuleParams{ID: id, RegistryID: after.RegistryID, Repository: after.Repository,
			RepositoryRegex: after.RepositoryRegex, Filter: filter, Cron: after.Cron, Enabled: after.Enabled, NextRunAt: next})
		if err != nil {
			return nil, err
		}
		return &audit.Entry{Project: &project, Action: action, Target: after.Repository, Before: before, After: after}, addVersion(ctx, q, row, after, from)
	})
}

func (s *server) UpdateRule(ctx context.Context, r oas.UpdateRuleRequestObject) (oas.UpdateRuleResponseObject, error) {
	if r.Body.Version < 1 {
		return nil, errStale
	}
	err := s.save(ctx, r.ProjectId, r.RuleId, r.Body.Version, "rule.updated", func(*gen.Queries) (ruleSpec, *int32, error) {
		return fromSpec(r.Body.Spec), nil, nil
	})
	if err != nil {
		return nil, err
	}
	out, err := s.ruleCard(ctx, r.ProjectId, r.RuleId)
	return oas.UpdateRule200JSONResponse(out), err
}

func (s *server) RestoreRule(ctx context.Context, r oas.RestoreRuleRequestObject) (oas.RestoreRuleResponseObject, error) {
	err := s.save(ctx, r.ProjectId, r.RuleId, 0, "rule.restored", func(q *gen.Queries) (ruleSpec, *int32, error) {
		var spec ruleSpec
		v, err := q.RuleVersion(ctx, gen.RuleVersionParams{RuleID: r.RuleId, Version: r.Version})
		if err == nil {
			err = json.Unmarshal(v.Spec, &spec)
		}
		return spec, &v.Version, err
	})
	if err != nil {
		return nil, err
	}
	out, err := s.ruleCard(ctx, r.ProjectId, r.RuleId)
	return oas.RestoreRule200JSONResponse(out), err
}

func (s *server) DeleteRule(ctx context.Context, r oas.DeleteRuleRequestObject) (oas.DeleteRuleResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if err := s.lockForRules(ctx, q, r.ProjectId); err != nil {
			return nil, err
		}
		old, err := q.LockProjectRule(ctx, gen.LockProjectRuleParams{ID: r.RuleId, ProjectID: r.ProjectId})
		if err != nil {
			return nil, err
		}
		before, err := specOf(old)
		if err != nil {
			return nil, err
		}
		return &audit.Entry{Project: &r.ProjectId, Action: "rule.deleted", Target: old.Repository, Before: before}, q.DeleteRule(ctx, r.RuleId)
	})
	if err != nil {
		return nil, err
	}
	return oas.DeleteRule204Response{}, nil
}

func (s *server) ListRuleVersions(ctx context.Context, r oas.ListRuleVersionsRequestObject) (oas.ListRuleVersionsResponseObject, error) {
	if _, err := s.Store.ProjectRule(ctx, gen.ProjectRuleParams{ID: r.RuleId, ProjectID: r.ProjectId}); err != nil {
		return nil, err
	}
	rows, err := s.Store.RuleVersions(ctx, r.RuleId)
	if err != nil {
		return nil, err
	}
	out := oas.ListRuleVersions200JSONResponse{}
	for _, v := range rows {
		var spec ruleSpec
		if err := json.Unmarshal(v.Spec, &spec); err != nil {
			return nil, err
		}
		out = append(out, oas.RuleVersion{Version: v.Version, Spec: spec.oas(), Author: v.Author, CreatedAt: v.CreatedAt, RestoredFrom: v.RestoredFrom})
	}
	return out, nil
}

func (s *server) RunRule(ctx context.Context, r oas.RunRuleRequestObject) (oas.RunRuleResponseObject, error) {
	var id uuid.UUID
	err := audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		if err := s.lockForRules(ctx, q, r.ProjectId); err != nil {
			return nil, err
		}
		rule, err := q.LockProjectRule(ctx, gen.LockProjectRuleParams{ID: r.RuleId, ProjectID: r.ProjectId})
		if err != nil {
			return nil, err
		}
		if !rule.Enabled {
			return nil, apiError{http.StatusConflict, "disabled", "this rule is disabled"}
		}
		if _, err := usable(ctx, q, r.ProjectId, rule.RegistryID); err != nil {
			return nil, err
		}
		id, err = jobs.Enqueue(ctx, s.Jobs, tx, q, rule, "manual", principal(ctx).Username)
		if errors.Is(err, jobs.ErrAlreadyRunning) {
			return nil, apiError{http.StatusConflict, "running", err.Error()}
		}
		return &audit.Entry{Project: &r.ProjectId, Action: "rule.run", Target: rule.Repository}, err
	})
	if err != nil {
		return nil, err
	}
	return oas.RunRule202JSONResponse{RunId: id}, nil
}

func (s *server) ListRuleRuns(ctx context.Context, r oas.ListRuleRunsRequestObject) (oas.ListRuleRunsResponseObject, error) {
	if _, err := s.Store.ProjectRule(ctx, gen.ProjectRuleParams{ID: r.RuleId, ProjectID: r.ProjectId}); err != nil {
		return nil, err
	}
	rows, err := s.Store.ListRuns(ctx, gen.ListRunsParams{RuleID: r.RuleId, Limit: 50})
	if err != nil {
		return nil, err
	}
	out := oas.ListRuleRuns200JSONResponse{}
	for _, row := range rows {
		run := toRun(gen.SyncRun{ID: row.ID, RuleID: row.RuleID, RuleVersion: row.RuleVersion, Trigger: row.Trigger, RequestedBy: row.RequestedBy,
			Status: row.Status, Message: row.Message, TagsSeen: row.TagsSeen, CreatedAt: row.CreatedAt, StartedAt: row.StartedAt, FinishedAt: row.FinishedAt})
		run.Items = &row.Items
		out = append(out, run)
	}
	return out, nil
}

func (s *server) GetRuleRun(ctx context.Context, r oas.GetRuleRunRequestObject) (oas.GetRuleRunResponseObject, error) {
	run, err := s.Store.RuleRun(ctx, gen.RuleRunParams{ID: r.RunId, ID_2: r.RuleId, ProjectID: r.ProjectId})
	if err != nil {
		return nil, err
	}
	items, err := s.Store.RunItems(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	out := oas.GetRuleRun200JSONResponse{Run: toRun(run), Items: []oas.RunItem{}}
	n := int64(len(items))
	out.Run.Items = &n
	for _, i := range items {
		out.Items = append(out.Items, oas.RunItem{Repository: i.Repository, Tag: i.Tag, Digest: i.Digest,
			Status: oas.ItemStatus(i.Status), Message: i.Message, Blocking: i.Blocking})
	}
	return out, nil
}

// --- editor helpers

func (s *server) PreviewRule(ctx context.Context, r oas.PreviewRuleRequestObject) (oas.PreviewRuleResponseObject, error) {
	reg, err := usable(ctx, s.Store.Queries, r.ProjectId, r.Body.RegistryId)
	if err != nil {
		return nil, err
	}
	conn, err := registry.Decode(reg.Connection)
	if err != nil {
		return nil, err
	}
	repository, regex := strings.TrimSpace(r.Body.Repository), r.Body.RepositoryRegex != nil && *r.Body.RepositoryRegex
	if err := checkRepository(reg, repository, regex); err != nil {
		return nil, err
	}
	sel, err := choose(func(name string) (cachedTags, error) { return s.tags(ctx, reg.ID, name, false) },
		repository, regex, fromFilter(r.Body.Filter), time.Now())
	if err != nil {
		return nil, err
	}
	out := oas.PreviewRule200JSONResponse{Target: conn.URL + "/" + repository, Auth: oas.RegistryAuth(conn.Auth), State: oas.PreviewState(sel.state),
		Message: sel.message, Refreshing: sel.refreshing, CachedAt: sel.cachedAt, TagCount: sel.tagCount,
		MatchedCount: len(sel.matched), ExcludedCount: len(sel.excluded), IgnoredCount: len(sel.ignored),
		Matched: first(sel.matched), Excluded: first(sel.excluded), Ignored: first(sel.ignored),
		Repositories: sel.repositories, Suggestions: []oas.Suggestion{}, AgePending: sel.agePending}
	for _, g := range rules.Suggest(sel.allTags, 5) {
		out.Suggestions = append(out.Suggestions, oas.Suggestion{Pattern: g.Pattern, Count: g.Count, Example: g.Example})
	}
	return out, nil
}

func first(l []oas.PreviewTag) []oas.PreviewTag { return l[:min(len(l), maxPreview)] }

func (s *server) ProposeSchedule(ctx context.Context, r oas.ProposeScheduleRequestObject) (oas.ProposeScheduleResponseObject, error) {
	reg, err := usable(ctx, s.Store.Queries, r.ProjectId, r.Params.RegistryId)
	if err != nil {
		return nil, err
	}
	p, err := s.Store.ProjectByID(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	platform, err := s.Store.PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	preset, roll := schedule.Daily, 0
	if r.Params.Preset != nil {
		preset = string(*r.Params.Preset)
	}
	if r.Params.Roll != nil {
		roll = *r.Params.Roll
	}
	sched, err := schedule.Propose(preset, reg.Url, strings.TrimSpace(r.Params.Repository), roll, schedule.Effective(platformWindow(platform), projectWindow(p)))
	if err != nil {
		return nil, err
	}
	return oas.ProposeSchedule200JSONResponse(toSchedule(sched.Expr)), nil
}

func (s *server) DescribeSchedule(_ context.Context, r oas.DescribeScheduleRequestObject) (oas.DescribeScheduleResponseObject, error) {
	sched, err := schedule.Parse(r.Params.Cron)
	if err != nil {
		return nil, unprocessable("invalid_schedule", err.Error())
	}
	return oas.DescribeSchedule200JSONResponse(toSchedule(sched.Expr)), nil
}

func (s *server) GetPullWindow(ctx context.Context, _ oas.GetPullWindowRequestObject) (oas.GetPullWindowResponseObject, error) {
	p, err := s.Store.PlatformSettings(ctx)
	return oas.GetPullWindow200JSONResponse(toWindow(platformWindow(p))), err
}

func (s *server) SetPullWindow(ctx context.Context, r oas.SetPullWindowRequestObject) (oas.SetPullWindowResponseObject, error) {
	w, err := schedule.ParseWindow(r.Body.Start, r.Body.End)
	if err != nil {
		return nil, unprocessable("invalid_window", err.Error())
	}
	err = audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		old, err := q.LockPlatformSettings(ctx)
		if err != nil || platformWindow(old) == w {
			return nil, err
		}
		return &audit.Entry{Action: "pull_window.set", Target: "platform", Before: toWindow(platformWindow(old)), After: toWindow(w)},
			q.SetPullWindow(ctx, gen.SetPullWindowParams{WindowStart: int32(w.Start), WindowEnd: int32(w.End)})
	})
	if err != nil {
		return nil, err
	}
	return oas.SetPullWindow200JSONResponse(toWindow(w)), nil
}
