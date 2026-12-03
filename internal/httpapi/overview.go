// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/authz"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/pipeline"
	"ocisync/internal/registry"
	"ocisync/internal/risk"
	"ocisync/internal/scan"
)

// --- dashboard

func (s *server) GetDashboard(ctx context.Context, r oas.GetDashboardRequestObject) (oas.GetDashboardResponseObject, error) {
	q, now := s.Store.Queries, time.Now()
	out := oas.GetDashboard200JSONResponse{Recent: []oas.RecentRun{}, Upcoming: []oas.UpcomingRun{}, Feeds: []oas.FeedAge{}, Expiring: []oas.RiskEntry{}, Trend: []oas.TrendDay{}}
	var err error
	if out.InRegistry, err = q.CountPushedTags(ctx, r.ProjectId); err != nil {
		return nil, err
	}
	states, err := q.TagStates(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	for _, st := range states {
		switch st.Status {
		case "blocked":
			out.Blocked = st.Count
		case "incomplete":
			out.Incomplete = st.Count
		case "untrusted":
			out.Untrusted = st.Count
		case "failed":
			out.Failed = st.Count
		}
	}
	seen, _, err := risk.Current(ctx, q, r.ProjectId, "")
	if err != nil {
		return nil, err
	}
	kev := map[string]bool{}
	for _, f := range seen {
		// Critical is the exception, High everything else that blocks.
		if f.Finding.Severity == scan.Critical {
			out.Critical++
		} else {
			out.High++
		}
		if f.Finding.KEV {
			kev[f.Finding.Vuln] = true
		}
	}
	out.Kev = len(kev)
	pol, err := pipeline.Policy(ctx, q, r.ProjectId)
	if err != nil {
		return nil, err
	}
	rows, err := s.rows(ctx, q, r.ProjectId)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		e := s.toEntry(row, pol, now)
		switch e.Status {
		case risk.Pending, risk.PendingSecond:
			out.PendingValidations++
		case risk.Validated:
			if row.RiskEntry.ExpiresOn.Before(risk.Day(now).AddDate(0, 0, 31)) {
				out.Expiring = append(out.Expiring, e)
			}
		}
	}
	slices.SortStableFunc(out.Expiring, func(a, b oas.RiskEntry) int {
		return a.Assessment.ExpiresOn.Compare(b.Assessment.ExpiresOn.Time)
	})
	recent, err := q.RecentRuns(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	for _, x := range recent {
		out.Recent = append(out.Recent, oas.RecentRun{Id: x.ID, RuleId: x.RuleID, Registry: x.Alias, Repository: x.Repository, Trigger: oas.RecentRunTrigger(x.Trigger),
			Status: oas.RecentRunStatus(x.Status), CreatedAt: x.CreatedAt, FinishedAt: x.FinishedAt, Items: x.Items, Pushed: x.Pushed, Blocked: x.Blocked})
	}
	next, err := q.UpcomingRules(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	for _, x := range next {
		out.Upcoming = append(out.Upcoming, oas.UpcomingRun{RuleId: x.ID, Registry: x.Alias, Repository: x.Repository, At: *x.NextRunAt})
	}
	feeds, err := q.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range feeds {
		out.Feeds = append(out.Feeds, oas.FeedAge{Name: f.Name, Enabled: f.Enabled, UpdatedAt: f.UpdatedAt, Stale: stale(f)})
	}
	trend, err := q.FindingTrend(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	for _, d := range trend {
		out.Trend = append(out.Trend, oas.TrendDay{Day: date(d.Day), Images: d.Images, Critical: d.Critical, High: d.High})
	}
	return out, nil
}

func stale(f gen.VulnFeed) bool {
	return f.UpdatedAt == nil || time.Since(*f.UpdatedAt) > time.Duration(f.MaxAgeHours)*time.Hour
}

func (s *server) GetPipeline(ctx context.Context, r oas.GetPipelineRequestObject) (oas.GetPipelineResponseObject, error) {
	set, err := s.Store.CacheSettings(ctx)
	if err != nil {
		return nil, err
	}
	pol, err := pipeline.Policy(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	platform, err := s.Store.PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	_, err = s.Store.ActiveSigningKey(ctx)
	if err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	return oas.GetPipeline200JSONResponse{Cache: oas.CacheSettings{QuotaGb: set.CacheQuotaGb, RetentionDays: set.CacheRetentionDays},
		Policy: toPolicy(pol), Signing: err == nil, SignImages: platform.SignImages}, nil
}

// --- search

var vulnRE = regexp.MustCompile(`^(?i)(CVE-\d{4}-\d{4,}|GHSA(-[a-z0-9]{4}){3}|[A-Z]{2,12}-[A-Za-z0-9:-]{3,40})$`)

// Search looks only at projects the caller can open. Platform objects are for
// administrators.
func (s *server) Search(ctx context.Context, r oas.SearchRequestObject) (oas.SearchResponseObject, error) {
	p, q := principal(ctx), strings.ToLower(strings.TrimSpace(r.Params.Q))
	out := oas.Search200JSONResponse{}
	if len(q) < 2 {
		return out, nil
	}
	projects, err := s.visible(ctx, p)
	if err != nil {
		return nil, err
	}
	ids := []uuid.UUID{}
	for _, x := range projects {
		ids = append(ids, x.ID)
		if strings.Contains(strings.ToLower(x.Slug+" "+x.DisplayName), q) && len(out) < 8 {
			out = append(out, oas.SearchResult{Kind: "project", Id: x.ID, ProjectId: &x.ID, Title: x.DisplayName, Detail: x.Slug})
		}
	}
	rules, err := s.Store.SearchRules(ctx, gen.SearchRulesParams{Projects: ids, Q: q})
	if err != nil {
		return nil, err
	}
	for _, x := range rules {
		out = append(out, oas.SearchResult{Kind: "rule", Id: x.ID, ProjectId: &x.ProjectID, Title: x.Alias + "/" + x.Repository, Detail: "sync rule in " + x.Slug})
	}
	images, err := s.Store.SearchImages(ctx, gen.SearchImagesParams{Projects: ids, Q: q})
	if err != nil {
		return nil, err
	}
	for _, x := range images {
		out = append(out, oas.SearchResult{Kind: "image", Id: x.ID, ProjectId: &x.ProjectID, Title: x.Alias + "/" + x.Repository + ":" + x.Tag, Detail: x.Status + " in " + x.Slug})
	}
	if id := strings.TrimSpace(r.Params.Q); vulnRE.MatchString(id) {
		if l := strings.ToLower(id); strings.HasPrefix(l, "cve-") {
			id = strings.ToUpper(id)
		} else if strings.HasPrefix(l, "ghsa-") {
			id = "GHSA" + l[4:]
		}
		found, err := s.Store.SearchFindings(ctx, gen.SearchFindingsParams{Projects: ids, Vuln: id})
		if err != nil {
			return nil, err
		}
		for _, x := range found {
			out = append(out, oas.SearchResult{Kind: "finding", Id: x.ID, ProjectId: &x.ProjectID, Title: x.Alias + "/" + x.Repository, Detail: id + " on " + x.Platform + " in " + x.Slug})
		}
	}
	risks, err := s.Store.SearchRisks(ctx, gen.SearchRisksParams{Projects: ids, Q: q})
	if err != nil {
		return nil, err
	}
	for _, x := range risks {
		out = append(out, oas.SearchResult{Kind: "risk", Id: x.ID, ProjectId: &x.ProjectID, Title: x.Vuln + " in " + x.Package, Detail: strings.ReplaceAll(x.State, "_", " ") + ", " + x.Registry + "/" + x.Repository + " in " + x.Slug})
	}
	if p.Admin {
		regs, err := s.Store.ListRegistries(ctx)
		if err != nil {
			return nil, err
		}
		n := 0
		for _, x := range regs {
			if n < 8 && strings.Contains(strings.ToLower(x.Name+" "+x.Alias+" "+x.Url), q) {
				n++
				out = append(out, oas.SearchResult{Kind: "registry", Id: x.ID, Title: x.Name, Detail: x.Url})
			}
		}
	}
	return out, nil
}

// visible lists the projects whose content the caller may see.
func (s *server) visible(ctx context.Context, p *authz.Principal) ([]gen.Project, error) {
	if p.ViewsAll() {
		return s.Store.ListAllProjects(ctx)
	}
	ids := []uuid.UUID{}
	for id := range p.Roles {
		ids = append(ids, id)
	}
	for id := range p.RiskManager {
		if _, member := p.Roles[id]; !member && p.RiskManager[id] {
			ids = append(ids, id)
		}
	}
	return s.Store.ListProjectsByIDs(ctx, ids)
}

// --- firewall allowlist

type fwKey struct {
	host  string
	port  int
	route string
}

// allowlist merges everything the builder connects to. A host that was seen
// counts for more than one that is only configured.
func (s *server) allowlist(ctx context.Context) (oas.Firewall, error) {
	out := oas.Firewall{Entries: []oas.FirewallEntry{}, Notes: []string{}}
	ends, err := s.Store.ListEndpoints(ctx)
	if err != nil {
		return out, err
	}
	feeds, err := s.Store.ListFeeds(ctx)
	if err != nil {
		return out, err
	}
	on := map[string]bool{}
	for _, f := range feeds {
		on[f.Name] = f.Enabled
	}
	rank := map[oas.FirewallEntryBasis]int{"documented": 0, "configured": 1, "observed": 2}
	all := map[fwKey]*oas.FirewallEntry{}
	add := func(host, route, purpose string, basis oas.FirewallEntryBasis) {
		k := fwKey{strings.ToLower(host), 443, route}
		if h, p, err := net.SplitHostPort(host); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				k.host, k.port = strings.ToLower(h), n
			}
		}
		e := all[k]
		if e == nil {
			e = &oas.FirewallEntry{Host: k.host, Port: k.port, Route: oas.FirewallEntryRoute(route), Basis: basis}
			all[k] = e
		}
		if rank[basis] > rank[e.Basis] {
			e.Basis = basis
		}
		if !slices.Contains(e.Purposes, purpose) {
			e.Purposes = append(e.Purposes, purpose)
		}
	}
	proxy := ""
	for _, e := range ends {
		if e.Purpose == "proxy" {
			proxy = e.Host
		}
	}
	route := func(proxied bool) string {
		if proxied {
			return "proxy"
		}
		return "direct"
	}
	for _, e := range ends {
		if e.Purpose == "feed" && !on[e.Name] {
			continue
		}
		basis := oas.FirewallEntryBasis("configured")
		if e.Seen {
			basis = "observed"
		}
		what := map[string]string{"proxy": "Platform proxy", "feed": "Database: " + e.Name, "maven": "Maven", "signing": "Signing: " + e.Name, "internal": "Internal registry"}[e.Purpose]
		add(e.Host, route(e.Proxied), what, basis)
	}
	if len(ends) == 0 {
		out.Notes = append(out.Notes, "The builder has not started yet, so databases, Maven and key services are missing.")
	}
	regs, err := s.Store.FirewallRegistries(ctx)
	if err != nil {
		return out, err
	}
	for _, r := range regs {
		conn, err := registry.Decode(r.Registry.Connection)
		if err != nil {
			return out, err
		}
		via, what := route(!conn.Direct), "Registry: "+r.Registry.Name
		if !conn.Direct && proxy == "" {
			out.Notes = append(out.Notes, r.Registry.Name+" is reached through the platform proxy, but the builder has none.")
		}
		add(conn.Host(), via, what, "configured")
		for _, h := range conn.Extra() {
			add(h, via, what, "documented")
		}
		hosts, err := s.Store.RegistryHosts(ctx, r.Registry.ID)
		if err != nil {
			return out, err
		}
		for _, h := range hosts {
			add(h, via, what, "observed")
		}
		if !r.Pulled {
			out.Notes = append(out.Notes, "Nothing was pulled from "+r.Registry.Name+" yet. The hosts that serve its files become known with the first pull.")
		}
	}
	keys, err := s.Store.ListSigningKeys(ctx)
	if err != nil {
		return out, err
	}
	for _, k := range keys {
		switch k.SigningKey.Source {
		case "awskms":
			if p := strings.Split(k.SigningKey.Ref, ":"); len(p) > 3 {
				for _, svc := range []string{"kms", "sts"} {
					add(svc+"."+p[3]+map[bool]string{true: ".amazonaws.com.cn", false: ".amazonaws.com"}[p[1] == "aws-cn"], route(proxy != ""), "Signing: AWS KMS", "documented")
				}
			}
		case "azurekv":
			if h, _, ok := strings.Cut(strings.TrimPrefix(k.SigningKey.Ref, "https://"), "/"); ok {
				add(h, route(proxy != ""), "Signing: Azure Key Vault", "configured")
			}
		}
	}
	for _, e := range all {
		slices.Sort(e.Purposes)
		out.Entries = append(out.Entries, *e)
	}
	slices.SortFunc(out.Entries, func(a, b oas.FirewallEntry) int {
		if c := strings.Compare(string(b.Route), string(a.Route)); c != 0 {
			return c // through the proxy first
		}
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return a.Port - b.Port
	})
	return out, nil
}

func (s *server) GetFirewall(ctx context.Context, _ oas.GetFirewallRequestObject) (oas.GetFirewallResponseObject, error) {
	out, err := s.allowlist(ctx)
	return oas.GetFirewall200JSONResponse(out), err
}

func (s *server) ExportFirewall(ctx context.Context, _ oas.ExportFirewallRequestObject) (oas.ExportFirewallResponseObject, error) {
	list, err := s.allowlist(ctx)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"source", "host", "port", "protocol", "route", "purpose", "basis"})
	for _, e := range list.Entries {
		_ = w.Write([]string{"builder", csvSafe(e.Host), strconv.Itoa(e.Port), "tcp", string(e.Route), csvSafe(strings.Join(e.Purposes, "; ")), string(e.Basis)})
	}
	for _, n := range list.Notes {
		_ = w.Write([]string{"note", "", "", "", "", csvSafe(n), ""})
	}
	w.Flush()
	return oas.ExportFirewall200TextcsvResponse{Body: &b, ContentLength: int64(b.Len())}, w.Error()
}
