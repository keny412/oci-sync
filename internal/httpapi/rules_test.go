// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
)

// hub is an upstream with several repositories, per-tag digests and build dates.
type hub struct {
	*httptest.Server
	mu      sync.Mutex
	repos   map[string]map[string]time.Time
	catalog bool
	broken  bool
	gets    atomic.Int32 // manifest GETs: what registries count as pulls
	heads   atomic.Int32
}

func newHub(t *testing.T) *hub {
	day := func(n int) time.Time { return time.Now().UTC().AddDate(0, 0, -n).Truncate(time.Second) }
	h := &hub{catalog: true, repos: map[string]map[string]time.Time{
		"library/nginx":     {"1.24.0": day(90), "1.25.1": day(40), "1.25.2": day(3), "1.25.2-alpine": day(3), "latest": day(3)},
		"team-a/api":        {"1.0.0": day(1)},
		"team-a/web":        {"1.0.0": day(1), "2.0.0": day(1)},
		"other/team-a/evil": {"1.0.0": day(1)},
	}}
	h.Server = httptest.NewTLSServer(http.HandlerFunc(h.serve))
	t.Cleanup(h.Close)
	return h
}

func dig(s string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s))) }

func hubConfig(created time.Time, tag string) string {
	return fmt.Sprintf(`{"created":%q,"author":%q,"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`, created.Format(time.RFC3339), tag)
}

func hubManifest(created time.Time, tag string) string {
	c := hubConfig(created, tag)
	return fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`, dig(c), len(c))
}

func (h *hub) digest(repo, tag string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return dig(hubManifest(h.repos[repo][tag], tag))
}

func (h *hub) set(fn func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fn()
}

func (h *hub) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/v2/")
	if h.broken && p != "" {
		w.WriteHeader(500)
		return
	}
	switch {
	case p == "":
	case p == "_catalog" && h.catalog:
		names := []string{}
		for n := range h.repos {
			names = append(names, n)
		}
		slices.Sort(names)
		_ = json.NewEncoder(w).Encode(map[string]any{"repositories": names})
	case strings.HasSuffix(p, "/tags/list"):
		repo, ok := h.repos[strings.TrimSuffix(p, "/tags/list")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		tags := []string{}
		for tag := range repo {
			tags = append(tags, tag)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "x", "tags": tags})
	default:
		for repo, tags := range h.repos {
			for tag, created := range tags {
				m, c := hubManifest(created, tag), hubConfig(created, tag)
				switch p {
				case repo + "/manifests/" + tag, repo + "/manifests/" + dig(m):
					w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
					w.Header().Set("Docker-Content-Digest", dig(m))
					if r.Method == http.MethodHead {
						h.heads.Add(1)
						return
					}
					h.gets.Add(1)
					_, _ = w.Write([]byte(m))
					return
				case repo + "/blobs/" + dig(c):
					_, _ = w.Write([]byte(c))
					return
				}
			}
		}
		w.WriteHeader(404)
	}
}

// rig is a project with an owner, a developer, a reader and one allowed registry.
type rig struct {
	*env
	hub                   *hub
	bg, olivia, dave, rob string
	project, other        string
	reg                   oas.Registry
}

func newRig(t *testing.T) *rig {
	e := newEnv(t)
	e.builder()
	r := &rig{env: e, hub: newHub(t), bg: e.login("breakglass")}
	r.project, r.other = e.project(r.bg, "mine", "olivia"), e.project(r.bg, "other", "oscar")
	r.olivia = e.login("olivia")
	e.must(204, r.olivia, "PUT", "/projects/"+r.project+"/members/dave", oas.MemberRoleRequest{Role: "developer"})
	e.must(204, r.olivia, "PUT", "/projects/"+r.project+"/members/rob", oas.MemberRoleRequest{Role: "read_only"})
	r.dave, r.rob = e.login("dave"), e.login("rob")
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.hub.Certificate().Raw}))
	test := e.test(r.bg, oas.RegistryTestRequest{Connection: oas.RegistryConnection{Type: "oci", Url: strings.TrimPrefix(r.hub.URL, "https://"), Auth: "anonymous", Direct: true, Ca: &ca}})
	req := create(test.Id, "hub")
	req.RateLimitPerHour = 0
	r.reg = decode[oas.Registry](t, e.must(201, r.bg, "POST", "/platform/registries", req))
	e.must(204, r.olivia, "PUT", "/projects/"+r.project+"/settings/registries/"+r.reg.Id.String(), nil)
	return r
}

func (r *rig) rules() string { return "/projects/" + r.project + "/rules" }

func (r *rig) spec(repo string, f oas.Filter) oas.RuleSpec {
	return oas.RuleSpec{RegistryId: r.reg.Id, Repository: repo, Filter: f, Cron: "17 2 * * *", Enabled: true}
}

func (r *rig) create(s oas.RuleSpec) oas.Rule {
	r.t.Helper()
	return decode[oas.Rule](r.t, r.must(201, r.dave, "POST", r.rules(), s))
}

func (r *rig) preview(repo string, f oas.Filter, regex bool) oas.Preview {
	r.t.Helper()
	return eventually(r.t, "the preview", func() (oas.Preview, bool) {
		v := decode[oas.Preview](r.t, r.must(200, r.dave, "POST", r.rules()+"/preview",
			oas.PreviewRequest{RegistryId: r.reg.Id, Repository: repo, Filter: f, RepositoryRegex: &regex}))
		return v, !v.Refreshing
	})
}

// settled waits until no job of the kind is active, since River marks jobs
// complete in batches.
func (e *env) settled(kind string) {
	e.t.Helper()
	eventually(e.t, kind+" to settle", func() (int, bool) {
		var n int
		err := e.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM river_job WHERE kind = $1 AND state IN ('available','running','retryable','scheduled','pending')", kind).Scan(&n)
		return n, err == nil && n == 0
	})
}

func (r *rig) run(rule oas.Rule) oas.RunDetail {
	r.t.Helper()
	r.settled("sync_rule")
	path := r.rules() + "/" + rule.Id.String()
	id := decode[oas.RunRef](r.t, r.must(202, r.dave, "POST", path+"/run", nil)).RunId
	return r.finished(path, id)
}

func (r *rig) finished(path string, id uuid.UUID) oas.RunDetail {
	r.t.Helper()
	return eventually(r.t, "the run", func() (oas.RunDetail, bool) {
		v := decode[oas.RunDetail](r.t, r.must(200, r.rob, "GET", path+"/runs/"+id.String(), nil))
		return v, v.Run.Status == "resolved" || v.Run.Status == "failed"
	})
}

func tagsOf(items []oas.RunItem) []string {
	out := []string{}
	for _, i := range items {
		out = append(out, i.Repository+":"+i.Tag)
	}
	return out
}

func TestRuleLifecycle(t *testing.T) {
	r := newRig(t)
	stable := oas.Filter{Include: &[]string{`^\d+\.\d+\.\d+$`}, LatestN: ptr(2)}
	p := r.preview("library/nginx", stable, false)
	if p.State != "ok" || p.TagCount != 5 || p.MatchedCount != 2 || p.IgnoredCount != 3 || p.Matched[0].Tag != "1.25.2" || p.CachedAt == nil ||
		p.Auth != "anonymous" || p.Target != r.reg.Connection.Url+"/library/nginx" || len(p.Suggestions) == 0 || p.Suggestions[0].Pattern != `^\d+\.\d+\.\d+$` {
		t.Fatalf("%+v", p)
	}
	rule := r.create(r.spec("library/nginx", stable))
	if rule.Version != 1 || rule.NextRunAt == nil || rule.NextRunAt.UTC().Format("15:04") != "02:17" || rule.Destination != "registry.internal/mine/hub/library/nginx" ||
		!rule.RegistryUsable || rule.Schedule.Description != "Every day at 02:17 UTC" || len(rule.Schedule.NextRuns) != 3 || rule.LastRun != nil {
		t.Errorf("%+v", rule)
	}
	path := r.rules() + "/" + rule.Id.String()

	t.Run("the run does what the preview showed, pinned to digests", func(t *testing.T) {
		d := r.run(rule)
		if d.Run.Status != "resolved" || d.Run.Trigger != "manual" || *d.Run.RequestedBy != "dave" || d.Run.TagsSeen != 5 {
			t.Fatalf("%+v", d.Run)
		}
		if got := tagsOf(d.Items); !slices.Equal(got, []string{"library/nginx:1.25.1", "library/nginx:1.25.2"}) {
			t.Errorf("%v", got)
		}
		for _, i := range d.Items {
			if i.Digest != r.hub.digest("library/nginx", i.Tag) {
				t.Errorf("%s has the wrong digest", i.Tag)
			}
		}
		if n := r.hub.gets.Load(); n != 0 {
			t.Errorf("resolving cost %d pulls", n)
		}
		card := decode[oas.Rule](t, r.must(200, r.rob, "GET", path, nil))
		if card.LastRun == nil || card.LastRun.Id != d.Run.Id {
			t.Errorf("%+v", card.LastRun)
		}
	})

	t.Run("versions and restore", func(t *testing.T) {
		s := rule.Spec
		s.Filter, s.Cron = oas.Filter{Include: &[]string{"alpine$"}}, " 5  4 * * 2 "
		v2 := decode[oas.Rule](t, r.must(200, r.dave, "PUT", path, oas.UpdateRuleRequest{Spec: s, Version: 1}))
		if v2.Version != 2 || v2.Spec.Cron != "5 4 * * 2" || v2.NextRunAt.UTC().Format("15:04") != "04:05" {
			t.Errorf("%+v", v2)
		}
		r.refused(409, "stale", r.olivia, "PUT", path, oas.UpdateRuleRequest{Spec: s, Version: 1})
		r.refused(409, "stale", r.olivia, "PUT", path, oas.UpdateRuleRequest{Spec: s, Version: 0})
		// A save that changes nothing makes no version.
		if same := decode[oas.Rule](t, r.must(200, r.dave, "PUT", path, oas.UpdateRuleRequest{Spec: v2.Spec, Version: 2})); same.Version != 2 {
			t.Errorf("version %d", same.Version)
		}
		v3 := decode[oas.Rule](t, r.must(200, r.olivia, "POST", path+"/versions/1/restore", nil))
		if v3.Version != 3 || *v3.Spec.Filter.LatestN != 2 || v3.Spec.Cron != "17 2 * * *" {
			t.Errorf("%+v", v3)
		}
		vs := decode[[]oas.RuleVersion](t, r.must(200, r.rob, "GET", path+"/versions", nil))
		if len(vs) != 3 || vs[0].RestoredFrom == nil || *vs[0].RestoredFrom != 1 || vs[0].Author != "olivia" || vs[1].Author != "dave" {
			t.Errorf("%+v", vs)
		}
		r.must(404, r.olivia, "POST", path+"/versions/99/restore", nil)
		if _, err := r.store.Pool.Exec(context.Background(), "UPDATE rule_versions SET author = 'x'"); err == nil {
			t.Error("the service role can rewrite history")
		}
	})

	t.Run("a due run is not postponed by an edit", func(t *testing.T) {
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() + interval '1 minute'")
		s := rule.Spec
		s.Filter = oas.Filter{Include: &[]string{"^1"}}
		got := decode[oas.Rule](t, r.must(200, r.dave, "PUT", path, oas.UpdateRuleRequest{Spec: s, Version: 3}))
		if time.Until(*got.NextRunAt) > 2*time.Minute {
			t.Errorf("next run moved to %v", got.NextRunAt)
		}
	})

	t.Run("disabling", func(t *testing.T) {
		s := rule.Spec
		s.Enabled = false
		off := decode[oas.Rule](t, r.must(200, r.dave, "PUT", path, oas.UpdateRuleRequest{Spec: s, Version: 4}))
		if off.NextRunAt != nil {
			t.Errorf("still scheduled for %v", off.NextRunAt)
		}
		r.refused(409, "disabled", r.dave, "POST", path+"/run", nil)
	})

	t.Run("audit", func(t *testing.T) {
		body := r.must(200, r.bg, "GET", "/platform/audit?limit=200&projectId="+r.project, nil).Body.String()
		for _, want := range []string{"rule.created", "rule.updated", "rule.restored", "rule.run", "alpine$"} {
			if !strings.Contains(body, want) {
				t.Errorf("no %s in the audit log", want)
			}
		}
	})

	t.Run("another project cannot see or touch it", func(t *testing.T) {
		oscar := r.login("oscar")
		foreign := "/projects/" + r.other + "/rules/" + rule.Id.String()
		for _, c := range [][2]string{{"GET", ""}, {"DELETE", ""}, {"GET", "/versions"}, {"POST", "/versions/1/restore"}, {"POST", "/run"}, {"GET", "/runs"}, {"GET", "/runs/" + uuid.NewString()}} {
			r.must(404, oscar, c[0], foreign+c[1], nil)
		}
		r.must(404, oscar, "PUT", foreign, oas.UpdateRuleRequest{Spec: rule.Spec, Version: 5})
		runs := decode[[]oas.Run](t, r.must(200, r.rob, "GET", path+"/runs", nil))
		r.must(404, oscar, "GET", foreign+"/runs/"+runs[0].Id.String(), nil)
		// Its registry is not allowed there either.
		for _, c := range []struct {
			method, path string
			body         any
		}{
			{"POST", "", r.spec("library/nginx", oas.Filter{})},
			{"POST", "/preview", oas.PreviewRequest{RegistryId: r.reg.Id, Repository: "library/nginx"}},
		} {
			r.refused(404, "registry_not_allowed", oscar, c.method, "/projects/"+r.other+"/rules"+c.path, c.body)
		}
		r.refused(404, "registry_not_allowed", oscar, "GET", "/projects/"+r.other+"/schedule/proposal?repository=x&registryId="+r.reg.Id.String(), nil)
	})

	t.Run("a registry in use cannot be deleted", func(t *testing.T) {
		r.refused(409, "in_use", r.bg, "DELETE", "/platform/registries/"+r.reg.Id.String(), nil)
		r.must(204, r.dave, "DELETE", path, nil)
		r.must(404, r.dave, "GET", path, nil)
		r.must(204, r.bg, "DELETE", "/platform/registries/"+r.reg.Id.String(), nil)
	})
}

func TestRuleValidation(t *testing.T) {
	r := newRig(t)
	uncached := r.create(r.spec("library/never-fetched", oas.Filter{Include: &[]string{"anything"}})) // allowed: resolved at the first run
	if d := r.run(uncached); d.Run.Status != "failed" || d.Run.Message != "this repository does not exist" {
		t.Errorf("%+v", d.Run)
	}
	r.preview("library/nginx", oas.Filter{}, false)
	with := func(fn func(*oas.RuleSpec)) oas.RuleSpec {
		s := r.spec("library/nginx", oas.Filter{})
		fn(&s)
		return s
	}
	for name, c := range map[string]struct {
		spec oas.RuleSpec
		code string
	}{
		"zero cached tags":   {r.spec("library/nginx", oas.Filter{Include: &[]string{"^9"}}), "no_match"},
		"known missing":      {r.spec("library/never-fetched", oas.Filter{}), "no_access"},
		"bad repository":     {r.spec("../etc", oas.Filter{}), "invalid_repository"},
		"tag in repository":  {r.spec("library/nginx:latest", oas.Filter{}), "invalid_repository"},
		"bad regex":          {r.spec("library/nginx", oas.Filter{Include: &[]string{"("}}), "invalid_filter"},
		"bad semver":         {r.spec("library/nginx", oas.Filter{Semver: ptr("banana")}), "invalid_filter"},
		"bad cron":           {with(func(s *oas.RuleSpec) { s.Cron = "every day" }), "invalid_schedule"},
		"cron with a zone":   {with(func(s *oas.RuleSpec) { s.Cron = "TZ=Asia/Tokyo 0 3 * * *" }), "invalid_schedule"},
		"each minute":        {with(func(s *oas.RuleSpec) { s.Cron = "* * * * *" }), "invalid_schedule"},
		"unknown registry":   {with(func(s *oas.RuleSpec) { s.RegistryId = uuid.New() }), "registry_not_allowed"},
		"bad pattern":        {with(func(s *oas.RuleSpec) { s.Repository, s.RepositoryRegex = "(", ptr(true) }), "invalid_repository"},
		"unbalanced pattern": {with(func(s *oas.RuleSpec) { s.Repository, s.RepositoryRegex = "a)|(b", ptr(true) }), "invalid_repository"},
	} {
		w := r.do(r.dave, "POST", r.rules(), c.spec)
		if got := decode[oas.Error](t, w).Code; w.Code < 400 || got != c.code {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Too many matches, counted on the cache.
	many := []string{}
	for i := range 501 {
		many = append(many, fmt.Sprintf("1.0.%d", i))
	}
	if err := r.store.SaveTags(context.Background(), gen.SaveTagsParams{RegistryID: r.reg.Id, Repository: "library/nginx", Tags: many}); err != nil {
		t.Fatal(err)
	}
	r.refused(422, "too_many", r.dave, "POST", r.rules(), r.spec("library/nginx", oas.Filter{}))
	r.create(r.spec("library/nginx", oas.Filter{LatestN: ptr(500)}))

	t.Run("a temporary upstream error does not block saving", func(t *testing.T) {
		if err := r.store.SaveTagFailure(context.Background(), gen.SaveTagFailureParams{RegistryID: r.reg.Id, Repository: "library/nginx", Status: "error", Message: "x"}); err != nil {
			t.Fatal(err)
		}
		r.create(r.spec("library/nginx", oas.Filter{Include: &[]string{`\.7$`}}))
		r.refused(422, "no_match", r.dave, "POST", r.rules(), r.spec("library/nginx", oas.Filter{Include: &[]string{"^9"}}))
	})
	t.Run("charts have neither architectures nor pins", func(t *testing.T) {
		ctx := context.Background()
		helm, err := r.store.CreateRegistry(ctx, gen.CreateRegistryParams{Alias: "charts", Name: "Charts", Type: "helm", Url: "https://charts.example",
			Connection: []byte(`{"type":"helm","url":"https://charts.example","auth":"anonymous"}`), MaxParallelPulls: 1, TestedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		r.must(204, r.olivia, "PUT", "/projects/"+r.project+"/settings/registries/"+helm.ID.String(), nil)
		chart := func(f oas.Filter) oas.RuleSpec { s := r.spec("app", f); s.RegistryId = helm.ID; return s }
		r.create(chart(oas.Filter{}))
		r.refused(422, "invalid_filter", r.dave, "POST", r.rules(), chart(oas.Filter{Architectures: &[]string{"linux/amd64"}}))
		r.refused(422, "invalid_filter", r.dave, "POST", r.rules(), chart(oas.Filter{Pins: &[]oas.Pin{{Tag: "1.0.0", Digest: dig("x")}}}))
	})
	t.Run("a project has a maximum number of rules", func(t *testing.T) {
		r.mustOwnerExec(fmt.Sprintf(`INSERT INTO rules (project_id, registry_id, repository, filter, cron, enabled)
			SELECT '%s', '%s', 'filler', '{}', '0 3 * * *', false FROM generate_series(1, %d - (SELECT count(*) FROM rules WHERE project_id = '%s'))`,
			r.project, r.reg.Id, maxRules, r.project))
		r.refused(409, "too_many_rules", r.dave, "POST", r.rules(), r.spec("team-a/api", oas.Filter{}))
		r.mustOwnerExec("DELETE FROM rules WHERE repository = 'filler'")
	})
	t.Run("archived projects are frozen", func(t *testing.T) {
		rule := r.create(r.spec("team-a/api", oas.Filter{}))
		r.must(200, r.bg, "PUT", "/platform/projects/"+r.project+"/archived", oas.ArchivedRequest{Archived: true})
		path := r.rules() + "/" + rule.Id.String()
		for _, c := range []struct {
			method, path string
			body         any
		}{{"POST", r.rules(), r.spec("team-a/api", oas.Filter{})}, {"PUT", path, oas.UpdateRuleRequest{Spec: rule.Spec, Version: 1}},
			{"DELETE", path, nil}, {"POST", path + "/run", nil}, {"POST", path + "/versions/1/restore", nil}} {
			r.refused(409, "archived", r.olivia, c.method, c.path, c.body)
		}
	})
}

func TestOwnersOnlyRules(t *testing.T) {
	r := newRig(t)
	rule := r.create(r.spec("team-a/api", oas.Filter{}))
	set := oas.UpdateProjectSettings{DisplayName: "mine", Description: "", OwnersOnlyRules: true}
	if s := decode[oas.ProjectSettings](t, r.must(200, r.olivia, "PUT", "/projects/"+r.project+"/settings", set)); !s.OwnersOnlyRules {
		t.Errorf("%+v", s)
	}
	path := r.rules() + "/" + rule.Id.String()
	r.must(403, r.dave, "PUT", path, oas.UpdateRuleRequest{Spec: rule.Spec, Version: 1})
	r.must(403, r.dave, "POST", path+"/run", nil)
	r.must(403, r.dave, "POST", r.rules(), rule.Spec)
	// Refused before the body is looked at, so by the role check itself.
	r.must(403, r.dave, "POST", r.rules(), map[string]any{"bogus": 1})
	r.must(200, r.dave, "GET", path, nil)
	r.must(200, r.olivia, "PUT", path, oas.UpdateRuleRequest{Spec: rule.Spec, Version: 1})

	// The permission was read before the restriction committed: the check under
	// the project lock must still refuse.
	p, err := r.store.ProjectByID(context.Background(), uuid.MustParse(r.project))
	if err != nil {
		t.Fatal(err)
	}
	stale := decode[oas.Me](t, r.must(200, r.dave, "GET", "/me", nil))
	ctx := context.WithValue(context.Background(), principalKey{}, principalOf(stale))
	if err := recheckEditor(ctx, p); !errors.Is(err, errForbidden) {
		t.Errorf("raced: %v", err)
	}
}

func TestRepositoryPattern(t *testing.T) {
	r := newRig(t)
	f := oas.Filter{Semver: ptr(">=1")}
	p := r.preview(`team-a/.*`, f, true)
	if !slices.Equal(p.Repositories, []string{"team-a/api", "team-a/web"}) || p.MatchedCount != 3 {
		t.Fatalf("a pattern must match whole names: %+v", p)
	}
	s := r.spec(`team-a/.*`, f)
	s.RepositoryRegex = ptr(true)
	rule := r.create(s)
	d := r.run(rule)
	if got := tagsOf(d.Items); d.Run.Status != "resolved" || !slices.Equal(got, []string{"team-a/api:1.0.0", "team-a/web:1.0.0", "team-a/web:2.0.0"}) {
		t.Errorf("%+v %v", d.Run, got)
	}
	r.hub.set(func() { r.hub.catalog = false })
	if d := r.run(rule); d.Run.Status != "failed" || !strings.Contains(d.Run.Message, "does not list its repositories") {
		t.Errorf("%+v", d.Run)
	}
}

func TestMaxAgeAndPullLimit(t *testing.T) {
	r := newRig(t)
	f := oas.Filter{Include: &[]string{`^1\.2\d\.\d$`}, MaxAgeDays: ptr(60)}
	if p := r.preview("library/nginx", f, false); !p.AgePending || p.MatchedCount != 3 {
		t.Errorf("%+v", p)
	}
	rule := r.create(r.spec("library/nginx", f))
	want := []string{"library/nginx:1.25.1", "library/nginx:1.25.2"}
	if d := r.run(rule); !slices.Equal(tagsOf(d.Items), want) {
		t.Errorf("%+v", d)
	}
	n := r.hub.gets.Load()
	if n != 3 {
		t.Errorf("%d pulls to learn 3 dates", n)
	}
	if d := r.run(rule); !slices.Equal(tagsOf(d.Items), want) || r.hub.gets.Load() != n {
		t.Errorf("dates were not cached: %d then %d", n, r.hub.gets.Load())
	}

	// With the hourly limit used up the run waits. It neither fails nor pulls.
	u := update(r.reg, nil)
	u.RateLimitPerHour = 2
	r.must(200, r.bg, "PUT", "/platform/registries/"+r.reg.Id.String(), u)
	r.mustOwnerExec("DELETE FROM image_created")
	r.hub.gets.Store(0)
	r.settled("sync_rule")
	path := r.rules() + "/" + rule.Id.String()
	id := decode[oas.RunRef](t, r.must(202, r.dave, "POST", path+"/run", nil)).RunId
	eventually(t, "the run to wait", func() (int, bool) {
		v := decode[oas.RunDetail](t, r.must(200, r.dave, "GET", path+"/runs/"+id.String(), nil))
		return 0, v.Run.Status == "queued" && strings.Contains(v.Run.Message, "pull limit")
	})
	if got := r.hub.gets.Load(); got != 2 {
		t.Errorf("%d pulls with a limit of 2", got)
	}
	r.refused(409, "running", r.dave, "POST", path+"/run", nil)
	// An hour later it continues from what it already learned.
	r.mustOwnerExec("UPDATE pull_log SET at = at - interval '2 hours'")
	eventually(t, "the snooze to be stored", func() (int64, bool) {
		tag, err := r.store.Pool.Exec(context.Background(), "UPDATE river_job SET scheduled_at = now() WHERE kind = 'sync_rule' AND state = 'scheduled'")
		return tag.RowsAffected(), err == nil && tag.RowsAffected() == 1
	})
	if d := r.finished(path, id); d.Run.Status != "resolved" || !slices.Equal(tagsOf(d.Items), want) || r.hub.gets.Load() != 3 {
		t.Errorf("%+v, %d pulls", d, r.hub.gets.Load())
	}
}

func TestRunFailures(t *testing.T) {
	r := newRig(t)
	rule := r.create(r.spec("team-a/api", oas.Filter{Pins: &[]oas.Pin{{Tag: "9.9.9", Digest: dig("pinned")}}}))
	if d := r.run(rule); d.Run.Status != "resolved" || len(d.Items) != 1 || d.Items[0].Digest != dig("pinned") || d.Items[0].Tag != "9.9.9" {
		t.Errorf("a pin must keep its digest: %+v", d)
	}

	t.Run("a withdrawn registry stops runs that are already saved", func(t *testing.T) {
		rule := r.create(r.spec("team-a/api", oas.Filter{}))
		allow := "/projects/" + r.project + "/settings/registries/" + r.reg.Id.String()
		heads := r.hub.heads.Load()
		r.must(204, r.olivia, "DELETE", allow, nil)
		r.refused(404, "registry_not_allowed", r.dave, "POST", r.rules()+"/"+rule.Id.String()+"/run", nil)
		// The schedule does not know. The run itself refuses.
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 minute' WHERE id = '" + rule.Id.String() + "'")
		r.dispatch(time.Now())
		path := r.rules() + "/" + rule.Id.String()
		runs := decode[[]oas.Run](t, r.must(200, r.dave, "GET", path+"/runs", nil))
		if d := r.finished(path, runs[0].Id); d.Run.Status != "failed" || !strings.Contains(d.Run.Message, "no longer allows") || r.hub.heads.Load() != heads {
			t.Errorf("%+v", d.Run)
		}
		if c := decode[oas.Rule](t, r.must(200, r.dave, "GET", path, nil)); c.RegistryUsable {
			t.Error("the card does not show the registry as unusable")
		}
		r.must(204, r.olivia, "PUT", allow, nil)
	})

	t.Run("a temporary failure is retried", func(t *testing.T) {
		rule := r.create(r.spec("team-a/web", oas.Filter{}))
		r.settled("sync_rule")
		r.hub.set(func() { r.hub.broken = true })
		path := r.rules() + "/" + rule.Id.String()
		id := decode[oas.RunRef](t, r.must(202, r.dave, "POST", path+"/run", nil)).RunId
		eventually(t, "the first attempt to fail", func() (int, bool) {
			var n int
			err := r.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM river_job WHERE args->>'runId' = $1 AND state = 'retryable' OR args->>'runId' = $1 AND attempt > 1", id.String()).Scan(&n)
			return n, err == nil && n > 0
		})
		r.hub.set(func() { r.hub.broken = false })
		if d := r.finished(path, id); d.Run.Status != "resolved" || len(d.Items) != 2 {
			t.Errorf("%+v", d.Run)
		}
	})

	t.Run("a lost run is reported", func(t *testing.T) {
		rule := r.create(r.spec("team-a/web", oas.Filter{}))
		ctx := context.Background()
		for _, age := range []string{"1 minute", "10 minutes"} {
			if err := r.store.CreateRun(ctx, gen.CreateRunParams{ID: uuid.New(), RuleID: rule.Id, RuleVersion: 1, Trigger: "manual"}); err != nil {
				t.Fatal(err)
			}
			r.mustOwnerExec("UPDATE sync_runs SET created_at = now() - interval '" + age + "' WHERE rule_id = '" + rule.Id.String() + "' AND created_at > now() - interval '30 seconds'")
		}
		if n, err := r.store.FailLostRuns(ctx); err != nil || n != 1 {
			t.Errorf("%d runs, %v", n, err)
		}
	})
}

func (e *env) dispatch(now time.Time) int {
	e.t.Helper()
	ins, err := jobs.NewInserter(e.store.Pool)
	if err != nil {
		e.t.Fatal(err)
	}
	n, err := jobs.DispatchDue(context.Background(), e.store, ins, now)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestDispatcher(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	count := func(id uuid.UUID) (n int) {
		if err := r.store.Pool.QueryRow(ctx, "SELECT count(*) FROM sync_runs WHERE rule_id = $1 AND trigger = 'schedule'", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	rule := r.create(r.spec("team-a/api", oas.Filter{}))
	if n := r.dispatch(time.Now()); n != 0 {
		t.Errorf("%d rules ran early", n)
	}

	t.Run("runs missed for days are caught up once", func(t *testing.T) {
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '5 days'")
		now := time.Now()
		for range 5 {
			r.dispatch(now)
		}
		if n := count(rule.Id); n != 1 {
			t.Errorf("%d runs", n)
		}
		got, err := r.store.RuleByID(ctx, rule.Id)
		if err != nil || !got.NextRunAt.After(now) || got.NextRunAt.After(now.Add(25*time.Hour)) || got.NextRunAt.UTC().Format("15:04") != "02:17" {
			t.Errorf("next run %v, %v", got.NextRunAt, err)
		}
	})

	t.Run("concurrent dispatchers queue each rule once", func(t *testing.T) {
		ids := []uuid.UUID{}
		for range 20 {
			ids = append(ids, r.create(r.spec("team-a/web", oas.Filter{})).Id)
		}
		r.settled("sync_rule")
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 hour'")
		now := time.Now()
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() { r.dispatch(now) })
		}
		wg.Wait()
		for _, id := range ids {
			if n := count(id); n != 1 {
				t.Errorf("a rule was queued %d times", n)
			}
		}
	})

	t.Run("a claimed rule is invisible to other dispatchers", func(t *testing.T) {
		r.settled("sync_rule")
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 hour'")
		now := time.Now()
		err := r.store.InTx(ctx, func(q *gen.Queries) error {
			mine, err := q.DueRules(ctx, gen.DueRulesParams{Now: now, MaxRows: 100})
			if err != nil || len(mine) == 0 {
				t.Errorf("%d %v", len(mine), err)
			}
			if n := r.dispatch(now); n != 0 { // must neither see them nor block
				t.Errorf("another dispatcher claimed %d", n)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() + interval '1 day'")
	})

	t.Run("the previous run is still going", func(t *testing.T) {
		slow := r.create(r.spec("team-a/api", oas.Filter{Semver: ptr("^1")}))
		r.settled("sync_rule")
		// A job held in the queue stands in for a long run.
		r.mustOwnerExec("INSERT INTO sync_runs (id, rule_id, rule_version, trigger) VALUES (gen_random_uuid(), '" + slow.Id.String() + "', 1, 'manual')")
		ins, _ := jobs.NewInserter(r.store.Pool)
		later := time.Now().Add(time.Hour)
		opts := jobs.SyncRule{}.InsertOpts()
		opts.ScheduledAt = later
		if _, err := ins.Insert(ctx, jobs.SyncRule{RuleID: slow.Id, RunID: uuid.New()}, &opts); err != nil {
			t.Fatal(err)
		}
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 minute' WHERE id = '" + slow.Id.String() + "'")
		r.dispatch(time.Now())
		if n := count(slow.Id); n != 0 {
			t.Errorf("a second run was queued")
		}
		if got, _ := r.store.RuleByID(ctx, slow.Id); !got.NextRunAt.After(time.Now()) {
			t.Error("the rule stays due and would be retried every 30 seconds")
		}
		r.mustOwnerExec("DELETE FROM river_job WHERE kind = 'sync_rule' AND state = 'scheduled'")
	})

	t.Run("disabled rules and archived projects do not run", func(t *testing.T) {
		off := r.create(r.spec("team-a/api", oas.Filter{Semver: ptr("<9")}))
		r.settled("sync_rule")
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() + interval '1 day' WHERE enabled")
		r.must(200, r.bg, "PUT", "/platform/projects/"+r.project+"/archived", oas.ArchivedRequest{Archived: true})
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 day' WHERE id = '" + off.Id.String() + "'")
		r.dispatch(time.Now())
		if count(off.Id) != 0 {
			t.Error("an archived project ran")
		}
		// Unarchived, it catches up once.
		r.must(200, r.bg, "PUT", "/platform/projects/"+r.project+"/archived", oas.ArchivedRequest{Archived: false})
		r.dispatch(time.Now())
		if count(off.Id) != 1 {
			t.Error("no catch-up after unarchiving")
		}
		r.mustOwnerExec("UPDATE rules SET enabled = false, next_run_at = NULL WHERE id = '" + off.Id.String() + "'")
		if err := r.ownerExec("UPDATE rules SET next_run_at = now() WHERE id = '" + off.Id.String() + "'"); err == nil {
			t.Error("a disabled rule can have a next run")
		}
	})

	t.Run("one corrupt schedule does not stop the others", func(t *testing.T) {
		bad, good := r.create(r.spec("team-a/api", oas.Filter{Semver: ptr(">0")})), r.create(r.spec("team-a/api", oas.Filter{Semver: ptr(">=0.1")}))
		r.settled("sync_rule")
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 hour', cron = 'garbage' WHERE id = '" + bad.Id.String() + "'")
		r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '1 minute' WHERE id = '" + good.Id.String() + "'")
		r.dispatch(time.Now())
		if count(good.Id) != 1 || count(bad.Id) != 0 {
			t.Errorf("good %d, bad %d", count(good.Id), count(bad.Id))
		}
		// The list still renders, showing the raw expression.
		if c := decode[oas.Rule](t, r.must(200, r.dave, "GET", r.rules()+"/"+bad.Id.String(), nil)); c.Schedule.Description != "garbage" || len(c.Schedule.NextRuns) != 0 {
			t.Errorf("%+v", c.Schedule)
		}
	})
}

// Nothing here queues a dispatch: the elected leader must do it, as the
// restricted service role. Of two builders, only one may.
func TestLeaderDispatches(t *testing.T) {
	r := newRig(t)
	rule := r.create(r.spec("team-a/api", oas.Filter{}))
	r.mustOwnerExec("UPDATE rules SET next_run_at = now() - interval '3 days'")
	r.builder() // a second one, competing
	path := r.rules() + "/" + rule.Id.String()
	runs := eventually(t, "the leader to dispatch", func() ([]oas.Run, bool) {
		v := decode[[]oas.Run](t, r.must(200, r.dave, "GET", path+"/runs", nil))
		return v, len(v) > 0 && v[0].Status == "resolved"
	})
	if len(runs) != 1 || runs[0].Trigger != "schedule" || *runs[0].Items != 1 {
		t.Errorf("%+v", runs)
	}
	var leaders int
	if err := r.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM river_leader").Scan(&leaders); err != nil || leaders != 1 {
		t.Errorf("%d leaders, %v", leaders, err)
	}
}

func TestScheduleAndWindow(t *testing.T) {
	r := newRig(t)
	propose := func(q string) oas.Schedule {
		return decode[oas.Schedule](t, r.must(200, r.dave, "GET", "/projects/"+r.project+"/schedule/proposal?repository=library/nginx&registryId="+r.reg.Id.String()+q, nil))
	}
	a, b, c := propose(""), propose(""), propose("&roll=1")
	if a.Cron != b.Cron || a.Cron == c.Cron || len(a.NextRuns) != 3 || a.NextRuns[0].UTC().Hour() > 5 || !strings.HasPrefix(a.Description, "Every day at 0") {
		t.Errorf("%+v %+v %+v", a, b, c)
	}
	if w := propose("&preset=weekly"); w.NextRuns[1].Sub(w.NextRuns[0]) != 7*24*time.Hour {
		t.Errorf("%+v", w)
	}
	if w := propose("&preset=every6h"); w.NextRuns[1].Sub(w.NextRuns[0]) != 6*time.Hour {
		t.Errorf("%+v", w)
	}

	set := func(cred string, w *oas.PullWindow) *httptest.ResponseRecorder {
		return r.do(cred, "PUT", "/projects/"+r.project+"/settings", oas.UpdateProjectSettings{DisplayName: "mine", PullWindow: w})
	}
	for _, w := range []oas.PullWindow{{Start: "05:00", End: "06:00"}, {Start: "23:00", End: "01:00"}, {Start: "00:00", End: "23:59"}} {
		if got := set(r.olivia, &w); got.Code != 422 {
			t.Errorf("%+v widened the platform window: %d", w, got.Code)
		}
	}
	if got := set(r.olivia, &oas.PullWindow{Start: "25:00", End: "01:00"}); got.Code != 400 {
		t.Errorf("%d", got.Code)
	}
	if got := set(r.olivia, &oas.PullWindow{Start: "03:00", End: "03:09"}); got.Code != 200 {
		t.Fatalf("%d %s", got.Code, got.Body)
	}
	if p := propose(""); p.NextRuns[0].UTC().Hour() != 3 || p.NextRuns[0].Minute() > 9 {
		t.Errorf("outside the project's window: %+v", p)
	}
	// Narrowing the platform below the project falls back to the platform.
	r.must(200, r.bg, "PUT", "/platform/pull-window", oas.PullWindow{Start: "01:00", End: "01:59"})
	if p := propose(""); p.NextRuns[0].UTC().Hour() != 1 {
		t.Errorf("outside the platform's window: %+v", p)
	}
	if s := decode[oas.ProjectSettings](t, r.must(200, r.olivia, "GET", "/projects/"+r.project+"/settings", nil)); s.PullWindow == nil || s.PlatformPullWindow.Start != "01:00" {
		t.Errorf("%+v", s)
	}
	body := r.must(200, r.bg, "GET", "/platform/audit?limit=200", nil).Body.String()
	if !strings.Contains(body, "pull_window.set") || !strings.Contains(body, `"pullWindow":{"end":"03:09","start":"03:00"}`) {
		t.Error("window changes were not audited")
	}

	describe := "/projects/" + r.project + "/schedule/description?cron="
	if d := decode[oas.Schedule](t, r.must(200, r.dave, "GET", describe+"5%204%20*%20*%202", nil)); d.Description != "Every Tuesday at 04:05 UTC" {
		t.Errorf("%+v", d)
	}
	r.refused(422, "invalid_schedule", r.dave, "GET", describe+"@daily", nil)
}
