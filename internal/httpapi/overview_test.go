// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/scan/scantest"
)

func TestDashboardAndSearch(t *testing.T) {
	l := newLine(t)
	l.feeds(opensslHigh)
	l.up.image(t, "team/app", "1.0", scantest.Image(t, scantest.Alpine()))
	l.up.image(t, "team/clean", "1.0", scantest.Image(t, scantest.Files{"etc/os-release": "ID=alpine\nVERSION_ID=3.18.4\n", "etc/alpine-release": "3.18.4\n", "lib/apk/db/installed": "P:musl\nV:1.2.4-r0\nA:x86_64\no:musl\nL:MIT\n\n"}))
	l.is(l.sync(l.create(l.spec("team/app", oas.Filter{})))["1.0"], "blocked", "")
	l.is(l.sync(l.create(l.spec("team/clean", oas.Filter{})))["1.0"], "pushed", "")
	get := func(as string) oas.Dashboard {
		t.Helper()
		return decode[oas.Dashboard](t, l.must(200, as, "GET", "/projects/"+l.project+"/dashboard", nil))
	}
	d := get(l.dave)
	if d.InRegistry != 1 || d.Blocked != 1 || d.Incomplete+d.Untrusted+d.Failed != 0 || d.High != 1 || d.Critical != 0 || d.Kev != 1 || d.PendingValidations != 0 {
		t.Errorf("%+v", d)
	}
	if len(d.Recent) != 2 || d.Recent[0].Repository != "team/clean" || d.Recent[0].Pushed != 1 || d.Recent[1].Blocked != 1 || len(d.Upcoming) != 2 || !d.Upcoming[0].At.Before(d.Upcoming[1].At.Add(time.Nanosecond)) {
		t.Errorf("%+v %+v", d.Recent, d.Upcoming)
	}
	if len(d.Feeds) != 7 || slices.ContainsFunc(d.Feeds, func(f oas.FeedAge) bool { return f.Stale }) {
		t.Errorf("%+v", d.Feeds)
	}
	last := d.Trend[len(d.Trend)-1]
	if len(d.Trend) != 30 || last.High != 1 || last.Critical != 0 || last.Images != 2 || d.Trend[28].Images != 0 || last.Day.Format(time.DateOnly) != time.Now().UTC().Format(time.DateOnly) {
		t.Errorf("%+v", d.Trend[28:])
	}
	// Yesterday's count is what the scans of yesterday said, not today's.
	l.mustOwnerExec(`INSERT INTO scans (image_id, created_at, feeds, reasons, findings, counts) SELECT i.id, now() - interval '1 day', '{}', '{}', '[]', '{"critical": 5, "high": 2}' FROM images i WHERE repository = 'team/app'`)
	d = get(l.dave)
	if y, n := d.Trend[28], d.Trend[29]; y.Critical != 5 || y.High != 2 || y.Images != 1 || n.Critical != 0 || n.High != 1 || d.Trend[27].Images != 0 {
		t.Errorf("%+v", d.Trend[27:])
	}
	// A run in progress does not hide what its tags were, and what someone removed
	// from the registry is not in it.
	l.mustOwnerExec("UPDATE pushed_tags SET missing_at = now()")
	l.mustOwnerExec(`INSERT INTO sync_runs (id, rule_id, rule_version, trigger, status) SELECT gen_random_uuid(), rule_id, 1, 'manual', 'processing' FROM sync_runs;
		INSERT INTO sync_items (run_id, repository, tag, digest, status, updated_at) SELECT n.id, i.repository, i.tag, i.digest, 'pending', now() + interval '1 minute' FROM sync_runs n JOIN sync_runs o ON o.rule_id = n.rule_id AND o.id <> n.id JOIN sync_items i ON i.run_id = o.id WHERE n.status = 'processing'`)
	if d := get(l.dave); d.InRegistry != 0 || d.Blocked != 1 {
		t.Errorf("%d in the registry, %d blocked", d.InRegistry, d.Blocked)
	}
	l.mustOwnerExec("UPDATE pushed_tags SET missing_at = NULL; DELETE FROM sync_runs WHERE status = 'processing'")
	l.must(403, l.login("oscar"), "GET", "/projects/"+l.project+"/dashboard", nil)
	if o := decode[oas.Dashboard](t, l.must(200, l.login("oscar"), "GET", "/projects/"+l.other+"/dashboard", nil)); o.InRegistry+o.Blocked+int64(o.High) != 0 || len(o.Recent) != 0 || o.Trend[29].Images != 0 {
		t.Errorf("another project's data: %+v", o)
	}
	for _, days := range []int{30, 31, -1} {
		l.mustOwnerExec(fmt.Sprintf(`INSERT INTO risk_entries (id, project_id, registry_id, registry, repository, vuln, family, package, version, severity, kev, state, expires_on, requested_by, requester)
			SELECT gen_random_uuid(), '%s', '%s', 'hub', 'team/x%d', 'CVE-2026-0009', 'os', 'p', '1', 3, false, 'validated', (now() at time zone 'utc')::date + %d, u.id, 'dave' FROM users u WHERE username = 'dave'`, l.project, l.reg.Id, days+5, days))
	}
	l.mustOwnerExec("INSERT INTO risk_assessments (entry_id, version, author_id, author, by_manager, exposure, likelihood, impact, mitigations, treatment, justification, expires_on) SELECT id, 1, requested_by, 'dave', false, 'internal', 1, 1, '', 'accept', 'x', expires_on FROM risk_entries")
	if d := get(l.dave); len(d.Expiring) != 1 {
		t.Errorf("%d acceptances expire within 30 days, want 1", len(d.Expiring))
	}

	p := decode[oas.Pipeline](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/pipeline", nil))
	if p.Cache.QuotaGb != 500 || p.Cache.RetentionDays != 7 || !p.Signing || p.Policy.CriticalFrom != 20 {
		t.Errorf("%+v", p)
	}
	l.mustOwnerExec("UPDATE signing_keys SET state = 'staged'")
	if p := decode[oas.Pipeline](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/pipeline", nil)); p.Signing {
		t.Error("no key is active")
	}

	find := func(as, q string) map[string][]oas.SearchResult {
		t.Helper()
		out := map[string][]oas.SearchResult{}
		for _, r := range decode[[]oas.SearchResult](t, l.must(200, as, "GET", "/search?q="+url.QueryEscape(q), nil)) {
			out[string(r.Kind)] = append(out[string(r.Kind)], r)
		}
		return out
	}
	if r := find(l.dave, "TEAM/cle"); len(r["rule"]) != 1 || len(r["image"]) != 1 || r["image"][0].Title != "hub/team/clean:1.0" {
		t.Errorf("%+v", r)
	}
	if r := find(l.dave, "cve-2026-0001"); len(r["finding"]) != 1 || r["finding"][0].Title != "hub/team/app" {
		t.Errorf("%+v", r)
	}
	if r := find(l.dave, "2026-0009"); len(r["risk"]) != 3 {
		t.Errorf("%+v", r)
	}
	if r := find(l.dave, l.images()[0].Digest); len(r["image"]) != 1 {
		t.Errorf("%+v", r)
	}
	if r := find(l.dave, "mine"); len(r["project"]) != 1 || len(r["registry"]) != 0 {
		t.Errorf("%+v", r)
	}
	if r := find(l.bg, "hub"); len(r["registry"]) != 1 || len(r["rule"]) == 0 || len(r["image"]) == 0 {
		t.Errorf("an administrator finds the content of every project: %+v", r)
	}
	for _, q := range []string{"team", "cve-2026-0001", "2026-0009", "hub", l.images()[0].Digest} {
		if r := find(l.login("oscar"), q); len(r) != 0 {
			t.Errorf("%s finds another project's data: %+v", q, r)
		}
	}
	for _, q := range []string{"%%", "__", "'; DROP TABLE users; --", "  a  ", `\\`} { // no wildcards, no SQL
		if r := find(l.dave, q); len(r) != 0 {
			t.Errorf("%q: %+v", q, r)
		}
	}
	l.must(400, l.dave, "GET", "/search?q=x", nil)
	l.must(401, "", "GET", "/search?q=team", nil)
}

func TestFirewall(t *testing.T) {
	l := newLine(t)
	get := func() (map[string]oas.FirewallEntry, string) {
		t.Helper()
		f := decode[oas.Firewall](t, l.must(200, l.bg, "GET", "/platform/firewall", nil))
		out := map[string]oas.FirewallEntry{}
		for _, e := range f.Entries {
			out[fmt.Sprintf("%s:%d", e.Host, e.Port)] = e
		}
		return out, strings.Join(f.Notes, " | ")
	}
	e, notes := get()
	if x, ok := e[l.up.host]; !ok || x.Basis != "observed" || x.Route != "direct" || !slices.Equal(x.Purposes, []string{"Registry: Registry hub"}) {
		t.Errorf("%+v", e)
	}
	if !strings.Contains(notes, "builder has not started") || !strings.Contains(notes, "Nothing was pulled from Registry hub") {
		t.Error(notes)
	}
	add := func(purpose, name, host string, proxied, seen bool) {
		if err := l.store.AddEndpoint(bg, gen.AddEndpointParams{Purpose: purpose, Name: name, Host: host, Proxied: proxied, Seen: seen}); err != nil {
			t.Fatal(err)
		}
	}
	l.mustOwnerExec(`INSERT INTO registries (alias, name, type, url, connection, tested_at) VALUES ('np', '=HYPERLINK("x")', 'oci', 'np.example', '{"type":"oci","url":"np.example","auth":"anonymous"}', now())`)
	if c := l.must(200, l.bg, "GET", "/platform/firewall.csv", nil).Body.String(); !strings.Contains(c, "'=HYPERLINK") || strings.Contains(c, `"=HYPERLINK`) {
		t.Errorf("a spreadsheet would run this: %s", c)
	}
	l.mustOwnerExec("DELETE FROM registries WHERE alias = 'np'")
	add("proxy", "platform proxy", "proxy.corp.example:3128", false, false)
	add("feed", "nvd", "nvd.nist.gov", true, false)
	add("feed", "nvd", "nvd.nist.gov", true, true)
	add("feed", "nvd", "nvd.nist.gov", true, false) // what was seen stays seen
	add("feed", "osv", "osv.example", true, false)
	add("feed", "kev", "osv.example", true, false)
	add("maven", "Maven", "repo1.maven.org", true, false)
	l.up.image(t, "team/app", "1.0", scantest.Image(t, scantest.Alpine()))
	l.feeds()
	l.is(l.sync(l.create(l.spec("team/app", oas.Filter{})))["1.0"], "pushed", "")
	for alias, conn := range map[string]string{"ecr": `{"type":"oci","url":"123456789012.dkr.ecr.eu-west-1.amazonaws.com","auth":"ecr"}`, "dh": `{"type":"oci","url":"docker.io","auth":"anonymous"}`, "off": `{"type":"oci","url":"off.example","auth":"anonymous"}`,
		"gcp": `{"type":"oci","url":"gcr.io","auth":"gcp"}`, "helm": `{"type":"helm","url":"https://charts.example:8443/stable","auth":"anonymous"}`} {
		l.mustOwnerExec(fmt.Sprintf("INSERT INTO registries (alias, name, type, url, connection, tested_at, enabled) VALUES ('%s', '=%s', 'oci', '%s', '%s', now(), %v)", alias, alias, alias, conn, alias != "off"))
	}
	e, notes = get()
	for host, want := range map[string]string{"proxy.corp.example:3128": "direct configured", "nvd.nist.gov:443": "proxy observed", "osv.example:443": "proxy configured", "repo1.maven.org:443": "proxy configured",
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com:443": "proxy configured", "api.ecr.eu-west-1.amazonaws.com:443": "proxy documented", "sts.eu-west-1.amazonaws.com:443": "proxy documented",
		"registry-1.docker.io:443": "proxy configured", "oauth2.googleapis.com:443": "proxy documented", "charts.example:8443": "proxy configured"} {
		if got := string(e[host].Route) + " " + string(e[host].Basis); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	if p := e["osv.example:443"].Purposes; !slices.Equal(p, []string{"Database: kev", "Database: osv"}) {
		t.Error(p)
	}
	if _, ok := e["off.example:443"]; ok {
		t.Error("a disabled registry is on the list")
	}
	if strings.Contains(notes, "from Registry hub yet") || !strings.Contains(notes, "Nothing was pulled from =dh") || strings.Contains(notes, "not started") {
		t.Error(notes)
	}
	l.must(204, l.bg, "PUT", "/platform/vuln-feeds/osv", oas.UpdateFeedRequest{Enabled: false, MaxAgeHours: 48})
	if e, _ = get(); !slices.Equal(e["osv.example:443"].Purposes, []string{"Database: kev"}) {
		t.Errorf("a disabled feed is on the list: %+v", e["osv.example:443"])
	}
	csv := l.must(200, l.bg, "GET", "/platform/firewall.csv", nil).Body.String()
	if !strings.Contains(csv, "builder,nvd.nist.gov,443,tcp,proxy,Database: nvd,observed") || strings.Contains(csv, "\n=") || strings.Contains(csv, ",=") {
		t.Error(csv)
	}
	l.must(403, l.dave, "GET", "/platform/firewall", nil)
	l.must(403, l.dave, "GET", "/platform/firewall.csv", nil)
	if err := l.store.ClearConfiguredEndpoints(bg); err != nil {
		t.Fatal(err)
	}
	if e, _ = get(); e["nvd.nist.gov:443"].Basis != "observed" || e["repo1.maven.org:443"].Host != "" {
		t.Errorf("%+v", e)
	}
}

// The interface offers what this says, so it must be what the server allows.
func TestCanEditRules(t *testing.T) {
	r := newRig(t)
	r.must(204, r.olivia, "PUT", "/projects/"+r.project+"/members/rose", oas.MemberRoleRequest{Role: "read_only"})
	can := func(user string) bool {
		t.Helper()
		for _, p := range decode[oas.Me](t, r.must(200, r.login(user), "GET", "/me", nil)).Projects {
			if p.ProjectId.String() == r.project {
				return p.CanEditRules
			}
		}
		return false
	}
	want := map[string]bool{"olivia": true, "dave": true, "rose": false, "oscar": false}
	for _, restricted := range []bool{false, true} {
		r.must(200, r.olivia, "PUT", "/projects/"+r.project+"/settings", oas.UpdateProjectSettings{DisplayName: "mine", OwnersOnlyRules: restricted})
		want["dave"] = !restricted
		for u, w := range want {
			if can(u) != w {
				t.Errorf("%s, owners only %v: %v", u, restricted, !w)
			}
			if got := r.do(r.login(u), "POST", r.rules(), r.spec("library/nginx", oas.Filter{})).Code != 403; got != w {
				t.Errorf("%s, owners only %v: the server allows %v", u, restricted, got)
			}
		}
	}
}
