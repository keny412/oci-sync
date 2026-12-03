// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/trust/trusttest"
	"ocisync/internal/ui"
)

// TestServeUI serves the real interface over the real API, builder and scanners,
// with something to look at, for the browser tests in web/e2e. It runs until the
// file named by OCISYNC_UI_SERVE is removed; the server's address is written there.
func TestServeUI(t *testing.T) {
	file := os.Getenv("OCISYNC_UI_SERVE")
	if file == "" {
		t.Skip("OCISYNC_UI_SERVE is not set")
	}
	l := newLine(t)
	const xss = `<img src=x onerror="window.xss=1">`
	l.feeds(opensslHigh, scantest.Adv("CVE-2026-0002", "alpine 3.18", "musl", "", "CRITICAL"), scantest.Adv("CVE-2026-0003", "alpine 3.18", "musl", "1.2.5-r0", "MEDIUM"))
	clean := scantest.Files{"etc/os-release": "ID=alpine\nVERSION_ID=3.18.4\n", "etc/alpine-release": "3.18.4\n", "opt/tool": "\x7fELF\x02\x01\x01", "lib/apk/db/installed": "P:zlib\nV:1.2.13-r1\nA:x86_64\no:zlib\nL:Zlib\n\n"}
	amd, arm := scantest.Image(t, clean), arch(t, scantest.Image(t, clean), "arm64")
	l.up.image(t, "library/blocked", "1.25.3", scantest.Image(t, scantest.Alpine()))
	l.up.image(t, "library/blocked", "1.25.4", scantest.Image(t, scantest.Node(scantest.Alpine(), "lodash", "4.17.0")))
	l.up.index(t, "library/multi", "2.0.0", l.up.platform(t, "library/multi", "linux/amd64", amd), l.up.platform(t, "library/multi", "linux/arm64", arm))
	l.up.image(t, "team/untrusted", "1.0.0", amd)
	for _, tag := range []string{"1.0.0", "1.1.0", "1.2.0-rc.1", "2.0.0", "latest"} {
		l.up.image(t, "team/tags", tag, amd)
	}
	_, pub := trusttest.Key(t)
	raw, _ := json.Marshal(oas.TrustSpec{Method: "cosign_key", Scope: ".*/team/untrusted", Enforcement: "required", PublicKey: &pub})
	if err := l.asOwner("INSERT INTO trust_policies (name, spec, tested_at) VALUES ('team images', $1, now())", raw); err != nil {
		t.Fatal(err)
	}
	h := newHelm(t)
	charts := l.helmRegistry(h, "charts")
	h.put("app", "1.0.0", scantest.Tar(t, chartFiles("app", "1.0.0")))
	for _, r := range []oas.Rule{l.create(l.spec("library/blocked", oas.Filter{Semver: ptr(">=1.25")})), l.create(l.spec("library/multi", oas.Filter{})), l.create(l.spec("team/untrusted", oas.Filter{Architectures: &[]string{"linux/amd64"}})), l.chartRule(charts, "app")} {
		l.sync(r)
	}
	l.key("next", false)
	for _, u := range []string{"rita", "rene"} {
		l.must(204, l.bg, "PUT", "/platform/risk-managers/"+l.project+"/"+u, nil)
		l.login(u)
	}
	l.must(204, l.bg, "PUT", "/platform/roles/platform_admin/adam", nil)
	l.must(204, l.bg, "PUT", "/platform/roles/auditor/audrey", nil)
	l.must(204, l.olivia, "PUT", "/projects/"+l.project+"/members/rose", oas.MemberRoleRequest{Role: "read_only"})
	for _, d := range []int{4, 9, 16, 25, 60} {
		l.mustOwnerExec(fmt.Sprintf(`WITH e AS (INSERT INTO risk_entries (project_id, registry_id, registry, repository, vuln, family, package, version, severity, kev, state, expires_on, requested_by, requester)
			SELECT '%s', '%s', 'hub', 'library/old%d', 'CVE-2025-10%02d', 'os', 'libx', '1.0', %d, false, 'validated', (now() at time zone 'utc')::date + %d, id, 'dave' FROM users WHERE username = 'dave' RETURNING *),
			a AS (INSERT INTO risk_assessments SELECT id, 1, requested_by, 'dave', false, 'internal', 2, 4, 'Not reachable from outside', 'mitigate', 'Only the batch job uses it, behind a firewall', expires_on FROM e)
			INSERT INTO risk_decisions (entry_id, actor_id, actor, action, comment) SELECT e.id, u.id, 'rita', 'validated', 'Agreed' FROM e, users u WHERE u.username = 'rita'`, l.project, l.reg.Id, d, d, 3+d%2, d))
	}
	// A month of scans, and an inbox longer than a page.
	l.mustOwnerExec(`INSERT INTO scans (image_id, created_at, feeds, reasons, findings, counts) SELECT i.id, now() - d * interval '1 day', '{}', '{}', '[]', jsonb_build_object('critical', greatest(1, (d * 7) % 9 + d / 4), 'high', 4 + (d * 5) % 11, 'medium', 2, 'low', 1, 'kev', 0)
		FROM images i, generate_series(1, 26) d WHERE i.repository LIKE 'library/%'`)
	l.mustOwnerExec(`UPDATE scans s SET findings = s.findings || (SELECT jsonb_agg(jsonb_build_object('vuln', 'CVE-2026-' || (2000 + n), 'family', 'npm', 'package', 'package-' || n, 'version', '1.' || n, 'fixed', CASE WHEN n % 2 = 0 THEN '2.0.0' ELSE '' END, 'severity', 3 + n % 2, 'rated', n % 5 <> 0, 'sources', jsonb_build_array('osv'), 'title', 'A problem in package ' || n || CASE WHEN n % 3 = 0 THEN ' ` + xss + `' ELSE '' END, 'epss', n / 200.0)) FROM generate_series(1, 120) n)
		FROM images i WHERE i.scan_id = s.id AND i.repository = 'library/blocked'`)
	for _, e := range [][3]string{{"proxy", "platform proxy", "proxy.corp.example:3128"}, {"feed", "nvd", "nvd.nist.gov"}, {"feed", "osv", "osv-vulnerabilities.storage.googleapis.com"}, {"maven", "Maven", "repo1.maven.org"}} {
		if err := l.store.AddEndpoint(bg, gen.AddEndpointParams{Purpose: e[0], Name: e[1], Host: e[2], Proxied: e[0] != "proxy", Seen: e[0] == "feed"}); err != nil {
			t.Fatal(err)
		}
	}
	web, err := ui.Handler(true)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", l.h)
	mux.Handle("/", web)
	// For the tests: a new key in the key service, and an image upstream.
	mux.HandleFunc("/test/chain", func(w http.ResponseWriter, r *http.Request) {
		ref, pem := l.chain(r.URL.Query().Get("name"))
		_ = json.NewEncoder(w).Encode(map[string]string{"ref": ref, "chain": pem})
	})
	mux.HandleFunc("/test/registry", func(w http.ResponseWriter, _ *http.Request) {
		o := newOCI(t)
		o.image(t, "a/b", "1.0", amd)
		_ = json.NewEncoder(w).Encode(map[string]string{"host": o.host, "ca": string(o.ca())})
	})
	mux.HandleFunc("/test/expire", func(_ http.ResponseWriter, r *http.Request) {
		l.mustOwnerExec("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = '" + strings.ReplaceAll(r.URL.Query().Get("user"), "'", "") + "')")
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	out, _ := json.Marshal(map[string]string{"url": srv.URL, "project": l.project, "other": l.other, "breakglass": bgPassword})
	if err := os.WriteFile(file, out, 0o600); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(file); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
