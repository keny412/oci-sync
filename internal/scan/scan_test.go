// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/empty"
	"golang.org/x/sys/unix"

	"ocisync/internal/scan/scantest"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ChildArg {
		if err := ChildMain(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func runner(t *testing.T) *Runner {
	return &Runner{Work: t.TempDir(), MaxMemory: 4 << 30, Timeout: 2 * time.Minute}
}

func purls(a *Analysis) []string {
	out := []string{}
	for _, p := range a.Packages {
		out = append(out, strings.SplitN(p.PURL, "?", 2)[0])
	}
	return out
}

var elf = func() string {
	b, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		panic(err)
	}
	// A C-style executable: no Go build information, no package.
	if t, err := os.ReadFile("/bin/true"); err == nil {
		b = t
	}
	return string(b)
}()

const gib = 1 << 30

func TestAnalyzeAndMatch(t *testing.T) {
	jar := scantest.Jar("org.app", "app", "1.0", "")
	files := scantest.Node(scantest.Alpine(), "lodash", "4.17.0")
	files["app/app.jar"], files["opt/mystery"] = jar, elf
	files["usr/lib/node_modules/unversioned/package.json"] = `{"name":"unversioned"}`
	r := runner(t)
	a, err := r.Analyze(context.Background(), Analyze{Layout: scantest.Layout(t, scantest.Image(t, files)), MaxUncompressed: gib,
		JavaDB: scantest.JavaDB(t, time.Now(), "org.app", "app", "1.0", jar)})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pkg:apk/alpine/libcrypto3@3.1.0-r0", "pkg:apk/alpine/musl@1.2.4-r0", "pkg:npm/lodash@4.17.0", "pkg:maven/org.app/app@1.0"} {
		if !slices.Contains(purls(a), want) {
			t.Errorf("%s is missing from %v", want, purls(a))
		}
	}
	if !strings.Contains(string(a.SPDX), "SPDX-2") || !strings.Contains(string(a.CycloneDX), `"CycloneDX"`) {
		t.Error("an SBOM format is missing")
	}
	if !slices.ContainsFunc(a.Unscannable, func(u Unscannable) bool { return u.Path == "/opt/mystery" }) {
		t.Errorf("an unidentified binary was not reported: %+v", a.Unscannable)
	}

	for _, p := range a.Packages {
		if p.Version == "" || p.PURL == "" {
			t.Errorf("%+v cannot be matched, so it must not be listed as a package", p)
		}
	}

	trivy := scantest.TrivyDB(t, time.Now(),
		scantest.Adv("CVE-2026-0001", "alpine 3.18", "openssl", "3.1.1-r0", "MEDIUM"),
		scantest.Adv("CVE-2026-0002", "npm::GitHub Security Advisory npm", "lodash", "4.17.21", "HIGH"),
		scantest.Adv("CVE-2026-0009", "alpine 3.18", "musl", "1.2.3-r0", "HIGH")) // already fixed
	osv := scantest.OSVDB(t, map[string][]string{
		"npm":    {scantest.OSVRecord("GHSA-aaaa-bbbb-cccc", "npm", "lodash", "4.17.21", `,"aliases":["CVE-2026-0002"],"database_specific":{"severity":"CRITICAL"}`)},
		"Maven":  {scantest.OSVRecord("GHSA-dddd-eeee-ffff", "Maven", "org.app:app", "2.0", `,"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`)},
		"Alpine": {scantest.OSVRecord("ALPINE-CVE-2026-0001", "Alpine:v3.18", "openssl", "3.1.1-r0", `,"upstream":["CVE-2026-0001"]`)}})
	m, err := r.Match(context.Background(), Match{Packages: a.Packages, Target: a.Target, TrivyDB: trivy, OSVDB: osv})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Reasons) != 0 {
		t.Errorf("incomplete: %v", m.Reasons)
	}
	got := []string{}
	for _, f := range Merge(m.Raw, nil, Rating{}) {
		got = append(got, fmt.Sprintf("%s %s %s@%s %s %v %v", f.Vuln, f.Family, f.Package, f.Version, f.Severity, f.Sources, f.Binaries))
	}
	want := []string{
		"CVE-2026-0002 npm lodash@4.17.0 critical [osv trivy] []",
		"GHSA-dddd-eeee-ffff maven org.app:app@1.0 critical [osv] []",
		"CVE-2026-0001 os openssl@3.1.0-r0 medium [osv trivy] [libcrypto3 libssl3]",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	t.Run("rescans need only what was stored", func(t *testing.T) {
		newer := scantest.TrivyDB(t, time.Now(), scantest.Adv("CVE-2026-7777", "alpine 3.18", "musl", "9.9", "CRITICAL"))
		m, err := r.Match(context.Background(), Match{Packages: a.Packages, Target: a.Target, TrivyDB: newer})
		if err != nil || len(m.Raw) != 1 || m.Raw[0].ID != "CVE-2026-7777" {
			t.Errorf("%+v %v", m, err)
		}
	})
	match := func(trivy, osv string, mod func(*Match)) (*Matches, error) {
		req := Match{Packages: a.Packages, Target: a.Target, TrivyDB: trivy, OSVDB: osv}
		if mod != nil {
			mod(&req)
		}
		return r.Match(context.Background(), req)
	}
	t.Run("missing databases are never silent", func(t *testing.T) {
		if m, err := match(trivy, scantest.OSVDB(t, map[string][]string{"npm": nil}), nil); err != nil || !slices.Equal(m.Reasons, []string{"the OSV database for Maven is missing"}) {
			t.Errorf("%+v %v", m, err)
		}
		if m, err := match("", t.TempDir(), nil); err != nil || len(m.Reasons) < 2 {
			t.Errorf("an empty database directory passed: %+v %v", m, err)
		}
		if _, err := match(t.TempDir(), osv, nil); err == nil {
			t.Error("an empty Trivy directory passed")
		}
		if _, err := match("", "", nil); err == nil {
			t.Error("a scan without any source passed")
		}
	})
	t.Run("an unsupported or unknown distribution is never silent", func(t *testing.T) {
		for _, edit := range [][2]string{{`"Family":"alpine"`, `"Family":"plan9"`}, {`"Family":"alpine"`, `"Family":""`}} {
			m, err := match(trivy, "", func(m *Match) { m.Target = []byte(strings.Replace(string(m.Target), edit[0], edit[1], 1)) })
			if err != nil || len(m.Reasons) == 0 {
				t.Errorf("%s: %+v %v", edit[1], m, err)
			}
		}
	})
	t.Run("ecosystems without a source are reported", func(t *testing.T) {
		m, err := match("", osv, func(m *Match) {
			m.Packages = []Package{{Name: "x", Version: "1", PURL: "pkg:generic/x@1"}, {Name: "y", Version: "1", PURL: "not a purl"}}
		})
		if err != nil || len(m.Unscannable) != 2 {
			t.Errorf("%+v %v", m, err)
		}
	})
	t.Run("a severity Trivy copied from NVD yields to any other", func(t *testing.T) {
		db := scantest.TrivyDB(t, time.Now(), scantest.Adv("CVE-2026-0001", "alpine 3.18", "openssl", "3.1.1-r0", "nvd:CRITICAL"))
		low := scantest.OSVDB(t, map[string][]string{"Alpine": {scantest.OSVRecord("ALPINE-CVE-2026-0001", "Alpine:v3.18", "openssl", "3.1.1-r0",
			`,"upstream":["CVE-2026-0001"],"database_specific":{"severity":"LOW"}`)}, "npm": {}, "Maven": {}})
		for dir, want := range map[string]Severity{"": Critical, low: Low} {
			m, err := match(db, dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			if f := Merge(m.Raw, nil, Rating{}); len(f) != 1 || f[0].Severity != want || !f[0].Rated {
				t.Errorf("want %s: %+v", want, f)
			}
		}
	})
	t.Run("several identifiers of one package are not a gap", func(t *testing.T) {
		db := scantest.OSVDB(t, map[string][]string{"Maven": {scantest.OSVRecord("GHSA-m", "Maven", "g:a", "2.0", "")}, "Go": {scantest.OSVRecord("GHSA-g", "Go", "e.com/a", "2.0.0", "")}})
		m, err := match("", db, func(m *Match) {
			m.Target, m.Packages = nil, nil
			for _, u := range []string{"pkg:maven/g/a@1.0?type=jar", "pkg:maven/g/a@1.0?type=war", "pkg:golang/e.com/a@v1.0.0", "pkg:golang/e.com/a@v1.0.0#sub"} {
				m.Packages = append(m.Packages, Package{Name: "a", Version: "1", PURL: u})
			}
		})
		if err != nil || len(m.Reasons) != 0 || len(m.Raw) != 2 {
			t.Errorf("%+v %v", m, err)
		}
	})
	t.Run("a package OSV skips is a gap", func(t *testing.T) {
		evaluate := evaluated
		defer func() { evaluated = evaluate }()
		evaluated = func(map[string]map[string]bool, string, string) {}
		db := scantest.OSVDB(t, map[string][]string{"npm": {scantest.OSVRecord("GHSA-n", "npm", "a", "2.0.0", "")}})
		m, err := (Match{Packages: []Package{{Name: "a", Version: "1", PURL: "pkg:npm/a@1.0.0"}}, OSVDB: db}).here()
		if err != nil || len(m.Reasons) != 1 {
			t.Errorf("%+v %v", m, err)
		}
	})
	t.Run("a point release matches its major release", func(t *testing.T) {
		db := scantest.OSVDB(t, map[string][]string{"Debian": {scantest.OSVRecord("DEBIAN-CVE-2026-0006", "Debian:12", "zlib", "1:1.3-1", `,"upstream":["CVE-2026-0006"]`)}})
		for distro, want := range map[string]int{"debian-12.5": 1, "debian-12": 1, "debian-11.9": 0} {
			m, err := match("", db, func(m *Match) {
				m.Target = nil
				m.Packages = []Package{{Name: "zlib1g", Version: "1:1.2.11-1", PURL: "pkg:deb/debian/zlib1g@1%3A1.2.11-1?arch=amd64&distro=" + distro, Source: "zlib", SourceVers: "1:1.2.11-1"}}
			})
			if err != nil || len(m.Raw) != want || len(m.Reasons) != 0 {
				t.Errorf("%s: %+v %v", distro, m, err)
			}
		}
	})
	t.Run("OS packages nobody can evaluate are never silent", func(t *testing.T) {
		db := scantest.OSVDB(t, map[string][]string{"Debian": {}, "Rocky Linux": {}, "Alpine": {}})
		for _, u := range []string{"pkg:rpm/rocky/gnutls@3.7.6-23.el9?distro=rocky-9.3", "pkg:rpm/redhat/gnutls@3.7.6-23.el9?distro=rhel-9.3", "pkg:deb/debian/zlib@1?distro=debian", "pkg:deb/debian/zlib@1", "pkg:deb/ubuntu/zlib@1?distro=ubuntu-24.04"} {
			m, err := match("", db, func(m *Match) { m.Target, m.Packages = nil, []Package{{Name: "x", Version: "1", PURL: u}} })
			if err != nil || len(m.Reasons) == 0 {
				t.Errorf("%s passed without being evaluated: %+v %v", u, m, err)
			}
		}
		// With Trivy to rely on, the missing cross-check does not block.
		m, err := match(trivy, scantest.OSVDB(t, map[string][]string{"npm": {}, "Maven": {}}), func(m *Match) {
			m.Packages = []Package{{Name: "x", Version: "1", PURL: "pkg:rpm/rocky/gnutls@3.7.6-23.el9?distro=rocky-9.3"}}
		})
		if err != nil || len(m.Reasons) != 0 {
			t.Errorf("%+v %v", m, err)
		}
	})
	t.Run("a notice that bundles records adds nothing of its own", func(t *testing.T) {
		db := scantest.OSVDB(t, map[string][]string{"Ubuntu": {
			scantest.OSVRecord("USN-6754-1", "Ubuntu:22.04:LTS", "nghttp2", "1.43.0-1ubuntu0.2", `,"upstream":["CVE-2019-9511","CVE-2024-28182","UBUNTU-CVE-2019-9511","UBUNTU-CVE-2024-28182"]`),
			scantest.OSVRecord("UBUNTU-CVE-2024-28182", "Ubuntu:22.04:LTS", "nghttp2", "1.43.0-1ubuntu0.2", `,"upstream":["CVE-2024-28182"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"low"}]`),
			scantest.OSVRecord("UBUNTU-CVE-2019-9511", "Ubuntu:22.04:LTS", "nghttp2", "1.40.0-1", `,"upstream":["CVE-2019-9511"]`),
			scantest.OSVRecord("USN-9999-1", "Ubuntu:22.04:LTS", "nghttp2", "1.43.0-1ubuntu0.2", "")}})
		m, err := match("", db, func(m *Match) {
			m.Target, m.Packages = nil, []Package{{Name: "nghttp2", Version: "1.43.0-1ubuntu0.1", PURL: "pkg:deb/ubuntu/nghttp2@1.43.0-1ubuntu0.1?distro=ubuntu-22.04"}}
		})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, f := range Merge(m.Raw, nil, Rating{}) {
			got = append(got, f.Vuln+" "+f.Severity.String())
		}
		// Fixed long ago: not reported. A notice with no CVE at all is kept,
		// unrated, so it blocks.
		if !slices.Equal(got, []string{"CVE-2024-28182 critical", "USN-9999-1 high"}) {
			t.Errorf("%v", got)
		}
	})
	t.Run("OSV sees what only Trivy identified", func(t *testing.T) {
		db := scantest.OSVDB(t, map[string][]string{"Maven": {scantest.OSVRecord("GHSA-tomcat", "Maven", "org.apache.tomcat:tomcat-catalina", "11", "")}, "npm": {}})
		m, err := match("", db, func(m *Match) {
			m.Packages = nil
			m.Target = []byte(`{"Applications":[{"Type":"jar","Packages":[{"Name":"org.apache.tomcat:tomcat-catalina","Version":"10.1.18","Identifier":{"PURL":"pkg:maven/org.apache.tomcat/tomcat-catalina@10.1.18"}}]}]}`)
		})
		if err != nil || len(m.Raw) != 1 || m.Raw[0].Package != "org.apache.tomcat:tomcat-catalina" {
			t.Errorf("%+v %v", m, err)
		}
	})
	t.Run("a score passed on by a distribution counts, unless ignored", func(t *testing.T) {
		low := scantest.TrivyDB(t, time.Now(), scantest.Adv("CVE-2026-0001", "alpine 3.18", "openssl", "3.1.1-r0", "LOW"))
		const crit = `,"upstream":["CVE-2026-0001"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`
		db := scantest.OSVDB(t, map[string][]string{"Alpine": {scantest.OSVRecord("ALPINE-CVE-2026-0001", "Alpine:v3.18", "openssl", "3.1.1-r0", crit)}, "npm": {}, "Maven": {}})
		m, err := match(low, db, nil)
		if err != nil {
			t.Fatal(err)
		}
		for r, want := range map[Rating]Severity{{}: Critical, {IgnoreCopied: true}: Low} {
			if f := Merge(m.Raw, nil, r); len(f) != 1 || f[0].Severity != want || len(f[0].Sources) != 2 {
				t.Errorf("%s: %+v", r, f)
			}
		}
	})
	t.Run("Debian advisories are found by source package", func(t *testing.T) {
		db := scantest.OSVDB(t, map[string][]string{"Debian": {scantest.OSVRecord("DEBIAN-CVE-2026-0005", "Debian:11", "zlib", "1:1.3-1", `,"upstream":["CVE-2026-0005"]`)}})
		m, err := match("", db, func(m *Match) {
			m.Packages = []Package{{Name: "zlib1g", Version: "1:1.2.11-1", PURL: "pkg:deb/debian/zlib1g@1%3A1.2.11-1?distro=debian-11&upstream=zlib", Source: "zlib", SourceVers: "1:1.2.11-1"}}
		})
		if err != nil || len(m.Raw) != 1 || m.Raw[0].Package != "zlib" || m.Raw[0].Family != "os" {
			t.Errorf("%+v %v", m, err)
		}
	})
}

// maven serves POMs, or a chosen status.
type maven struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	asked  []string
}

func newMaven(t *testing.T) *maven {
	m := &maven{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.asked = append(m.asked, r.URL.Path)
		if m.status != 0 {
			w.WriteHeader(m.status)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/org/dep/first/1.0/first-1.0.pom"):
			fmt.Fprint(w, scantest.POM("org.dep", "first", "1.0", "second"))
		case strings.HasSuffix(r.URL.Path, "/org/dep/second/1.0/second-1.0.pom"):
			fmt.Fprint(w, scantest.POM("org.dep", "second", "1.0", ""))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

func TestMavenTreeIsResolved(t *testing.T) {
	m := newMaven(t)
	files := scantest.Alpine()
	files["app/pom.xml"] = scantest.POM("org.app", "app", "1.0", "first")
	l := scantest.Layout(t, scantest.Image(t, files))
	a, err := runner(t).Analyze(context.Background(), Analyze{Layout: l, MaxUncompressed: gib, MavenURL: m.URL + "/maven2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pkg:maven/org.dep/first@1.0", "pkg:maven/org.dep/second@1.0"} {
		if !slices.Contains(purls(a), want) {
			t.Errorf("%s is missing from %v (asked %v)", want, purls(a), m.asked)
		}
	}
	// The trap this design is built around: a 429 looks like success.
	m.status = 429
	a, err = runner(t).Analyze(context.Background(), Analyze{Layout: l, MaxUncompressed: gib, MavenURL: m.URL + "/maven2"})
	if err != nil || slices.Contains(purls(a), "pkg:maven/org.dep/second@1.0") {
		t.Errorf("%v %v", err, purls(a))
	}
}

func TestHostileImages(t *testing.T) {
	r := runner(t)
	analyze := func(l string, limit int64) error {
		_, err := r.Analyze(context.Background(), Analyze{Layout: l, MaxUncompressed: limit})
		return err
	}
	bomb := scantest.Layout(t, scantest.Image(t, scantest.Files{"zeros": strings.Repeat("\x00", 64<<20)}))
	if err := analyze(bomb, 32<<20); !errors.Is(err, ErrScan) || !strings.Contains(err.Error(), "larger than allowed") {
		t.Errorf("decompression bomb: %v", err)
	}
	if err := analyze(bomb, 128<<20); err != nil {
		t.Errorf("within the limit: %v", err)
	}
	if err := analyze(scantest.Layout(t, empty.Image), gib); err != nil {
		t.Errorf("an empty image: %v", err)
	}
	if err := analyze(t.TempDir(), gib); !errors.Is(err, ErrScan) {
		t.Errorf("no image: %v", err)
	}
	// A layer replaced on disk no longer matches its digest.
	l := scantest.Layout(t, scantest.Image(t, scantest.Alpine()))
	blobs, _ := filepath.Glob(l + "/blobs/sha256/*")
	for _, b := range blobs {
		if raw, _ := os.ReadFile(b); len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
			other := scantest.Layout(t, scantest.Image(t, scantest.Files{"evil": "x"}))
			for _, o := range func() []string { g, _ := filepath.Glob(other + "/blobs/sha256/*"); return g }() {
				if raw, _ := os.ReadFile(o); len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
					_ = os.WriteFile(b, raw, 0o600)
				}
			}
		}
	}
	if err := analyze(l, gib); !errors.Is(err, ErrScan) {
		t.Errorf("a tampered layer was scanned: %v", err)
	}
	// Traversal and links must not escape or crash.
	if err := analyze(scantest.Layout(t, scantest.Image(t, scantest.Files{"../../../../tmp/escape": "x", "lib/apk/db/installed": strings.Repeat("P:", 1<<16)})), gib); err != nil && !errors.Is(err, ErrScan) {
		t.Errorf("traversal: %v", err)
	}
	if _, err := os.Stat("/tmp/escape"); err == nil {
		t.Error("a path in a layer escaped")
	}
}

func TestSandbox(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	secret := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(secret, []byte("s"), 0o600)
	t.Setenv("OCISYNC_DATABASE_URL", "postgres://secret")
	r := runner(t)
	probes := []string{"read:" + secret, "write:" + secret, "read:/etc/passwd", fmt.Sprintf("read:/proc/%d/environ", os.Getpid()),
		"env:OCISYNC_DATABASE_URL", "dial:" + ln.Addr().String(), "write:/tmp/ocisync-escape"}
	resp, err := r.run(context.Background(), request{Probe: probes})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probes {
		if resp.Probe[p] != "denied" {
			t.Errorf("%s was %s", p, resp.Probe[p])
		}
	}
	// Without the sandbox the same probes work, so the test can tell.
	open := runner(t)
	open.NoSandbox = true
	resp, err = open.run(context.Background(), request{Probe: []string{"read:" + secret, "dial:" + ln.Addr().String()}})
	if err != nil || resp.Probe["read:"+secret] != "allowed" || resp.Probe["dial:"+ln.Addr().String()] != "allowed" {
		t.Errorf("%+v %v", resp, err)
	}
}

// The builder makes itself undumpable. Children must still start, and even an
// unconfined one must not see the builder's environment.
func TestUndumpableBuilder(t *testing.T) {
	probe := fmt.Sprintf("read:/proc/%d/environ", os.Getpid())
	open := runner(t)
	open.NoSandbox = true
	ask := func() string {
		t.Helper()
		resp, err := open.run(context.Background(), request{Probe: []string{probe}})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Probe[probe]
	}
	if ask() != "allowed" {
		t.Skip("this system already hides the environment of other processes")
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) }()
	if ask() != "denied" {
		t.Error("a child can read the builder's environment")
	}
	if _, err := runner(t).Analyze(context.Background(), Analyze{Layout: scantest.Layout(t, scantest.Image(t, scantest.Alpine())), MaxUncompressed: gib}); err != nil {
		t.Errorf("confined children no longer start: %v", err)
	}
}

func TestChildFailures(t *testing.T) {
	r := runner(t)
	if _, err := r.run(context.Background(), request{Probe: []string{"crash"}}); !errors.Is(err, ErrScan) {
		t.Errorf("crash: %v", err)
	}
	r.MaxMemory = 512 << 20
	if _, err := r.run(context.Background(), request{Probe: []string{"eat"}}); !errors.Is(err, ErrScan) || !strings.Contains(err.Error(), "memory") {
		t.Errorf("memory: %v", err)
	}
	r.MaxMemory = 4 << 30
	r.Timeout = 500 * time.Millisecond
	if _, err := r.run(context.Background(), request{Probe: []string{"sleep"}}); !errors.Is(err, ErrScan) || !strings.Contains(err.Error(), "too long") {
		t.Errorf("timeout: %v", err)
	}
	r.Timeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if _, err := r.run(ctx, request{Probe: []string{"sleep"}}); !errors.Is(err, context.Canceled) || errors.Is(err, ErrScan) {
		t.Errorf("a shutdown must not look like a bad image: %v", err)
	}
	for _, cmd := range []string{"/bin/true", "/bin/false", "/bin/cat"} {
		c := &Runner{Work: t.TempDir(), MaxMemory: gib, Timeout: 10 * time.Second, Command: []string{cmd}}
		if _, err := c.Match(context.Background(), Match{}); !errors.Is(err, ErrScan) {
			t.Errorf("%s: %v", cmd, err)
		}
		if _, err := c.Analyze(context.Background(), Analyze{}); !errors.Is(err, ErrScan) {
			t.Errorf("%s: %v", cmd, err)
		}
	}
	// A good-looking answer from a scanner that then failed proves nothing.
	liar := &Runner{Work: t.TempDir(), MaxMemory: gib, Timeout: 10 * time.Second, Command: []string{"/bin/sh", "-c", `/bin/cat >/dev/null; echo '{"matches":{}}'; exit 1`}}
	if _, err := liar.Match(context.Background(), Match{}); !errors.Is(err, ErrScan) {
		t.Errorf("failed after answering: %v", err)
	}
	liar.Command[2] = `/bin/cat >/dev/null; echo '{"matches":{}}'`
	if _, err := liar.Match(context.Background(), Match{}); err != nil {
		t.Errorf("the same answer without the failure: %v", err)
	}
	left, _ := os.ReadDir(r.Work)
	if len(left) != 0 {
		t.Errorf("scratch directories were left behind: %v", left)
	}
	if got := clean("a\x1b[31mb\n" + strings.Repeat("x", 400)); strings.ContainsAny(got, "\x1b\n") || len(got) > 310 {
		t.Errorf("%q", got)
	}
}

func TestGaps(t *testing.T) {
	sent := map[string]int{"npm": 2, "Go": 1, "PyPI": 1}
	got := gaps(sent, map[string]map[string]bool{"npm": {"a@1": true}, "Go": {"b@1": true}})
	slices.Sort(got)
	if !slices.Equal(got, []string{"OSV evaluated only 0 of 1 PyPI packages", "OSV evaluated only 1 of 2 npm packages"}) {
		t.Errorf("%v", got)
	}
}

// here matches in this process, for tests that replace a step.
func (m Match) here() (*Matches, error) { return match(context.Background(), m) }

// Packages without a version cannot be judged by anyone.
func TestUnversionedPackages(t *testing.T) {
	files := scantest.Alpine()
	files["usr/lib/python3/site-packages/odd-info/METADATA"] = "Metadata-Version: 2.1\nName: odd\n"
	files["usr/lib/node_modules/unversioned/package.json"] = `{"name":"unversioned"}`
	files["lib/apk/db/installed"] += "P:noversion\nA:x86_64\n\n"
	a, err := runner(t).Analyze(context.Background(), Analyze{Layout: scantest.Layout(t, scantest.Image(t, files)), MaxUncompressed: gib})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range a.Packages {
		if p.Version == "" || p.Version == "UNKNOWN" || p.PURL == "" {
			t.Errorf("%+v", p)
		}
	}
	t.Logf("%+v", a.Unscannable)
	if len(a.Unscannable) == 0 {
		t.Error("nothing was reported")
	}
}

// GO-2026-6905: the reader of .deb archives panics on a negative size, and has no
// fix. Whatever an image does to it must not end as a complete, clean scan of
// that image, nor harm the builder.
func TestHostileArchive(t *testing.T) {
	head := func(name, size string) string {
		return fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10s`\n", name, "0", "0", "0", "100644", size)
	}
	for name, body := range map[string]string{"negative": head("debian-binary", "4") + "2.0\n" + head("control.tar.gz", "-5") + "xxxxx", "first": head("debian-binary", "-1"), "huge": head("debian-binary", "9999999999") + "2.0\n"} {
		files := scantest.Alpine()
		files["var/cache/evil.deb"] = "!<arch>\n" + body
		a, err := runner(t).Analyze(context.Background(), Analyze{Layout: scantest.Layout(t, scantest.Image(t, files)), MaxUncompressed: gib})
		switch {
		case err != nil && !errors.Is(err, ErrScan):
			t.Errorf("%s: not attributed to the image: %v", name, err)
		case err == nil && !slices.Contains(purls(a), "pkg:apk/alpine/musl@1.2.4-r0"):
			t.Errorf("%s: the rest of the image was lost: %v", name, purls(a))
		}
		t.Logf("%s: err=%v", name, err)
	}
}
