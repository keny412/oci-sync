// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const pom = "/org/a/b/1.0/b-1.0.pom"

func TestProxy(t *testing.T) {
	var status, hits atomic.Int32
	var body atomic.Value
	body.Store("<project/>")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if s := status.Load(); s != 0 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(int(s))
			return
		}
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	defer up.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "second") }))
	defer second.Close()
	run := func(p *Proxy, path string) (int, string, []string) {
		s, err := p.Open()
		if err != nil {
			t.Fatal(err)
		}
		code, b := get(t, s.URL+path)
		return code, b, s.Close()
	}
	fresh := func(mirrors ...string) *Proxy { return &Proxy{Mirrors: mirrors, Client: http.DefaultClient} }

	p := fresh(up.URL + "/maven2/")
	if code, b, fail := run(p, pom); code != 200 || b != "<project/>" || len(fail) != 0 {
		t.Errorf("%d %q %v", code, b, fail)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("%d requests", n)
	}
	if _, b, _ := run(p, pom); b != "<project/>" || hits.Load() != 1 {
		t.Error("the POM was not cached between scans")
	}
	// Every failure is reported to the scan, whatever syft makes of it.
	for s, want := range map[int32]string{429: "429", 503: "503", 401: "401", 403: "403", 301: "cannot be reached"} {
		status.Store(s)
		code, b, fail := run(fresh(up.URL), pom)
		if code != http.StatusBadGateway || b != "" || len(fail) != 1 || (!strings.Contains(fail[0], want) && s != 301) {
			t.Errorf("%d: %d %q %v", s, code, b, fail)
		}
	}
	status.Store(404)
	if code, _, fail := run(fresh(up.URL), pom); code != 404 || len(fail) != 0 {
		t.Errorf("404: %d %v", code, fail)
	}
	if _, b, fail := run(fresh(up.URL, second.URL), pom); b != "second" || len(fail) != 0 {
		t.Errorf("second mirror: %q %v", b, fail)
	}
	status.Store(429)
	if code, b, fail := run(fresh(up.URL, second.URL), pom); code != 502 || b != "" || len(fail) != 1 {
		t.Errorf("a rate limit was hidden by another mirror: %d %q %v", code, b, fail)
	}
	status.Store(0)
	for name, v := range map[string]string{"empty": "", "huge": strings.Repeat("x", maxPOM+1)} {
		body.Store(v)
		if code, _, fail := run(fresh(up.URL), pom); code != 502 || len(fail) != 1 {
			t.Errorf("%s: %d %v", name, code, fail)
		}
	}
	dead := httptest.NewServer(nil)
	dead.Close()
	if code, _, fail := run(fresh(dead.URL), pom); code != 502 || len(fail) != 1 || strings.Contains(fail[0], dead.URL) {
		t.Errorf("unreachable: %d %v", code, fail)
	}
}

// The child is untrusted: the proxy must not become a way out.
func TestProxyServesOnlyPOMs(t *testing.T) {
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		_, _ = io.WriteString(w, "x")
	}))
	defer up.Close()
	s, err := (&Proxy{Mirrors: []string{up.URL}, Client: http.DefaultClient}).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	root := s.URL[:strings.Index(s.URL[7:], "/")+7]
	for _, u := range []string{s.URL + "/org/a/b/1.0/b-1.0.jar", s.URL + "/a.pom", s.URL + "/org/a/../../../x/b/1.0/b.pom", s.URL + "/org/a/b/1.0/b.pom%2f..%2fsecret",
		root + "/maven2" + pom, root + "/guess/maven2" + pom, s.URL + "/org/a/b/1.0/b.pom?x=http://evil"} {
		code, _ := get(t, u)
		if code == 200 && !strings.HasSuffix(u, "?x=http://evil") {
			t.Errorf("%s was served", u)
		}
	}
	if !slices.Equal(seen, []string{"/org/a/b/1.0/b.pom"}) {
		t.Errorf("upstream saw %v", seen)
	}
	resp, err := http.Post(s.URL+pom, "", strings.NewReader("data"))
	if err != nil || resp.StatusCode != 404 || len(seen) != 1 {
		t.Errorf("POST: %v %v", resp.StatusCode, err)
	}
}
