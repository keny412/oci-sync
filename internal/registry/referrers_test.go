// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestChartDownload(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{} // host and path to Authorization
	note := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen[r.Host+r.URL.Path] = r.Header.Get("Authorization")
	}
	cdn := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { note(r); fmt.Fprint(w, "cdn") }))
	defer cdn.Close()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note(r)
		switch r.URL.Path {
		case "/charts/index.yaml":
			fmt.Fprint(w, "apiVersion: v1\nentries:\n  app:\n")
			for v, u := range map[string]string{"1.0.0": "app-1.0.0.tgz", "1.1.0": srv.URL + "/elsewhere/app.tgz", "1.2.0": cdn.URL + "/app.tgz", "2.0.0": "http://insecure.example/app.tgz",
				"2.1.0": "oci://x.example/app", "2.2.0": "https://u:p@x.example/app.tgz", "3.0.0": "big.tgz", "3.1.0": "denied.tgz", "3.2.0": "gone.tgz", "3.3.0": "redirect.tgz"} {
				fmt.Fprintf(w, "  - {apiVersion: v2, name: app, version: %s, urls: [%q]}\n", v, u)
			}
		case "/charts/app-1.0.0.tgz", "/elsewhere/app.tgz":
			fmt.Fprint(w, "chart")
		case "/charts/big.tgz":
			_, _ = w.Write(make([]byte, MaxChart+1))
		case "/charts/denied.tgz":
			w.WriteHeader(403)
		case "/charts/redirect.tgz":
			http.Redirect(w, r, cdn.URL+"/redirected.tgz", http.StatusFound)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c, m := connector()
	res, err := c.Resolve(ctxT(t), row(Connection{Type: Helm, URL: srv.URL + "/charts", Auth: AuthBasic, Username: "u", Direct: true, CA: caPEM(srv, cdn)}, m.add("p")))
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"1.0.0": "chart", "1.1.0": "chart", "1.2.0": "cdn", "3.3.0": "cdn"} {
		if b, err := res.Chart(ctxT(t), "app", v); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", v, b, err)
		}
	}
	for v, want := range map[string]string{"2.0.0": "no https address", "2.1.0": "no https address", "2.2.0": "no https address", "3.0.0": "larger than allowed", "3.1.0": "denied", "3.2.0": "does not exist", "9.9.9": "no longer exists"} {
		if _, err := res.Chart(ctxT(t), "app", v); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", v, err, want)
		}
	}
	host := strings.TrimPrefix(srv.URL, "https://")
	for path, want := range map[string]bool{host + "/charts/app-1.0.0.tgz": true, host + "/elsewhere/app.tgz": true} {
		if (seen[path] != "") != want {
			t.Errorf("%s: credential sent: %v", path, !want)
		}
	}
	for _, p := range []string{"/app.tgz", "/redirected.tgz"} {
		if a, ok := seen[strings.TrimPrefix(cdn.URL, "https://")+p]; !ok || a != "" {
			t.Errorf("the credential reached another host: %q", a)
		}
	}
	oci := newFake(t)
	r, err := c.Resolve(ctxT(t), row(oci.conn(AuthAnonymous), nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Chart(ctxT(t), "app", "1.0.0"); err == nil {
		t.Error("an OCI registry served a classic chart")
	}
}

func TestReferrers(t *testing.T) {
	count, status := 3, 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/referrers/") {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
		w.WriteHeader(status)
		var list []string
		for i := range count {
			list = append(list, fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"a/b","digest":"%s","size":2}`, digest(fmt.Sprint(i))))
		}
		fmt.Fprintf(w, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[%s]}`, strings.Join(list, ","))
	}))
	defer srv.Close()
	c, _ := connector()
	open := func() *Resolver {
		r, err := c.Resolve(ctxT(t), row(Connection{Type: OCI, URL: strings.TrimPrefix(srv.URL, "https://"), Auth: AuthAnonymous, Direct: true, CA: caPEM(srv)}, nil))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if l, err := open().Referrers(ctxT(t), "team/app", digest("x")); err != nil || len(l) != 3 || l[0].ArtifactType != "a/b" {
		t.Errorf("%v %v", l, err)
	}
	// A list cut short could hide the signature that matters.
	count = maxReferrers + 1
	if _, err := open().Referrers(ctxT(t), "team/app", digest("x")); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("%v", err)
	}
	status, count = 404, 0
	if l, err := open().Referrers(ctxT(t), "team/app", digest("x")); err != nil || len(l) != 0 {
		t.Errorf("%v %v", l, err)
	}
}

func TestImageName(t *testing.T) {
	for want, c := range map[string]Connection{"docker.io/library/nginx": {Type: OCI, URL: "docker.io"}, "charts.example/stable/library/nginx": {Type: Helm, URL: "https://charts.example/stable"}} {
		if got := Image(c, "library/nginx"); got != want {
			t.Error(got)
		}
	}
}

func TestDestination(t *testing.T) {
	for _, c := range [][3]string{
		{"docker.io", "library/busybox", "test/hub/busybox"},
		{"docker.io", "repo/image", "test/hub/repo/image"},
		{"docker.io", "library/a/b", "test/hub/library/a/b"},
		{"docker.io", "mylibrary/busybox", "test/hub/mylibrary/busybox"},
		{"docker.io", "repo/library/busybox", "test/hub/repo/library/busybox"},
		{"harbor.example", "library/busybox", "test/hub/library/busybox"}, // a project there, next to others
		{"https://charts.example/stable", "app", "test/hub/app"},
	} {
		if got := Destination("test", "hub", c[0], c[1]); got != c[2] {
			t.Errorf("%s/%s: %s, want %s", c[0], c[1], got, c[2])
		}
	}
}

// A name is used as written. The client would add library/ to a short one.
func TestNoExpansion(t *testing.T) {
	for _, c := range []struct {
		kind, url, repo string
		ok              bool
	}{
		{OCI, "docker.io", "busybox", false},
		{OCI, "docker.io", "library/busybox", true},
		{OCI, "docker.io", "repo/image", true},
		{OCI, "quay.example", "busybox", true},
		{Helm, "https://charts.example/stable", "app", true},
	} {
		err := ValidRepository(c.kind, c.url, c.repo)
		if (err == nil) != c.ok || err != nil && !strings.Contains(err.Error(), "use library/"+c.repo) {
			t.Errorf("%s/%s: %v", c.url, c.repo, err)
		}
		if c.kind == Helm {
			continue
		}
		s := &session{conn: Connection{Type: c.kind, URL: c.url}}
		r, err := s.ref(c.repo)
		if (err == nil) != c.ok || c.ok && (r.Registry != c.url || r.Repository != c.repo) {
			t.Errorf("%s/%s: %s/%s, %v", c.url, c.repo, r.Registry, r.Repository, err)
		}
	}
}
