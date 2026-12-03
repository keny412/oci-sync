// SPDX-License-Identifier: Apache-2.0

package ui

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

var files = fstest.MapFS{"index.html": {Data: []byte(`<meta name="csp-nonce" content="__CSP_NONCE__"><script src="/assets/a-1.js"></script>`)}, "assets/a-1.js": {Data: []byte("js")},
	"assets/a-1.css": {Data: []byte("css")}, "favicon.svg": {Data: []byte("<svg/>")}, ".keep": {Data: []byte("x")}}

func get(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func TestHandler(t *testing.T) {
	h, err := handler(files, true)
	if err != nil {
		t.Fatal(err)
	}
	nonces := map[string]bool{}
	for _, p := range []string{"/", "/p/x/rules", "/platform/audit", "/index.html", "/.keep", "/../../etc/passwd", "/assets/../../x", "/p/a.js"} {
		w := get(t, h, "GET", p)
		n := regexp.MustCompile(`content="([A-Za-z0-9_-]{24})"`).FindStringSubmatch(w.Body.String())
		if w.Code != 200 || n == nil {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "style-src 'self' 'nonce-"+n[1]+"'") || strings.Contains(csp, "unsafe") || strings.Contains(csp, "http") || strings.Contains(csp, "*") || !strings.HasPrefix(csp, "default-src 'none'") {
			t.Errorf("%s: %s", p, csp)
		}
		// The nonce is for styles. Scripts come from this server only.
		if !strings.Contains(csp, "script-src 'self';") {
			t.Errorf("%s: %s", p, csp)
		}
		if nonces[n[1]] {
			t.Error("a nonce was used twice")
		}
		nonces[n[1]] = true
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Strict-Transport-Security") == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %v", p, w.Header())
		}
	}
	if w := get(t, h, "GET", "/assets/a-1.js"); w.Body.String() != "js" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("%v %s", w.Header(), w.Body)
	}
	if w := get(t, h, "GET", "/assets/a-1.css"); !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("%v", w.Header())
	}
	big := fstest.MapFS{"index.html": files["index.html"], "assets/b.js": {Data: bytes.Repeat([]byte("abc"), 1000)}}
	hb, err := handler(big, true)
	if err != nil {
		t.Fatal(err)
	}
	for enc, want := range map[string]bool{"": false, "gzip": true, "br, gzip;q=0.5": true, "gzip;q=0": false, "gzip; q=0.0": false, "br": false, "xgzip": false, "gzip;q=x": false} {
		for path, can := range map[string]bool{"/assets/b.js": true, "/": false} {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Accept-Encoding", enc)
			w := httptest.NewRecorder()
			hb.ServeHTTP(w, r)
			if got := w.Header().Get("Content-Encoding") == "gzip"; got != (want && can) {
				t.Errorf("%s %q: compressed %v", path, enc, got)
			} else if got {
				z, err := gzip.NewReader(w.Body)
				if err != nil {
					t.Fatal(err)
				}
				if b, _ := io.ReadAll(z); len(b) != 3000 {
					t.Errorf("%d bytes", len(b))
				}
			} else if can && (w.Body.Len() != 3000 || w.Header().Get("Vary") != "Accept-Encoding") {
				t.Errorf("%d bytes, %v", w.Body.Len(), w.Header())
			}
		}
	}
	if w := get(t, h, "GET", "/favicon.svg"); w.Header().Get("Content-Type") != "image/svg+xml" || strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("%v", w.Header())
	}
	// After an upgrade an old page asks for scripts that are gone.
	if w := get(t, h, "GET", "/assets/a-0.js"); w.Code != 404 || strings.Contains(w.Body.String(), "<meta") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := get(t, h, "HEAD", "/"); w.Code != 200 || w.Body.Len() != 0 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if w := get(t, h, m, "/"); w.Code != 405 {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
	plain, _ := handler(files, false)
	if get(t, plain, "GET", "/").Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS over plain HTTP")
	}
	if _, err := handler(fstest.MapFS{}, true); err == nil {
		t.Error("a binary without the interface starts as if it had one")
	}
}

// What is embedded must be exactly what the page names, and nothing may come
// from another server.
func TestEmbedded(t *testing.T) {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		t.Fatal(err)
	}
	index, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		t.Skip("the interface was not built")
	}
	refs := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(string(index), -1)
	if len(refs) < 3 || strings.Count(string(index), placeholder) != 1 {
		t.Errorf("%s", index)
	}
	for _, r := range refs {
		if !strings.HasPrefix(r[1], "/") || strings.HasPrefix(r[1], "//") {
			t.Errorf("%s comes from elsewhere", r[1])
		} else if _, err := fs.Stat(sub, r[1][1:]); err != nil {
			t.Error(err)
		}
	}
	if strings.Contains(string(index), "<style") || regexp.MustCompile(`<script>|\son[a-z]+=`).Match(index) {
		t.Error("inline code, which the policy blocks")
	}
	_ = fs.WalkDir(sub, "assets", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := fs.ReadFile(sub, p)
		if strings.HasSuffix(p, ".css") && regexp.MustCompile(`url\(["']?(https?:)?//|@import`).Match(b) {
			t.Errorf("%s loads something from elsewhere", p)
		}
		if strings.HasSuffix(p, ".map") {
			t.Errorf("%s: a source map", p)
		}
		return nil
	})
}
