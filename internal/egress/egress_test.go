// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func caOf(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

func TestCheckAddr(t *testing.T) {
	f := &Factory{}
	for addr, want := range map[string]struct{ public, private bool }{
		"8.8.8.8": {true, true}, "2606:4700::1111": {true, true},
		"10.1.2.3": {false, true}, "192.168.1.1": {false, true}, "172.16.0.1": {false, true}, "fd12::1": {false, true},
		"127.0.0.1": {}, "::1": {}, "169.254.169.254": {}, "fe80::1": {}, "fd00:ec2::254": {}, "100.100.100.200": {},
		"0.0.0.0": {}, "0.1.2.3": {}, "224.0.0.1": {}, "255.255.255.255": {}, "240.0.0.1": {},
		"::ffff:169.254.169.254": {}, "::ffff:127.0.0.1": {}, "::ffff:100.100.100.200": {}, "::ffff:0.1.2.3": {}, "64:ff9b::a9fe:a9fe": {}, "2002:7f00:1::": {}, "::": {},
	} {
		a := netip.MustParseAddr(addr)
		if got := f.CheckAddr(a, false) == nil; got != want.public {
			t.Errorf("%s: allowed=%v", addr, got)
		}
		if got := f.CheckAddr(a, true) == nil; got != want.private {
			t.Errorf("%s with private allowed: allowed=%v", addr, got)
		}
	}
}

func TestClientRefusals(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	strict := &Factory{}
	open := (&Factory{}).AllowLoopbackForTests()
	get := func(f *Factory, o Options, u string) error {
		c, err := f.Client(o)
		if err != nil {
			return err
		}
		resp, err := c.Get(u)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	ca := caOf(srv)
	port := srv.Listener.Addr().(interface{ String() string }).String()
	port = port[strings.LastIndex(port, ":"):]

	if err := get(open, Options{Direct: true, CA: ca}, srv.URL); err != nil {
		t.Errorf("a good request failed: %v", err)
	}
	if err := get(strict, Options{Direct: true, CA: ca, AllowPrivate: true}, srv.URL); !errors.Is(err, ErrBlocked) {
		t.Errorf("loopback: %v", err)
	}
	if err := get(strict, Options{Direct: true, CA: ca}, "https://localhost"+port); !errors.Is(err, ErrBlocked) {
		t.Errorf("localhost: %v", err)
	}
	// A name that resolves to loopback is caught at connect time.
	c, err := strict.Client(Options{Direct: true, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.t.base.DialContext(t.Context(), "tcp", "127.0.0.1"+port); !errors.Is(err, ErrBlocked) {
		t.Errorf("dial: %v", err)
	}
	if err := get(open, Options{Direct: true, CA: ca}, strings.Replace(srv.URL, "https", "http", 1)); !errors.Is(err, ErrNotHTTPS) {
		t.Errorf("http: %v", err)
	}
	if err := get(open, Options{Direct: true}, srv.URL); err == nil {
		t.Error("an untrusted certificate was accepted")
	}
	if err := get(open, Options{}, srv.URL); !errors.Is(err, ErrNoProxy) {
		t.Errorf("missing proxy fell back to direct: %v", err)
	}
	if _, err := open.Client(Options{Direct: true, CA: []byte("junk")}); err == nil {
		t.Error("a bad CA was accepted")
	}
}

func TestRedirects(t *testing.T) {
	var target string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, 302) }))
	defer srv.Close()
	f := (&Factory{}).AllowLoopbackForTests()
	for u, want := range map[string]error{"http://example.com/": ErrNotHTTPS, "https://169.254.169.254/latest": ErrBlocked, "https://10.0.0.1/": ErrBlocked} {
		target = u
		c, err := f.Client(Options{Direct: true, CA: caOf(srv)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Get(srv.URL); !errors.Is(err, want) {
			t.Errorf("redirect to %s: %v", u, err)
		}
	}
}

func TestByteBudgetSpansRequests(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 600)) }))
	defer srv.Close()
	c, err := (&Factory{}).AllowLoopbackForTests().Client(Options{Direct: true, CA: caOf(srv), MaxBytes: 1000})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{nil, ErrTooLarge} {
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if !errors.Is(err, want) {
			t.Errorf("request %d: %v", i, err)
		}
	}
}

func TestCredentialsStayHome(t *testing.T) {
	var leaked int
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked++
		}
	}))
	defer other.Close()
	realm := ""
	home := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if realm != "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="x"`)
			w.WriteHeader(401)
		}
	}))
	defer home.Close()
	hu, _ := url.Parse(home.URL)
	c, err := (&Factory{}).AllowLoopbackForTests().Client(Options{Direct: true, CA: append(caOf(home), caOf(other)...), CredentialHost: hu.Host})
	if err != nil {
		t.Fatal(err)
	}
	do := func(u string) error {
		r, _ := http.NewRequest("GET", u, nil)
		r.SetBasicAuth("u", "p")
		resp, err := c.Do(r)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := do(home.URL); err != nil {
		t.Errorf("home: %v", err)
	}
	if err := do(other.URL); !errors.Is(err, ErrCredential) || leaked != 0 {
		t.Errorf("other host: %v, leaked %d", err, leaked)
	}
	realm = other.URL + "/token" // the registry itself names it as token service
	_ = do(home.URL)
	if err := do(other.URL + "/token"); err != nil || leaked != 1 {
		t.Errorf("token service: %v, %d", err, leaked)
	}
	// A redirect is followed, without the credentials.
	plain, hits := 0, 0
	cdn := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if hits++; r.Header.Get("Authorization") == "" {
			plain++
		}
	}))
	defer cdn.Close()
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, cdn.URL, 307) }))
	defer redirecting.Close()
	ru, _ := url.Parse(redirecting.URL)
	rc, err := (&Factory{}).AllowLoopbackForTests().Client(Options{Direct: true, CA: append(caOf(cdn), caOf(redirecting)...), CredentialHost: ru.Host})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", redirecting.URL, nil)
	req.SetBasicAuth("u", "p")
	if resp, err := rc.Do(req); err != nil || hits != 1 || plain != 1 {
		t.Errorf("redirect: %v, hits %d, without credentials %d", err, hits, plain)
	} else {
		resp.Body.Close()
	}
	if got := c.Hosts(); len(got) != 2 {
		t.Errorf("hosts: %v", got)
	}
}

func TestProxy(t *testing.T) {
	var via []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		via = append(via, r.Method+" "+r.Host)
		w.WriteHeader(502)
	}))
	defer proxy.Close()
	f, err := NewFactory(proxy.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.Client(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("https://registry.example/v2/"); err == nil || len(via) != 1 || via[0] != "CONNECT registry.example:443" {
		t.Errorf("%v %v", via, err)
	}
	if _, err := c.Get("https://169.254.169.254/"); !errors.Is(err, ErrBlocked) || len(via) != 1 {
		t.Errorf("metadata through the proxy: %v %v", via, err)
	}
	if _, err := NewFactory("ftp://user:hunter2@x", nil); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("got %v", err)
	}
}

func TestRealmHost(t *testing.T) {
	for h, want := range map[string]string{
		`Bearer realm="https://Auth.example:8443/token",service="x"`: "auth.example:8443",
		`bearer service="x",realm="https://auth.example/t"`:          "auth.example",
		`Bearer realm="http://auth.example/token"`:                   "",
		`Basic realm="https://auth.example"`:                         "",
		`Bearer realm="https://unterminated`:                         "",
		``:                                                           "",
	} {
		if got := realmHost(h); got != want {
			t.Errorf("%s: %q", h, got)
		}
	}
}
