// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/db/gen"
	"ocisync/internal/dbtest"
	"ocisync/internal/egress"
	"ocisync/internal/secrets"
)

type memSecrets map[uuid.UUID][]byte

func (m memSecrets) SecretByID(_ context.Context, id uuid.UUID) ([]byte, error) {
	if ct, ok := m[id]; ok {
		return ct, nil
	}
	return nil, errors.New("no such secret")
}

// plain stands in for encryption, which has its own tests.
type plain struct{}

func (plain) Decrypt(_ context.Context, id string, ct []byte) ([]byte, error) {
	if pt, ok := bytes.CutPrefix(ct, []byte(id+":")); ok {
		return pt, nil
	}
	return nil, errors.New("wrong row")
}

func connector() (*Connector, memSecrets) {
	m := memSecrets{}
	return &Connector{Egress: (&egress.Factory{}).AllowLoopbackForTests(), Secrets: plain{}, Store: m}, m
}

func (m memSecrets) add(v string) *uuid.UUID {
	id := uuid.New()
	m[id] = []byte(id.String() + ":" + v)
	return &id
}

var _ secrets.Decrypter = plain{}

// fake is a small registry whose misbehaviour each test chooses.
type fake struct {
	*httptest.Server
	mu        sync.Mutex
	basic     string // "user:pass"; empty means open
	openRead  bool   // answers anonymous requests, but rejects bad credentials
	tags      []string
	page      int
	nextHost  string // host of the paging Link header
	blobHost  string // where blobs redirect
	realm     string // token service to name in the challenge
	tagStatus int
	huge      bool
	auth      []string // Authorization headers seen
}

func newFake(t *testing.T) *fake {
	f := &fake{tags: []string{"1.0", "1.1", "latest"}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) host() string { return strings.TrimPrefix(f.URL, "https://") }

func caPEM(servers ...*httptest.Server) string {
	var b bytes.Buffer
	for _, s := range servers {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	}
	return b.String()
}

const config = `{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`

func digest(s string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s))) }

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := r.Header.Get("Authorization")
	f.auth = append(f.auth, a)
	if f.realm != "" && a == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.realm+`",service="x"`)
		w.WriteHeader(401)
		return
	}
	if f.basic != "" && f.realm == "" && a != "Basic "+base64.StdEncoding.EncodeToString([]byte(f.basic)) && !(f.openRead && a == "") {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(401)
		return
	}
	man := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[]}`, digest(config), len(config))
	switch p := r.URL.Path; {
	case p == "/v2/":
	case strings.HasSuffix(p, "/tags/list"):
		if f.tagStatus != 0 {
			w.WriteHeader(f.tagStatus)
			return
		}
		if f.huge {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"name":"x","tags":["`)
			chunk := bytes.Repeat([]byte("a"), 1<<20)
			for range 200 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		start := 0
		if last := r.URL.Query().Get("last"); last != "" {
			start = slices.Index(f.tags, last) + 1
		}
		end := len(f.tags)
		if f.page > 0 && start+f.page < end {
			end = start + f.page
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?last=%s>; rel="next"`, f.nextHost, p, f.tags[end-1]))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "x", "tags": f.tags[start:end]})
	case strings.Contains(p, "/manifests/"):
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", digest(man))
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, man)
		}
	case strings.Contains(p, "/blobs/"):
		if f.blobHost != "" {
			http.Redirect(w, r, f.blobHost+"/blob", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, config)
	default:
		w.WriteHeader(404)
	}
}

func (f *fake) conn(auth string, also ...*httptest.Server) Connection {
	return Connection{Type: OCI, URL: f.host(), Auth: auth, Username: "u", Direct: true, CA: caPEM(append(also, f.Server)...)}
}

func row(c Connection, secret *uuid.UUID) gen.Registry {
	b, _ := json.Marshal(c)
	return gen.Registry{Connection: b, SecretID: secret}
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestTags(t *testing.T) {
	c, m := connector()
	f := newFake(t)
	f.basic = "u:p"
	for range 250 {
		f.tags = append(f.tags, fmt.Sprintf("v%03d", len(f.tags)))
	}
	f.page = 100
	tags, hosts, err := c.Tags(ctxT(t), row(f.conn(AuthBasic), m.add("p")), "library/nginx")
	if err != nil || len(tags) != 253 || !slices.IsSorted(tags) || !slices.Equal(hosts, []string{f.host()}) {
		t.Fatalf("%d tags, hosts %v, %v", len(tags), hosts, err)
	}

	var fail *Failure
	for status, want := range map[int]string{404: "not_found", 401: "denied", 403: "denied"} {
		f.tagStatus = status
		if _, _, err := c.Tags(ctxT(t), row(f.conn(AuthBasic), m.add("p")), "x"); !errors.As(err, &fail) || fail.Status != want {
			t.Errorf("status %d: %v", status, err)
		}
	}
	f.tagStatus = 0
	for _, repo := range []string{"../etc", "Upper", "a//b", "a:tag", "a@sha256:x", "a/../b", "http://x", "a b", strings.Repeat("a", 256)} {
		if _, _, err := c.Tags(ctxT(t), row(f.conn(AuthBasic), m.add("p")), repo); !errors.As(err, &fail) {
			t.Errorf("%q accepted: %v", repo, err)
		}
	}
	if _, _, err := c.Tags(ctxT(t), row(f.conn(AuthBasic), nil), "x"); err == nil {
		t.Error("a missing credential was ignored")
	}
}

func TestHostileRegistry(t *testing.T) {
	c, m := connector()
	var seen []string
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path+" "+r.Header.Get("Authorization"))
		if strings.HasSuffix(r.URL.Path, "/blob") {
			_, _ = io.WriteString(w, config)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "x", "tags": []string{"evil"}})
	}))
	defer evil.Close()
	leaked := func() bool {
		for _, s := range seen {
			if !strings.HasSuffix(s, " ") {
				return true
			}
		}
		return false
	}

	t.Run("a paging link cannot take credentials elsewhere", func(t *testing.T) {
		f := newFake(t)
		f.basic, f.page, f.nextHost = "u:p", 1, evil.URL
		_, _, err := c.Tags(ctxT(t), row(f.conn(AuthBasic, evil), m.add("p")), "x")
		if leaked() {
			t.Errorf("credentials reached another host: %v (%v)", seen, err)
		}
	})
	t.Run("a blob redirect cannot take credentials elsewhere, and records the CDN", func(t *testing.T) {
		seen = nil
		f := newFake(t)
		f.basic, f.blobHost = "u:p", evil.URL
		steps, hosts, ok := c.Test(ctxT(t), f.conn(AuthBasic, evil), m.add("p"), "x")
		if !ok || leaked() || len(seen) != 1 {
			t.Errorf("ok=%v seen=%v %+v", ok, seen, steps)
		}
		if !slices.Contains(hosts, strings.TrimPrefix(evil.URL, "https://")) {
			t.Errorf("the CDN host was not recorded: %v", hosts)
		}
	})
	t.Run("an endless response is cut off", func(t *testing.T) {
		f := newFake(t)
		f.huge = true
		if _, _, err := c.Tags(ctxT(t), row(f.conn(AuthAnonymous), nil), "x"); err == nil {
			t.Error("200 MB of tags were accepted")
		}
	})
	t.Run("a redirect to the metadata service is refused", func(t *testing.T) {
		f := newFake(t)
		f.blobHost = "https://169.254.169.254"
		steps, _, ok := c.Test(ctxT(t), f.conn(AuthAnonymous), nil, "x")
		if last := steps[len(steps)-1]; ok || last.Name != "blob" || last.Detail != egress.ErrBlocked.Error() {
			t.Errorf("%+v", last)
		}
	})
}

func TestConnectionTest(t *testing.T) {
	c, m := connector()
	run := func(conn Connection, secret *uuid.UUID, sample string) (string, bool) {
		steps, _, ok := c.Test(ctxT(t), conn, secret, sample)
		var out []string
		for _, s := range steps {
			out = append(out, s.Name+" "+s.Status)
		}
		t.Logf("%+v", steps)
		return strings.Join(out, ", "), ok
	}
	want := func(name string, conn Connection, secret *uuid.UUID, sample, wantSteps string, wantOK bool) {
		t.Helper()
		if got, ok := run(conn, secret, sample); got != wantSteps || ok != wantOK {
			t.Errorf("%s: %s, ok=%v", name, got, ok)
		}
	}
	f := newFake(t)
	want("anonymous", f.conn(AuthAnonymous), nil, "", "dns passed, tls passed, auth passed, api passed, blob skipped", true)
	want("sample", f.conn(AuthAnonymous), nil, "x", "dns passed, tls passed, auth passed, api passed, blob passed", true)

	f.basic = "u:p"
	want("good password", f.conn(AuthBasic), m.add("p"), "", "dns passed, tls passed, auth passed, api passed, blob skipped", true)
	want("bad password", f.conn(AuthBasic), m.add("wrong"), "", "dns passed, tls passed, auth failed", false)
	want("anonymous refused", f.conn(AuthAnonymous), nil, "", "dns passed, tls passed, auth failed", false)
	f.openRead = true
	want("bad password on an open registry", f.conn(AuthBasic), m.add("wrong"), "", "dns passed, tls passed, auth failed", false)
	want("good password on an open registry", f.conn(AuthBasic), m.add("p"), "", "dns passed, tls passed, auth passed, api passed, blob skipped", true)

	noCA := f.conn(AuthAnonymous)
	noCA.CA = ""
	want("untrusted certificate", noCA, nil, "", "dns passed, tls failed", false)
	badHost := f.conn(AuthAnonymous)
	badHost.URL = "registry.invalid"
	want("unknown host", badHost, nil, "", "dns failed", false)
	viaProxy := f.conn(AuthAnonymous)
	viaProxy.Direct = false
	want("no proxy", viaProxy, nil, "", "dns skipped, tls failed", false)
	closed := f.conn(AuthAnonymous)
	closed.URL = "127.0.0.1:1"
	want("closed port", closed, nil, "", "dns passed, tls failed", false)

	blocked := Connector{Egress: &egress.Factory{}, Secrets: plain{}, Store: m}
	if steps, _, ok := blocked.Test(ctxT(t), f.conn(AuthAnonymous), nil, ""); ok || steps[0].Status != "failed" || steps[0].Detail != egress.ErrBlocked.Error() {
		t.Errorf("loopback: %+v", steps)
	}
}

// A token service on its own host receives the credentials the registry asked for.
func TestBearerRealm(t *testing.T) {
	c, m := connector()
	var got string
	tok := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			got = a
		}
		if u, p, ok := r.BasicAuth(); r.Method == http.MethodGet && (!ok || u != "u" || p != "p") {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "t0k", "access_token": "t0k", "expires_in": 300})
	}))
	defer tok.Close()
	f := newFake(t)
	f.realm = tok.URL + "/token"
	tags, hosts, err := c.Tags(ctxT(t), row(f.conn(AuthBasic, tok), m.add("p")), "x")
	if err != nil || len(tags) != 3 || len(hosts) != 2 {
		t.Errorf("%v %v %v (token service saw %q)", tags, hosts, err, got)
	}
}

func TestHelm(t *testing.T) {
	c, m := connector()
	status, auth := 200, ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.URL.Path != "/charts/index.yaml" {
			status = 404
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `apiVersion: v1
entries:
  app:
  - {apiVersion: v2, name: app, version: 1.2.0, urls: ["https://cdn.example/app-1.2.0.tgz"]}
  - {apiVersion: v2, name: app, version: 1.10.0, urls: ["app-1.10.0.tgz"]}
`)
	}))
	defer srv.Close()
	conn := Connection{Type: Helm, URL: srv.URL + "/charts", Auth: AuthAnonymous, Direct: true, CA: caPEM(srv)}
	tags, _, err := c.Tags(ctxT(t), row(conn, nil), "app")
	if err != nil || !slices.Equal(tags, []string{"1.10.0", "1.2.0"}) || auth != "" {
		t.Errorf("%v %v %q", tags, err, auth)
	}
	var fail *Failure
	if _, _, err := c.Tags(ctxT(t), row(conn, nil), "nope"); !errors.As(err, &fail) || fail.Status != "not_found" {
		t.Errorf("unknown chart: %v", err)
	}
	steps, hosts, ok := c.Test(ctxT(t), conn, nil, "")
	if !ok || !slices.Contains(hosts, "cdn.example") {
		t.Errorf("%+v %v", steps, hosts)
	}
	conn.Auth = AuthToken
	if _, _, err := c.Tags(ctxT(t), row(conn, m.add("pat")), "app"); err != nil || auth != "Bearer pat" {
		t.Errorf("token: %v %q", err, auth)
	}
	conn.Username = "u"
	if _, _, err := c.Tags(ctxT(t), row(conn, m.add("pat")), "app"); err != nil || !strings.HasPrefix(auth, "Basic ") {
		t.Errorf("token with username: %v %q", err, auth)
	}
	status = 403
	if steps, _, ok := c.Test(ctxT(t), conn, m.add("pat"), ""); ok || steps[len(steps)-1].Name != "auth" {
		t.Errorf("denied: %+v", steps)
	}
}

func TestECR(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKID")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	c, _ := connector()
	minted, expires := 0, time.Now().Add(12*time.Hour)
	aws := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		minted++
		if !strings.Contains(r.Header.Get("Authorization"), "/eu-west-1/ecr/") {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_ = json.NewEncoder(w).Encode(map[string]any{"authorizationData": []map[string]any{{
			"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:pw")), "expiresAt": expires.Unix()}}})
	}))
	defer aws.Close()
	c.awsEndpoint = aws.URL
	conn := Connection{Type: OCI, URL: "123456789012.dkr.ecr.eu-west-1.amazonaws.com", Auth: AuthECR, Direct: true}
	mint := func() (string, string, error) { return c.credentials(ctxT(t), conn, nil) }
	if _, _, err := mint(); err == nil {
		t.Error("an untrusted AWS endpoint was accepted")
	}
	minted = 0
	c.Egress.TrustForTests(aws.Certificate())
	for range 2 {
		if u, p, err := mint(); err != nil || u != "AWS" || p != "pw" {
			t.Fatalf("%q %q %v", u, p, err)
		}
	}
	if minted != 1 {
		t.Errorf("the token was fetched %d times, not cached", minted)
	}
	expires = time.Now().Add(4 * time.Minute)
	c.tokens = nil
	_, _, _ = mint()
	_, _, _ = mint()
	if minted != 3 {
		t.Errorf("a token about to expire was reused (%d mints)", minted)
	}
}

func TestGCP(t *testing.T) {
	c, m := connector()
	called := 0
	tok := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "ya29", "token_type": "Bearer", "expires_in": 3600})
	}))
	defer tok.Close()
	evil := 0
	bad := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { evil++ }))
	defer bad.Close()
	c.gcpTokenURL = tok.URL
	c.Egress.TrustForTests(tok.Certificate())

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	key, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "a@b", "private_key_id": "1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": bad.URL})
	conn := Connection{Type: OCI, URL: "eu-docker.pkg.dev", Auth: AuthGCP, Direct: true}
	u, p, err := c.credentials(ctxT(t), conn, m.add(string(key)))
	if err != nil || u != "oauth2accesstoken" || p != "ya29" || called != 1 || evil != 0 {
		t.Errorf("%q %q %v called=%d evil=%d", u, p, err, called, evil)
	}
	if _, _, err := c.credentials(ctxT(t), conn, m.add("junk-secret-value")); err == nil || strings.Contains(err.Error(), "junk-secret") {
		t.Errorf("bad key: %v", err)
	}
}

func TestNormalize(t *testing.T) {
	ok := map[Connection]string{
		{Type: OCI, URL: "https://Index.Docker.io/", Auth: AuthAnonymous}:                          "docker.io",
		{Type: OCI, URL: "registry-1.docker.io", Auth: AuthAnonymous}:                              "docker.io",
		{Type: OCI, URL: " GHCR.io:443 ", Auth: AuthAnonymous}:                                     "ghcr.io",
		{Type: OCI, URL: "quay.io:8443", Auth: AuthToken}:                                          "quay.io:8443",
		{Type: OCI, URL: "123456789012.dkr.ecr.eu-west-1.amazonaws.com", Auth: AuthECR}:            "123456789012.dkr.ecr.eu-west-1.amazonaws.com",
		{Type: OCI, URL: "eu-docker.pkg.dev", Auth: AuthGCP}:                                       "eu-docker.pkg.dev",
		{Type: Helm, URL: "https://Charts.Example.com:443/Stable/index.yaml", Auth: AuthAnonymous}: "https://charts.example.com/Stable",
	}
	for c, want := range ok {
		if err := c.Normalize("registry.internal"); err != nil || c.URL != want {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, c := range []Connection{
		{Type: OCI, URL: "http://ghcr.io", Auth: AuthAnonymous}, {Type: OCI, URL: "ghcr.io/path", Auth: AuthAnonymous},
		{Type: OCI, URL: "user:pw@ghcr.io", Auth: AuthAnonymous}, {Type: OCI, URL: "ghcr.io:99999", Auth: AuthAnonymous},
		{Type: OCI, URL: "nodots", Auth: AuthAnonymous}, {Type: OCI, URL: "", Auth: AuthAnonymous},
		{Type: OCI, URL: "ghcr.io?x=1", Auth: AuthAnonymous}, {Type: OCI, URL: "-a.io", Auth: AuthAnonymous},
		{Type: OCI, URL: "Registry.Internal", Auth: AuthAnonymous},
		{Type: OCI, URL: "ghcr.io", Auth: AuthBasic}, {Type: OCI, URL: "ghcr.io", Auth: "magic"},
		{Type: OCI, URL: "ghcr.io", Auth: AuthBasic, Username: "a:b"}, {Type: OCI, URL: "ghcr.io", Auth: AuthBasic, Username: "a\r\nX: y"},
		{Type: OCI, URL: "evil.example", Auth: AuthECR}, {Type: OCI, URL: "evil.example", Auth: AuthGCP},
		{Type: OCI, URL: "123456789012.dkr.ecr.eu-west-1.amazonaws.com.evil.example", Auth: AuthECR},
		{Type: OCI, URL: "gcr.io.evil.example", Auth: AuthGCP}, {Type: OCI, URL: "evilgcr.io", Auth: AuthGCP},
		{Type: OCI, URL: "123456789012.dkr.ecr.eu-west-1.amazonaws.com", Auth: AuthECR, RoleARN: "arn:bad"},
		{Type: Helm, URL: "http://x.example", Auth: AuthAnonymous}, {Type: Helm, URL: "https://u:p@x.example", Auth: AuthAnonymous},
		{Type: Helm, URL: "https://x.example?a=b", Auth: AuthAnonymous}, {Type: Helm, URL: "https://x.example/../y", Auth: AuthAnonymous},
		{Type: Helm, URL: "https://x.example", Auth: AuthECR}, {Type: "git", URL: "x.example", Auth: AuthAnonymous},
	} {
		if err := c.Normalize("registry.internal"); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	c := Connection{Type: OCI, URL: "ghcr.io", Auth: AuthAnonymous, AllowPrivate: true, RoleARN: "x", Username: "u"}
	if err := c.Normalize("r"); err != nil || c.AllowPrivate || c.RoleARN != "" || c.Username != "" {
		t.Errorf("irrelevant settings were kept: %+v %v", c, err)
	}
}

func TestSameCredentials(t *testing.T) {
	a := Connection{Type: OCI, URL: "ghcr.io", Auth: AuthBasic, Username: "u"}
	for name, change := range map[string]func(*Connection){
		"url": func(c *Connection) { c.URL = "evil.example" }, "user": func(c *Connection) { c.Username = "v" },
		"auth": func(c *Connection) { c.Auth = AuthToken }, "type": func(c *Connection) { c.Type = Helm },
	} {
		b := a
		if change(&b); a.SameCredentials(b) {
			t.Errorf("a secret would be reused after changing the %s", name)
		}
	}
	b := a
	if b.Direct = true; !a.SameCredentials(b) {
		t.Error("changing only the network should keep the secret")
	}
}

func TestReasonHidesURLs(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://x/token?sig=s3cret", Err: errors.New("boom")}
	if got := Reason(err); strings.Contains(got, "s3cret") {
		t.Errorf("leaked: %s", got)
	}
}

func TestLimits(t *testing.T) {
	store, _ := dbtest.New(t)
	ctx := ctxT(t)
	r, err := store.CreateRegistry(ctx, gen.CreateRegistryParams{Alias: "hub", Name: "Hub", Type: OCI, Url: "docker.io",
		Connection: []byte("{}"), MaxParallelPulls: 3, TestedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	allowed, slots := 0, []uuid.UUID{}
	for range 40 {
		wg.Go(func() {
			wait, err := TakePull(ctx, store, r.ID, 10)
			slot, ok, err2 := TakeSlot(ctx, store, r.ID, 3)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || err2 != nil {
				t.Error(err, err2)
			}
			if wait == 0 {
				allowed++
			} else if wait > time.Hour {
				t.Errorf("wait %v", wait)
			}
			if ok {
				slots = append(slots, slot)
			}
		})
	}
	wg.Wait()
	if allowed != 10 || len(slots) != 3 {
		t.Fatalf("%d pulls of 10, %d slots of 3", allowed, len(slots))
	}
	if wait, err := TakePull(ctx, store, r.ID, 0); err != nil || wait != 0 {
		t.Errorf("unlimited: %v %v", wait, err)
	}
	if err := store.ReleaseSlot(ctx, slots[0]); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := TakeSlot(ctx, store, r.ID, 3); !ok {
		t.Error("a released slot was not reusable")
	}
	// A crashed builder's slots free themselves, and it learns it lost them.
	if _, err := store.Pool.Exec(ctx, "UPDATE pull_slots SET expires_at = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if ok, err := RenewSlot(ctx, store, slots[1]); err != nil || ok {
		t.Errorf("an expired lease was renewed: %v %v", ok, err)
	}
	if _, ok, _ := TakeSlot(ctx, store, r.ID, 3); !ok {
		t.Error("expired slots still count")
	}
	// The window slides.
	if _, err := store.Pool.Exec(ctx, "UPDATE pull_log SET at = at - interval '61 minutes'"); err != nil {
		t.Fatal(err)
	}
	if wait, err := TakePull(ctx, store, r.ID, 10); err != nil || wait != 0 {
		t.Errorf("after the window: %v %v", wait, err)
	}
}

// An index may list attestations first. They have no build date.
func TestCreatedSkipsAttestations(t *testing.T) {
	c, _ := connector()
	const built = `{"created":"2026-05-01T00:00:00Z","architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`
	const attest = `{"created":"1999-01-01T00:00:00Z","architecture":"unknown","os":"unknown","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`
	man := func(cfg string) string {
		return fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[]}`, digest(cfg), len(cfg))
	}
	a, b := man(attest), man(built)
	idx := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[
		{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":%d,"platform":{"os":"unknown","architecture":"unknown"}},
		{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`, digest(a), len(a), digest(b), len(b))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, body := range []string{idx, a, b, built, attest} {
			if strings.HasSuffix(r.URL.Path, digest(body)) {
				kind := "application/vnd.oci.image.manifest.v1+json"
				if body == idx {
					kind = "application/vnd.oci.image.index.v1+json"
				}
				w.Header().Set("Content-Type", kind)
				w.Header().Set("Docker-Content-Digest", digest(body))
				_, _ = io.WriteString(w, body)
				return
			}
		}
		if r.URL.Path != "/v2/" {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	res, err := c.Resolve(ctxT(t), row(Connection{Type: OCI, URL: strings.TrimPrefix(srv.URL, "https://"), Auth: AuthAnonymous, Direct: true, CA: caPEM(srv)}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if at, err := res.Created(ctxT(t), "x", "1", digest(idx)); err != nil || at.Year() != 2026 {
		t.Errorf("%v %v", at, err)
	}
}

func TestHelmResolver(t *testing.T) {
	c, _ := connector()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `apiVersion: v1
entries:
  app:
  - {apiVersion: v2, name: app, version: 1.1.0, created: "2026-05-01T00:00:00Z", digest: "1111111111111111111111111111111111111111111111111111111111111111", urls: [a.tgz]}
  - {apiVersion: v2, name: app, version: 1.0.0, created: "2026-04-01T00:00:00Z", urls: [a.tgz]}
  bad/name:
  - {apiVersion: v2, name: bad/name, version: 1.0.0, urls: [a.tgz]}
`)
	}))
	defer srv.Close()
	res, err := c.Resolve(ctxT(t), row(Connection{Type: Helm, URL: srv.URL, Auth: AuthAnonymous, Direct: true, CA: caPEM(srv)}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := res.Repositories(ctxT(t)); err != nil || !slices.Equal(got, []string{"app"}) {
		t.Errorf("%v %v", got, err)
	}
	if d, err := res.Digest(ctxT(t), "app", "1.1.0"); err != nil || d != "sha256:"+strings.Repeat("1", 64) {
		t.Errorf("%s %v", d, err)
	}
	for _, v := range []string{"1.0.0", "9.9.9"} { // no digest in the index; no such version
		if d, err := res.Digest(ctxT(t), "app", v); err == nil {
			t.Errorf("%s resolved to %q", v, d)
		}
	}
	if at, err := res.Created(ctxT(t), "app", "1.1.0", ""); err != nil || at.Month() != 5 {
		t.Errorf("%v %v", at, err)
	}
}
