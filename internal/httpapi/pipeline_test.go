// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/uuid"
	"github.com/olareg/olareg"
	"github.com/olareg/olareg/config"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/regclient/regclient"
	rcconfig "github.com/regclient/regclient/config"
	"github.com/regclient/regclient/scheme/reg"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"

	godigest "github.com/opencontainers/go-digest"

	"ocisync/internal/cache"
	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/maven"
	"ocisync/internal/metrics"
	"ocisync/internal/notify"
	"ocisync/internal/pipeline"
	"ocisync/internal/registry"
	"ocisync/internal/scan"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/secrets"
	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
	"ocisync/internal/target"
	"ocisync/internal/vulndb"
)

// oci is a real registry whose traffic the test can count and corrupt.
type oci struct {
	*httptest.Server
	host string
	mu   sync.Mutex
	got  []string // blob downloads
	evil bool
	// hook sees every request before it is served, and may refuse it.
	hook func(http.ResponseWriter, *http.Request) bool
	puts []string // what was written, in order
	in   *olareg.Server
}

func newOCI(t *testing.T) *oci {
	o := &oci{}
	o.in = olareg.New(config.Config{Storage: config.ConfigStorage{StoreType: config.StoreMem}, API: config.ConfigAPI{DeleteEnabled: ptr(true)}})
	o.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		blob := !strings.HasPrefix(r.URL.Path, "/v2/aquasec/") && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/sha256")
		if blob {
			o.got = append(o.got, r.URL.Path)
		}
		evil, hook, inner := blob && o.evil, o.hook, o.in
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/") {
			o.puts = append(o.puts, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		}
		o.mu.Unlock()
		if hook != nil && hook(w, r) {
			return
		}
		if evil {
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, r)
			b := rec.Body.Bytes()
			if len(b) > 0 {
				b[len(b)-1] ^= 1
			}
			_, _ = w.Write(b)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	o.host = strings.TrimPrefix(o.URL, "https://")
	t.Cleanup(func() { o.Close(); _ = o.in.Close() })
	return o
}

// reset empties the registry.
func (o *oci) reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	_ = o.in.Close()
	o.in, o.puts = olareg.New(config.Config{Storage: config.ConfigStorage{StoreType: config.StoreMem}, API: config.ConfigAPI{DeleteEnabled: ptr(true)}}), nil
}

func (o *oci) blobs() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.got)
}

func (o *oci) ca() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: o.Certificate().Raw})
}

func (o *oci) client(t *testing.T, repo string) (*regclient.RegClient, ref.Ref) {
	h := rcconfig.HostNewName(o.host)
	r, err := ref.New(o.host + "/" + repo)
	if err != nil {
		t.Fatal(err)
	}
	return regclient.New(regclient.WithConfigHost(*h), regclient.WithRegOpts(reg.WithHTTPClient(o.Client()))), r
}

func (o *oci) raw(t *testing.T, repo, tag string, body []byte, blobs ...[]byte) {
	t.Helper()
	ctx := context.Background()
	rc, r := o.client(t, repo)
	for _, b := range blobs {
		if _, err := rc.BlobPut(ctx, r, descriptor.Descriptor{Digest: godigest.FromBytes(b), Size: int64(len(b))}, bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
	}
	m, err := manifest.New(manifest.WithRaw(body))
	if err != nil {
		t.Fatal(err)
	}
	to := r.SetTag(tag)
	if tag == "" {
		to = r.SetDigest(godigest.FromBytes(body).String())
	}
	if err := rc.ManifestPut(ctx, to, m); err != nil {
		t.Fatal(err)
	}
}

// image pushes a platform image. An empty tag pushes it by digest only.
func (o *oci) image(t *testing.T, repo, tag string, img v1.Image) {
	t.Helper()
	body, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := img.RawConfigFile()
	blobs := [][]byte{cfg}
	layers, _ := img.Layers()
	for _, l := range layers {
		rd, err := l.Compressed()
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(rd)
		blobs = append(blobs, b.Bytes())
	}
	o.raw(t, repo, tag, body, blobs...)
}

func arch(t *testing.T, img v1.Image, name string) v1.Image {
	c, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	c = c.DeepCopy()
	c.Architecture = name
	out, err := mutate.ConfigFile(img, c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// line is the whole pipeline: upstream, internal registry, feeds and builder.
type line struct {
	*rig
	up, internal *oci
	dir          string
	cache        *cache.Cache
	work         *jobs.Work

	webMu  sync.Mutex
	files  map[string][]byte
	maven  int // status, 0 serves POMs
	upd    time.Time
	client *jobs.Client
	keys   *keys
	ca     *signtest.CA
}

func (l *line) set(path string, b []byte) {
	l.webMu.Lock()
	defer l.webMu.Unlock()
	l.files[path] = b
}

func gzipped(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

func tarred(t *testing.T, dir string) []byte {
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		_ = w.WriteHeader(&tar.Header{Name: e.Name(), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		_, _ = w.Write(b)
	}
	_ = w.Close()
	return gzipped(out.Bytes())
}

func (l *line) trivyArtifact(repo, tag, mt string, body []byte) {
	m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"%s","size":2},"layers":[{"mediaType":%q,"digest":"%s","size":%d}]}`,
		godigest.FromString("{}"), mt, godigest.FromBytes(body), len(body))
	l.up.raw(l.t, repo, tag, []byte(m), body, []byte("{}"))
}

// feeds publishes databases with these advisories, and mirrors them.
func (l *line) feeds(list ...scantest.Advisory) {
	l.t.Helper()
	l.upd = l.upd.Add(time.Second)
	filler := scantest.Adv("CVE-2000-0001", "alpine 3.1", "none", "1", "LOW")
	l.trivyArtifact("aquasec/trivy-db", "2", "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip", tarred(l.t, scantest.TrivyDB(l.t, l.upd, append(list, filler)...)))
	l.trivyArtifact("aquasec/trivy-java-db", "1", "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip", tarred(l.t, scantest.JavaDB(l.t, l.upd, "g", "a", "1", "x")+"/java-db"))
	l.trivyArtifact("aquasec/trivy-checks", "2", "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip", scantest.Checks(l.t, nil))
	for _, eco := range []string{"npm", "Maven", "Alpine"} {
		l.set("/osv/"+eco+"/all.zip", scantest.Zip(strings.Replace(scantest.OSVRecord("X-1", eco, "none", "1", ""), "2026-01-01T00:00:00Z", l.upd.Format(time.RFC3339), 1)))
	}
	l.set("/nvd/nvdcve-2.0-2026.json.gz", gzipped(fmt.Appendf(nil, `{"timestamp":%q,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5}}]}}}]}`, l.upd.Format("2006-01-02T15:04:05.000"))))
	l.set("/kev.json", fmt.Appendf(nil, `{"dateReleased":%q,"count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`, l.upd.Format(time.RFC3339)))
	l.set("/epss.csv.gz", gzipped(fmt.Appendf(nil, "#model_version:v1,score_date:%s\ncve,epss,percentile\nCVE-2026-0001,0.5,0.9\n", l.upd.Format("2006-01-02T15:04:05-0700"))))
	l.settled("mirror_feeds")
	l.must(202, l.bg, "POST", "/platform/vuln-feeds-refresh", nil)
	l.settled("mirror_feeds")
	for _, f := range decode[[]oas.Feed](l.t, l.must(200, l.bg, "GET", "/platform/vuln-feeds", nil)) {
		if f.Message != "" || f.Stale {
			l.t.Fatalf("%+v", f)
		}
	}
}

func newLine(t *testing.T) *line {
	e := newEnv(t)
	l := &line{up: newOCI(t), internal: newOCI(t), dir: t.TempDir(), files: map[string][]byte{}, upd: time.Now().UTC().Add(-time.Hour).Truncate(time.Second)}
	l.keys, l.ca = &keys{m: map[string]*ecdsa.PrivateKey{}}, signtest.NewCA(t, "signing")
	l.rig = &rig{env: e, bg: e.login("breakglass")}
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.webMu.Lock()
		defer l.webMu.Unlock()
		if b, ok := l.files[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/maven2/") {
			if l.maven != 0 {
				w.WriteHeader(l.maven)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/first-1.0.pom") {
				fmt.Fprint(w, scantest.POM("org.dep", "first", "1.0", "second"))
				return
			}
			if strings.HasSuffix(r.URL.Path, "/second-1.0.pom") {
				fmt.Fprint(w, scantest.POM("org.dep", "second", "1.0", ""))
				return
			}
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(web.Close)
	ca := slices.Concat(l.up.ca(), l.internal.ca(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}))
	f := (&egress.Factory{}).AllowLoopbackForTests()
	opts := egress.Options{Direct: true, CA: ca}
	hc, err := f.Client(opts)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := secrets.NewHPKEDecrypter(e.priv)
	if err != nil {
		t.Fatal(err)
	}
	conn := &registry.Connector{Egress: f, Secrets: dec, Store: e.store}
	if l.cache, err = cache.Open(context.Background(), l.dir+"/cache", e.store); err != nil {
		t.Fatal(err)
	}
	feeds := &vulndb.Mirror{Store: e.store, Egress: f, Options: opts, Dir: l.dir + "/feeds", Now: time.Now,
		Internal: &vulndb.Internal{Host: l.internal.host, Project: "oci-sync-db", Client: hc.Client},
		Sources: vulndb.Sources{TrivyDB: l.up.host + "/aquasec/trivy-db:2", JavaDB: l.up.host + "/aquasec/trivy-java-db:1", Checks: l.up.host + "/aquasec/trivy-checks:2", OSV: web.URL + "/osv",
			Ecosystems: []string{"npm", "Maven", "Alpine"}, NVD: web.URL + "/nvd", NVDFrom: 2026, KEV: web.URL + "/kev.json", EPSS: web.URL + "/epss.csv.gz"}}
	l.work = &jobs.Work{Cache: l.cache, Feeds: feeds, Notify: &notify.Sender{Store: e.store, Secrets: dec, Egress: f, Options: opts}, Pipeline: &pipeline.Pipeline{Store: e.store, Conn: conn, Cache: l.cache, Feeds: feeds,
		Runner: &scan.Runner{Work: l.dir + "/work", MaxMemory: 4 << 30, Timeout: 2 * time.Minute},
		Maven:  &maven.Proxy{Mirrors: []string{web.URL + "/maven2"}, Client: hc}, MaxImage: 1 << 30, MaxUnpacked: 1 << 30,
		Target: &target.Registry{Host: l.internal.host, Client: hc.Client}, Signers: &signing.Signers{Backends: map[string]signing.Backend{signing.Vault: l.keys}}}}
	if l.client, err = jobs.NewBuilder(e.store, conn, l.work); err != nil {
		t.Fatal(err)
	}
	if err := l.client.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = l.client.StopAndCancel(ctx)
	})
	l.project, l.other = e.project(l.bg, "mine", "olivia"), e.project(l.bg, "other", "oscar")
	l.olivia = e.login("olivia")
	e.must(204, l.olivia, "PUT", "/projects/"+l.project+"/members/dave", oas.MemberRoleRequest{Role: "developer"})
	l.dave = e.login("dave")
	l.rob = l.dave
	upCA := string(l.up.ca())
	test := e.test(l.bg, oas.RegistryTestRequest{Connection: oas.RegistryConnection{Type: "oci", Url: l.up.host, Auth: "anonymous", Direct: true, Ca: &upCA}})
	req := create(test.Id, "hub")
	req.RateLimitPerHour = 0
	l.reg = decode[oas.Registry](t, e.must(201, l.bg, "POST", "/platform/registries", req))
	e.must(204, l.olivia, "PUT", "/projects/"+l.project+"/settings/registries/"+l.reg.Id.String(), nil)
	l.key("first", true)
	return l
}

// keys is a key service in memory.
type keys struct {
	mu    sync.Mutex
	m     map[string]*ecdsa.PrivateKey
	calls int
	fail  error
	hook  func()
}

func (k *keys) SignDigest(_ context.Context, ref string, a signing.Algorithm, d []byte) ([]byte, error) {
	k.mu.Lock()
	k.calls++
	key, err, hook := k.m[ref], k.fail, k.hook
	k.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errors.New("there is no such key")
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, d)
	out := make([]byte, 2*a.FieldBytes)
	r.FillBytes(out[:a.FieldBytes])
	s.FillBytes(out[a.FieldBytes:])
	return out, err
}

// chain makes a key in the key service and certifies it.
func (l *line) chain(name string) (ref, pem string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		l.t.Fatal(err)
	}
	l.keys.mu.Lock()
	defer l.keys.mu.Unlock()
	ref = "transit/" + name
	l.keys.m[ref] = k
	return ref, l.ca.Year(k.Public(), name)
}

func (l *line) keyTest(ref, pem string) oas.SigningTest {
	l.t.Helper()
	t := decode[oas.SigningTest](l.t, l.must(202, l.bg, "POST", "/platform/signing-tests", oas.SigningTestRequest{Source: "vault", Ref: ref, Chain: pem}))
	return eventually(l.t, "the signing test", func() (oas.SigningTest, bool) {
		t = decode[oas.SigningTest](l.t, l.must(200, l.bg, "GET", "/platform/signing-tests/"+t.Id.String(), nil))
		return t, t.Status != "pending"
	})
}

// key adds a signing key the way an administrator does.
func (l *line) key(name string, activate bool) oas.SigningKey {
	l.t.Helper()
	ref, pem := l.chain(name)
	t := l.keyTest(ref, pem)
	if t.Status != "passed" {
		l.t.Fatalf("%+v", t)
	}
	return decode[oas.SigningKey](l.t, l.must(201, l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: t.Id, Name: name, Activate: activate}))
}

// sync runs a rule to the end and returns its items by tag.
func (l *line) sync(rule oas.Rule) map[string]oas.RunItem {
	l.t.Helper()
	l.settled("sync_rule")
	l.settled("process_item")
	path := l.rules() + "/" + rule.Id.String()
	id := decode[oas.RunRef](l.t, l.must(202, l.dave, "POST", path+"/run", nil)).RunId
	d := l.await(path+"/runs/"+id.String(), func(d oas.RunDetail) bool { return d.Run.Status == "done" || d.Run.Status == "failed" })
	if d.Run.Status != "done" {
		l.t.Fatalf("%+v", d.Run)
	}
	out := map[string]oas.RunItem{}
	for _, i := range d.Items {
		out[i.Tag] = i
	}
	return out
}

func (l *line) await(path string, ok func(oas.RunDetail) bool) oas.RunDetail {
	l.t.Helper()
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if d := decode[oas.RunDetail](l.t, l.must(200, l.dave, "GET", path, nil)); ok(d) {
			return d
		}
	}
	l.t.Fatalf("timed out: %s", l.must(200, l.dave, "GET", path, nil).Body)
	panic("unreachable")
}

func (l *line) is(i oas.RunItem, status, message string) {
	l.t.Helper()
	if string(i.Status) != status || !strings.Contains(i.Message, message) {
		l.t.Errorf("%s is %s (%q), want %s (%q)", i.Tag, i.Status, i.Message, status, message)
	}
}

func (l *line) images() []oas.Image {
	return decode[[]oas.Image](l.t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/images", nil))
}

func (l *line) cached() int64 {
	return decode[oas.Cache](l.t, l.must(200, l.bg, "GET", "/platform/cache", nil)).Images
}

func (l *line) files1() int {
	list, _ := os.ReadDir(l.dir + "/cache/blobs/sha256")
	return len(list)
}

var opensslHigh = scantest.Adv("CVE-2026-0001", "alpine 3.18", "openssl", "3.1.1-r0", "")

func TestPipeline(t *testing.T) {
	l := newLine(t)
	l.up.image(t, "team/app", "1.0", scantest.Image(t, scantest.Alpine()))
	rule := l.create(l.spec("team/app", oas.Filter{}))

	// No databases yet: nothing can be judged, so nothing is pulled.
	before := l.up.blobs()
	l.is(l.sync(rule)["1.0"], "incomplete", "never fetched")
	if n := l.up.blobs() - before; n > 1 { // the configuration, to learn the platform
		t.Errorf("%d blobs were pulled for a scan that could not finish", n)
	}

	l.feeds()
	l.is(l.sync(rule)["1.0"], "pushed", "")
	imgs := l.images()
	if len(imgs) != 1 || imgs[0].Status != "pushed" || !imgs[0].Cached || imgs[0].Platform != "linux/amd64" || imgs[0].Counts == nil || imgs[0].Counts.High != 0 {
		t.Fatalf("%+v", imgs)
	}
	img := "/projects/" + l.project + "/images/" + imgs[0].Id.String()
	for format, want := range map[string]string{"spdx": "SPDXRef", "cyclonedx": "CycloneDX"} {
		if b := l.must(200, l.dave, "GET", img+"/sbom/"+format, nil).Body.String(); !strings.Contains(b, want) || !strings.Contains(b, "libssl3") {
			t.Errorf("%s: %.100s", format, b)
		}
	}
	other := "/projects/" + l.other + "/images/" + imgs[0].Id.String()
	for _, p := range []string{other, other + "/sbom/spdx"} {
		l.must(404, l.login("oscar"), "GET", p, nil)
	}

	// A new advisory, found from the stored inventory: no pull.
	pulled := l.up.blobs()
	l.feeds(opensslHigh)
	d := decode[oas.ImageDetail](t, l.must(200, l.dave, "GET", img, nil))
	if len(d.Findings) != 1 || !d.Complete {
		t.Fatalf("the rescan found nothing: %+v", d)
	}
	f := d.Findings[0]
	if f.Id != "CVE-2026-0001" || f.Severity != "high" || !f.Rated || !f.Kev || *f.Epss != 0.5 || *f.Cvss != 7.5 || f.Package != "openssl" ||
		!slices.Equal(*f.Binaries, []string{"libcrypto3", "libssl3"}) || *f.Fixed != "3.1.1-r0" {
		t.Errorf("%+v", f)
	}
	if l.cached() != 1 {
		t.Error("a rescan alone must not touch the cache")
	}
	i := l.sync(rule)["1.0"]
	l.is(i, "blocked", "1 Critical or High")
	if i.Blocking != 1 || l.cached() != 0 || l.files1() != 0 {
		t.Errorf("blocked, but still cached: %d images, %d files", l.cached(), l.files1())
	}
	l.is(l.sync(rule)["1.0"], "blocked", "")
	if n := l.up.blobs() - pulled; n != 0 {
		t.Errorf("a blocked image was pulled again: %d blobs", n)
	}

	// A scan made by another scanner version is made again.
	scans := func() (n int) {
		if err := l.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM scans").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	was := scans()
	l.is(l.sync(rule)["1.0"], "blocked", "")
	if n := scans(); n != was {
		t.Errorf("%d scans without a reason", n-was)
	}
	l.mustOwnerExec(`UPDATE scans SET findings = '[]', feeds = jsonb_set(feeds, '{engine}', '"older"')`)
	l.is(l.sync(rule)["1.0"], "blocked", "")
	if n := scans(); n != was+1 {
		t.Errorf("%d new scans after an upgrade, want 1", n-was)
	}

	// The advisory is withdrawn: the image passes, and is pulled for the push.
	l.feeds()
	l.is(l.sync(rule)["1.0"], "pushed", "")
	if n := l.up.blobs() - pulled; n != 0 || l.cached() != 0 {
		t.Errorf("what the internal registry already holds was pulled again: %d blobs", n)
	}
	// Only when it is gone from there.
	l.mustOwnerExec("DELETE FROM pushed_tags")
	l.is(l.sync(rule)["1.0"], "pushed", "")
	if l.cached() != 1 || l.files1() != 3 {
		t.Errorf("%d images, %d files", l.cached(), l.files1())
	}
	l.mustOwnerExec("DELETE FROM pushed_tags")
	hits := decode[oas.Cache](t, l.must(200, l.bg, "GET", "/platform/cache", nil)).Hits
	l.is(l.sync(rule)["1.0"], "pushed", "")
	if c := decode[oas.Cache](t, l.must(200, l.bg, "GET", "/platform/cache", nil)); c.Hits <= hits {
		t.Errorf("the cache was not used: %+v", c)
	}

	// Databases that grow old stop pushes of images that used to pass.
	l.mustOwnerExec("UPDATE vuln_feeds SET updated_at = now() - interval '3 days' WHERE name = 'trivy-db'")
	l.is(l.sync(rule)["1.0"], "incomplete", "older than 48 hours")
	if l.cached() != 0 {
		t.Error("an unproven image stayed in the cache")
	}
	// So does having no source at all.
	for _, name := range []string{"trivy-db", "osv"} {
		l.must(204, l.bg, "PUT", "/platform/vuln-feeds/"+name, oas.UpdateFeedRequest{Enabled: false, MaxAgeHours: 48})
	}
	l.is(l.sync(rule)["1.0"], "incomplete", "no vulnerability source")

	t.Run("cache and feed administration", func(t *testing.T) {
		for _, name := range []string{"trivy-db", "osv"} {
			l.must(204, l.bg, "PUT", "/platform/vuln-feeds/"+name, oas.UpdateFeedRequest{Enabled: true, MaxAgeHours: 8000})
		}
		l.is(l.sync(rule)["1.0"], "pushed", "")
		l.must(204, l.bg, "PUT", "/platform/cache", oas.CacheSettings{QuotaGb: 5, RetentionDays: 3})
		l.must(400, l.bg, "PUT", "/platform/cache", oas.CacheSettings{QuotaGb: 0, RetentionDays: 3})
		l.must(202, l.bg, "POST", "/platform/cache/purge", nil)
		eventually(t, "the purge", func() (int, bool) { return 0, l.cached() == 0 && l.files1() == 0 })
		body := l.must(200, l.bg, "GET", "/platform/audit?limit=200", nil).Body.String()
		for _, want := range []string{"cache.updated", "cache.purged", "feed.updated"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s was not audited", want)
			}
		}
		m, err := prometheusText(metrics.New(l.store))
		if err != nil || !strings.Contains(m, "ocisync_cache_quota_bytes 5.36870912e+09") || !strings.Contains(m, `ocisync_feed_age_seconds{feed="osv"}`) {
			t.Errorf("%v\n%s", err, m)
		}
	})
}

func prometheusText(c prometheus.Collector) (string, error) {
	r := prometheus.NewRegistry()
	if err := r.Register(c); err != nil {
		return "", err
	}
	fams, err := r.Gather()
	var out strings.Builder
	for _, f := range fams {
		for _, m := range f.Metric {
			label := ""
			for _, p := range m.Label {
				label = fmt.Sprintf("{%s=%q}", p.GetName(), p.GetValue())
			}
			fmt.Fprintf(&out, "%s%s %v\n", f.GetName(), label, m.GetGauge().GetValue()+m.GetCounter().GetValue())
		}
	}
	return out.String(), err
}

func TestPipelineMaven(t *testing.T) {
	l := newLine(t)
	l.feeds()
	files := scantest.Alpine()
	files["app/pom.xml"] = scantest.POM("org.app", "app", "1.0", "first")
	l.up.image(t, "team/java", "1.0", scantest.Image(t, files))
	rule := l.create(l.spec("team/java", oas.Filter{}))
	l.webMu.Lock()
	l.maven = 429
	l.webMu.Unlock()
	l.is(l.sync(rule)["1.0"], "incomplete", "Maven: the repository answered 429")
	if l.cached() != 0 {
		t.Error("an incomplete image stayed in the cache")
	}
	var n int
	if err := l.store.Pool.QueryRow(context.Background(), "SELECT count(*) FROM images WHERE inventory IS NOT NULL").Scan(&n); err != nil || n != 0 {
		t.Error("an incomplete inventory was stored for reuse")
	}
	l.webMu.Lock()
	l.maven = 0
	l.webMu.Unlock()
	l.is(l.sync(rule)["1.0"], "pushed", "")
	img := l.images()[0].Id.String()
	if b := l.must(200, l.dave, "GET", "/projects/"+l.project+"/images/"+img+"/sbom/cyclonedx", nil).Body.String(); !strings.Contains(b, "pkg:maven/org.dep/second@1.0") {
		t.Error("the dependency tree is not in the SBOM")
	}
}

func TestPipelinePlatforms(t *testing.T) {
	l := newLine(t)
	l.feeds(opensslHigh)
	clean := scantest.Files{"etc/os-release": "ID=alpine\nVERSION_ID=3.18.4\n", "etc/alpine-release": "3.18.4\n", "lib/apk/db/installed": "P:musl\nV:1.2.4-r0\nA:x86_64\no:musl\nL:MIT\n\n"}
	amd, arm := scantest.Image(t, clean), arch(t, scantest.Image(t, scantest.Alpine()), "arm64")
	index := func(tag string, entries ...string) {
		l.up.raw(t, "team/multi", tag, []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[`+strings.Join(entries, ",")+`]}`))
	}
	entry := func(img v1.Image, platform string) string {
		l.up.image(t, "team/multi", "", img)
		d, _ := img.Digest()
		size, _ := img.Size()
		mt, _ := img.MediaType()
		p, v, _ := strings.Cut(platform, " ")
		os, a, _ := strings.Cut(p, "/")
		if v != "" {
			v = fmt.Sprintf(`,"variant":%q`, v)
		}
		return fmt.Sprintf(`{"mediaType":%q,"digest":"%s","size":%d,"platform":{"os":%q,"architecture":%q%s}}`, mt, d, size, os, a, v)
	}
	attest, err := mutate.Config(empty.Image, v1.Config{Labels: map[string]string{"a": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	index("1.0", entry(amd, "linux/amd64"), entry(arm, "linux/arm64 v8"), entry(attest, "unknown/unknown"))
	index("only-attestations", entry(attest, "unknown/unknown"))

	rule := func(archs ...string) oas.Rule {
		f := oas.Filter{Include: &[]string{"^1"}}
		if len(archs) > 0 {
			f.Architectures = &archs
		}
		return l.create(l.spec("team/multi", f))
	}
	l.is(l.sync(rule())["1.0"], "blocked", "1 Critical or High") // arm64 is vulnerable
	if n := len(l.images()); n != 2 {
		t.Errorf("%d platforms", n)
	}
	l.is(l.sync(rule("linux/amd64"))["1.0"], "pushed", "")
	if l.cached() != 1 {
		t.Errorf("%d images cached, want only amd64", l.cached())
	}
	l.is(l.sync(rule("linux/arm64"))["1.0"], "blocked", "")
	l.is(l.sync(rule("linux/arm64/v8"))["1.0"], "blocked", "")
	l.is(l.sync(rule("linux/arm64/v7"))["1.0"], "failed", "none of the architectures")
	l.is(l.sync(rule("linux/arm"))["1.0"], "failed", "none of the architectures")
	l.is(l.sync(rule("windows/amd64", "linux/amd64"))["1.0"], "pushed", "")
	l.is(l.sync(l.create(l.spec("team/multi", oas.Filter{Include: &[]string{"^only"}})))["only-attestations"], "failed", "none of the architectures")

	l.up.image(t, "team/single", "1.0", arm)
	s := l.spec("team/single", oas.Filter{Architectures: &[]string{"linux/amd64"}})
	l.is(l.sync(l.create(s))["1.0"], "failed", "linux/arm64")
}

func TestPipelineRefusals(t *testing.T) {
	l := newLine(t)
	l.feeds()
	ctx := context.Background()

	t.Run("content that does not match its digest", func(t *testing.T) {
		l.up.image(t, "team/evil", "1.0", scantest.Image(t, scantest.Alpine()))
		rule := l.create(l.spec("team/evil", oas.Filter{}))
		l.up.mu.Lock()
		l.up.evil = true
		l.up.mu.Unlock()
		i := l.sync(rule)["1.0"]
		l.up.mu.Lock()
		l.up.evil = false
		l.up.mu.Unlock()
		if i.Status != "failed" || l.cached() != 0 || l.files1() != 0 {
			t.Errorf("%+v", i)
		}
	})
	t.Run("a chart without content", func(t *testing.T) {
		body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.cncf.helm.config.v1+json","digest":"%s","size":2},"layers":[]}`, godigest.FromString("{}"))
		l.up.raw(t, "team/artifact", "1.0", []byte(body), []byte("{}"))
		l.is(l.sync(l.create(l.spec("team/artifact", oas.Filter{})))["1.0"], "failed", "the chart has no content")
	})
	t.Run("an image that crashes the scanner", func(t *testing.T) {
		l.up.image(t, "team/crash", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "crash", "1.0.0")))
		rule := l.create(l.spec("team/crash", oas.Filter{}))
		l.work.Pipeline.Runner.Command = []string{"/bin/false"}
		i := l.sync(rule)["1.0"]
		l.work.Pipeline.Runner.Command = nil
		l.is(i, "incomplete", "scan failed")
		if l.cached() != 0 {
			t.Error("it stayed in the cache")
		}
		l.is(l.sync(rule)["1.0"], "pushed", "")
	})
	t.Run("larger than allowed", func(t *testing.T) {
		l.up.image(t, "team/big", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "big", "1.0.0")))
		rule := l.create(l.spec("team/big", oas.Filter{}))
		l.work.Pipeline.MaxImage = 300
		l.is(l.sync(rule)["1.0"], "failed", "larger than allowed")
		l.work.Pipeline.MaxImage = 1 << 30
		l.work.Pipeline.MaxUnpacked = 300
		l.is(l.sync(rule)["1.0"], "incomplete", "larger than allowed when unpacked")
		l.work.Pipeline.MaxUnpacked = 1 << 30
	})
	t.Run("a registry withdrawn after tags were selected", func(t *testing.T) {
		l.up.image(t, "team/late", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "late", "1.0.0")))
		rule := l.create(l.spec("team/late", oas.Filter{}))
		run := newRun(t, l, rule, "team/late", "1.0")
		l.must(204, l.olivia, "DELETE", "/projects/"+l.project+"/settings/registries/"+l.reg.Id.String(), nil)
		n := l.up.blobs()
		out, err := l.work.Pipeline.Process(ctx, run, "team/late", "1.0")
		l.must(204, l.olivia, "PUT", "/projects/"+l.project+"/settings/registries/"+l.reg.Id.String(), nil)
		if err != nil || out.Status != "failed" || l.up.blobs() != n {
			t.Errorf("%+v %v", out, err)
		}
	})
	t.Run("the pull limit makes an item wait", func(t *testing.T) {
		l.up.image(t, "team/limit", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "limit", "1.0.0")))
		rule := l.create(l.spec("team/limit", oas.Filter{}))
		u := update(l.reg, nil)
		u.RateLimitPerHour = 1
		l.must(200, l.bg, "PUT", "/platform/registries/"+l.reg.Id.String(), u)
		l.mustOwnerExec("INSERT INTO pull_log (registry_id) VALUES ('" + l.reg.Id.String() + "')")
		l.settled("sync_rule")
		path := l.rules() + "/" + rule.Id.String()
		id := decode[oas.RunRef](t, l.must(202, l.dave, "POST", path+"/run", nil)).RunId
		l.await(path+"/runs/"+id.String(), func(d oas.RunDetail) bool {
			return d.Run.Status == "processing" && len(d.Items) == 1 && strings.Contains(d.Items[0].Message, "pull limit")
		})
		l.mustOwnerExec("DELETE FROM pull_log")
		eventually(t, "the snooze to be stored", func() (int, bool) {
			tag, err := l.store.Pool.Exec(ctx, "UPDATE river_job SET scheduled_at = now() WHERE kind = 'process_item' AND state = 'scheduled'")
			return 0, err == nil && tag.RowsAffected() == 1
		})
		d := l.await(path+"/runs/"+id.String(), func(d oas.RunDetail) bool { return d.Run.Status == "done" })
		l.is(d.Items[0], "pushed", "")
		u.RateLimitPerHour = 0
		l.must(200, l.bg, "PUT", "/platform/registries/"+l.reg.Id.String(), u)
	})
	t.Run("all parallel pulls busy", func(t *testing.T) {
		l.up.image(t, "team/slot", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "slot", "1.0.0")))
		rule := l.create(l.spec("team/slot", oas.Filter{}))
		for range l.reg.MaxParallelPulls {
			if _, ok, err := registry.TakeSlot(ctx, l.store, l.reg.Id, l.reg.MaxParallelPulls); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
		run := newRun(t, l, rule, "team/slot", "1.0")
		if _, err := l.work.Pipeline.Process(ctx, run, "team/slot", "1.0"); err == nil || !strings.Contains(err.Error(), "another pull") {
			t.Errorf("%v", err)
		}
		l.mustOwnerExec("DELETE FROM pull_slots")
		if out, err := l.work.Pipeline.Process(ctx, run, "team/slot", "1.0"); err != nil || out.Status != "pushed" {
			t.Errorf("%+v %v", out, err)
		}
		var n int
		if err := l.store.Pool.QueryRow(ctx, "SELECT count(*) FROM pull_slots").Scan(&n); err != nil || n != 0 {
			t.Errorf("%d slots were not given back", n)
		}
	})
	t.Run("an inventory made without Java support is made again", func(t *testing.T) {
		l.up.image(t, "team/jvm", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "jvm", "1.0.0")))
		rule := l.create(l.spec("team/jvm", oas.Filter{}))
		l.must(204, l.bg, "PUT", "/platform/vuln-feeds/trivy-db", oas.UpdateFeedRequest{Enabled: false, MaxAgeHours: 48})
		l.is(l.sync(rule)["1.0"], "pushed", "")
		l.must(204, l.bg, "PUT", "/platform/vuln-feeds/trivy-db", oas.UpdateFeedRequest{Enabled: true, MaxAgeHours: 48})
		n := l.up.blobs()
		l.mustOwnerExec("DELETE FROM cache_image_blobs; DELETE FROM cache_images; DELETE FROM cache_blobs")
		_ = os.RemoveAll(l.dir + "/cache/blobs/sha256")
		_ = os.MkdirAll(l.dir+"/cache/blobs/sha256", 0o700)
		l.is(l.sync(rule)["1.0"], "pushed", "")
		var raw []byte
		if err := l.store.Pool.QueryRow(ctx, "SELECT inventory FROM images WHERE repository = 'team/jvm'").Scan(&raw); err != nil {
			t.Fatal(err)
		}
		b, _ := pipeline.Unpack(raw)
		var inv struct{ Java bool }
		if json.Unmarshal(b, &inv); !inv.Java || l.up.blobs() == n {
			t.Error("the old inventory was reused")
		}
	})
	t.Run("a lost item is reported, and ends its run", func(t *testing.T) {
		rule := l.create(l.spec("team/late", oas.Filter{Semver: ptr(">=1")}))
		run := newRun(t, l, rule, "team/late", "1.0")
		// Runs made by the subtests above never finish.
		l.mustOwnerExec("UPDATE sync_items SET status = 'failed' WHERE status = 'pending' AND run_id <> '" + run.String() + "'")
		l.mustOwnerExec("UPDATE sync_items SET updated_at = now() - interval '1 minute' WHERE run_id = '" + run.String() + "'")
		if n, err := l.store.FailLostItems(ctx); err != nil || n != 0 {
			t.Errorf("%d %v", n, err)
		}
		l.mustOwnerExec("UPDATE sync_items SET updated_at = now() - interval '10 minutes' WHERE run_id = '" + run.String() + "'")
		if n, err := l.store.FailLostItems(ctx); err != nil || n != 1 {
			t.Errorf("%d %v", n, err)
		}
		if n, err := l.store.FinishAllProcessed(ctx); err != nil || n < 1 {
			t.Errorf("%d %v", n, err)
		}
	})
}

// newRun makes a run with one pending item, without the queue.
func newRun(t *testing.T, l *line, rule oas.Rule, repo, tag string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id := uuid.New()
	digest := "sha256:" + strings.Repeat("0", 64)
	if rc, r := l.up.client(t, repo); repo != "app" {
		m, err := rc.ManifestHead(ctx, r.SetTag(tag), regclient.WithManifestRequireDigest())
		if err != nil {
			t.Fatal(err)
		}
		digest = m.GetDescriptor().Digest.String()
	}
	err := l.store.CreateRun(ctx, gen.CreateRunParams{ID: id, RuleID: rule.Id, RuleVersion: 1, Trigger: "manual"})
	if err == nil {
		_, err = l.store.StartProcessing(ctx, gen.StartProcessingParams{ID: id, TagsSeen: 1})
	}
	if err == nil {
		err = l.store.AddItems(ctx, gen.AddItemsParams{RunID: id, Repositories: []string{repo}, Tags: []string{tag}, Digests: []string{digest}})
	}
	if err != nil {
		t.Fatal(err)
	}
	return id
}
