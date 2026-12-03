// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olareg/olareg"
	"github.com/olareg/olareg/config"
	"github.com/opencontainers/go-digest"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"

	"ocisync/internal/db/gen"
	"ocisync/internal/dbtest"
	"ocisync/internal/egress"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/zottest"
)

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

func tarDir(t *testing.T, dir string) []byte {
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
	return gz(out.Bytes())
}

// rig is an upstream, an internal registry and a mirror between them.
type rig struct {
	*Mirror
	t        *testing.T
	mu       sync.Mutex
	files    map[string][]byte // upstream HTTP
	drop     map[string]int    // connections to cut, per path
	sent     []string          // downloads that were really made
	upstream string            // upstream OCI host
	f        *egress.Factory
	now      time.Time
}

func newRig(t *testing.T) *rig {
	store, _ := dbtest.New(t)
	r := &rig{t: t, files: map[string][]byte{}, drop: map[string]int{}, now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), f: (&egress.Factory{}).AllowLoopbackForTests()}
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.drop[q.URL.Path] > 0 { // a connection that dies half way
			r.drop[q.URL.Path]--
			w.Header().Set("Content-Length", "1000000")
			_, _ = w.Write([]byte("partial"))
			panic(http.ErrAbortHandler)
		}
		b, ok := r.files[q.URL.Path]
		if !ok {
			w.WriteHeader(404)
			return
		}
		tag := fmt.Sprintf(`"%x"`, sha256.Sum256(b))
		w.Header().Set("ETag", tag)
		if q.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		r.sent = append(r.sent, q.URL.Path)
		_, _ = w.Write(b)
	}))
	t.Cleanup(web.Close)
	var ca bytes.Buffer
	reg := func() string {
		o := olareg.New(config.Config{Storage: config.ConfigStorage{StoreType: config.StoreMem}})
		s := httptest.NewTLSServer(o)
		t.Cleanup(func() { s.Close(); _ = o.Close() })
		_ = pem.Encode(&ca, &pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
		return strings.TrimPrefix(s.URL, "https://")
	}
	r.upstream = reg()
	internal := reg()
	_ = pem.Encode(&ca, &pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw})
	opts := egress.Options{Direct: true, CA: ca.Bytes()}
	c, err := r.f.Client(opts)
	if err != nil {
		t.Fatal(err)
	}
	r.Mirror = &Mirror{Store: store, Egress: r.f, Options: opts, Dir: t.TempDir(), Now: func() time.Time { return r.now }, Backoff: time.Millisecond,
		Internal: &Internal{Host: internal, Project: "oci-sync-db", Client: c.Client},
		Sources: Sources{TrivyDB: r.upstream + "/aquasec/trivy-db:2", JavaDB: r.upstream + "/aquasec/trivy-java-db:1", Checks: r.upstream + "/aquasec/trivy-checks:2", OSV: web.URL + "/osv",
			Ecosystems: []string{"npm", "Rocky Linux"}, NVD: web.URL + "/nvd", NVDFrom: 2026, KEV: web.URL + "/kev.json", EPSS: web.URL + "/epss.csv.gz"}}
	r.good()
	return r
}

func (r *rig) set(path string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b == nil {
		delete(r.files, path)
	} else {
		r.files[path] = b
	}
}

const trivyLayer = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"

// publish puts a one-layer artifact upstream.
func (r *rig) publish(repo, tag, mediaType string, body []byte) {
	r.t.Helper()
	ctx := context.Background()
	c, _ := r.f.Client(r.Options)
	rc := newClient(r.upstream, "", "", c.Client)
	to, err := ref.New(r.upstream + "/" + repo)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, b := range [][]byte{body, []byte("{}")} {
		if _, err := rc.BlobPut(ctx, to, descriptor.Descriptor{Digest: digest.FromBytes(b), Size: int64(len(b))}, bytes.NewReader(b)); err != nil {
			r.t.Fatal(err)
		}
	}
	raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"%s","size":2},"layers":[{"mediaType":%q,"digest":"%s","size":%d}]}`,
		digest.FromString("{}"), mediaType, digest.FromBytes(body), len(body))
	m, err := manifest.New(manifest.WithRaw(raw))
	if err == nil {
		err = rc.ManifestPut(ctx, to.SetTag(tag), m)
	}
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) trivy(at time.Time, n int) {
	var list []scantest.Advisory
	for i := range n {
		list = append(list, scantest.Adv(fmt.Sprintf("CVE-2026-%04d", i), "alpine 3.18", "openssl", "9", "HIGH"))
	}
	r.publish("aquasec/trivy-db", "2", trivyLayer, tarDir(r.t, scantest.TrivyDB(r.t, at, list...)))
}

func (r *rig) osv(n int, extra ...string) {
	var rec []string
	for i := range n {
		rec = append(rec, scantest.OSVRecord(fmt.Sprintf("GHSA-%d", i), "npm", "x", "2", ""))
	}
	r.set("/osv/npm/all.zip", scantest.Zip(append(rec, extra...)...))
}

// good publishes a valid version of every feed, one hour old.
func (r *rig) good() {
	at := r.now.Add(-time.Hour)
	r.trivy(at, 10)
	r.publish("aquasec/trivy-checks", "2", "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip", scantest.Checks(r.t, nil))
	r.publish("aquasec/trivy-java-db", "1", "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip", tarDir(r.t, scantest.JavaDB(r.t, at, "g", "a", "1", "x")+"/java-db"))
	r.osv(10, strings.Replace(scantest.OSVRecord("GHSA-new", "npm", "x", "2", ""), "2026-01-01T00:00:00Z", at.Format(time.RFC3339), 1))
	r.set("/osv/Rocky Linux/all.zip", scantest.Zip(scantest.OSVRecord("RLSA-1", "Rocky Linux", "x", "2", "")))
	r.set("/nvd/nvdcve-2.0-2026.json.gz", gz(fmt.Appendf(nil, `{"timestamp":%q,"vulnerabilities":[
		{"cve":{"id":"CVE-2026-0001","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}],"cvssMetricV2":[{"cvssData":{"baseScore":5}}]},"weaknesses":[{"description":[{"value":"CWE-79"},{"value":"NVD-CWE-noinfo"}]}]}},
		{"cve":{"id":"CVE-2026-0002","metrics":{}}}]}`, at.Format("2006-01-02T15:04:05.000"))))
	r.set("/kev.json", fmt.Appendf(nil, `{"dateReleased":%q,"count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`, at.Format(time.RFC3339)))
	r.set("/epss.csv.gz", gz(fmt.Appendf(nil, "#model_version:v1,score_date:%s\ncve,epss,percentile\nCVE-2026-0001,0.97,0.99\nCVE-2026-0002,0.01,0.1\n", at.Format("2006-01-02T15:04:05-0700"))))
}

func (r *rig) run() map[string]gen.VulnFeed {
	r.t.Helper()
	if err := r.Run(context.Background()); err != nil {
		r.t.Fatal(err)
	}
	list, err := r.Store.ListFeeds(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]gen.VulnFeed{}
	for _, f := range list {
		out[f.Name] = f
	}
	return out
}

func (r *rig) snapshot() *Snapshot {
	r.t.Helper()
	s, err := r.Snapshot(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func TestMirror(t *testing.T) {
	r := newRig(t)
	if s := r.snapshot(); len(s.Reasons) != 3 || s.TrivyDir != "" || s.OSVDir != "" {
		t.Errorf("before the first run: %+v", s)
	}
	for name, f := range r.run() {
		if f.Message != "" || f.Digest == "" || f.Records == 0 || f.UpdatedAt == nil || name != Checks && r.now.Sub(*f.UpdatedAt).Round(time.Minute) != time.Hour {
			t.Errorf("%s: %+v", name, f)
		}
	}
	s := r.snapshot()
	if len(s.Reasons) != 0 || len(s.Digests) != 8 {
		t.Errorf("%+v", s)
	}
	for _, p := range []string{s.TrivyDir + "/trivy.db", s.TrivyDir + "/metadata.json", s.JavaDir + "/java-db/trivy-java.db", s.OSVDir + "/osv-scalibr/npm/all.zip", s.OSVDir + "/osv-scalibr/Rocky Linux/all.zip"} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	rows, err := r.Store.Enrichment(context.Background(), []string{"CVE-2026-0001", "CVE-2026-0002"})
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	slices.SortFunc(rows, func(a, b gen.CveEnrichment) int { return strings.Compare(a.Cve, b.Cve) })
	if a := rows[0]; *a.Cvss != 9.8 || !slices.Equal(a.Cwe, []string{"CWE-79"}) || !a.Kev || *a.Epss != 0.97 {
		t.Errorf("%+v", a)
	}
	if b := rows[1]; b.Cvss != nil || len(b.Cwe) != 0 || b.Kev || *b.Epss != 0.01 {
		t.Errorf("%+v", b)
	}
	// A CVE that leaves the catalog stops being marked.
	r.now = r.now.Add(time.Hour)
	r.set("/kev.json", fmt.Appendf(nil, `{"dateReleased":%q,"count":1,"vulnerabilities":[{"cveID":"CVE-2026-0002"}]}`, r.now.Format(time.RFC3339)))
	r.run()
	rows, _ = r.Store.Enrichment(context.Background(), []string{"CVE-2026-0001"})
	if rows[0].Kev {
		t.Error("KEV was not cleared")
	}
}

// Every bad version is refused, says why, and leaves the last good one in use.
func TestRejectedVersions(t *testing.T) {
	r := newRig(t)
	r.run()
	r.now = r.now.Add(2 * time.Hour)
	fresh := r.now.Add(-time.Minute)
	untouched := func(feed, name, want string, bad func()) {
		t.Helper()
		r.good()
		before := r.run()
		if before[feed].Message != "" {
			t.Fatalf("%s: the good version was refused: %s", feed, before[feed].Message)
		}
		bad()
		f := r.run()[feed]
		if f.Digest != before[feed].Digest || !f.UpdatedAt.Equal(*before[feed].UpdatedAt) || !strings.Contains(f.Message, want) {
			t.Errorf("%s: %s: %+v", feed, name, f)
		}
		if s := r.snapshot(); s.Digests[feed] != before[feed].Digest {
			t.Errorf("%s: the bad version is in use", name)
		}
	}
	trivyTar := func(edit func(dir string)) []byte {
		d := scantest.TrivyDB(t, fresh, scantest.Adv("CVE-2026-0001", "alpine 3.18", "a", "1", "HIGH"))
		edit(d)
		return tarDir(t, d)
	}
	for name, c := range map[string]struct {
		do   func()
		want string
	}{
		"far fewer records": {func() { r.trivy(fresh, 4) }, "only 4 records"},
		"older":             {func() { r.trivy(r.now.Add(-72*time.Hour), 10) }, "older"},
		"from the future":   {func() { r.trivy(r.now.Add(48*time.Hour), 10) }, "future"},
		"empty":             {func() { r.trivy(fresh, 0) }, "rejected"},
		"another media type (an image)": {func() {
			r.publish("aquasec/trivy-db", "2", "application/vnd.oci.image.layer.v1.tar+gzip", trivyTar(func(string) {}))
		}, "not a database"},
		"another schema": {func() {
			r.publish("aquasec/trivy-db", "2", trivyLayer, trivyTar(func(d string) {
				_ = os.WriteFile(d+"/metadata.json", fmt.Appendf(nil, `{"Version":3,"UpdatedAt":%q}`, fresh.Format(time.RFC3339)), 0o600)
			}))
		}, "schema version"},
		"no metadata": {func() {
			r.publish("aquasec/trivy-db", "2", trivyLayer, trivyTar(func(d string) { _ = os.Remove(d + "/metadata.json") }))
		}, "no metadata"},
		"a damaged database": {func() {
			r.publish("aquasec/trivy-db", "2", trivyLayer, trivyTar(func(d string) { _ = os.WriteFile(d+"/trivy.db", []byte("garbage"), 0o600) }))
		}, "rejected"},
		"not an archive": {func() { r.publish("aquasec/trivy-db", "2", trivyLayer, []byte("x")) }, "not a gzip"},
	} {
		untouched(TrivyDB, name, c.want, c.do)
	}
	for name, e := range map[string]func(*tar.Writer){
		"traversal": func(w *tar.Writer) {
			_ = w.WriteHeader(&tar.Header{Name: "../evil", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			_, _ = w.Write([]byte("x"))
		},
		"absolute": func(w *tar.Writer) {
			_ = w.WriteHeader(&tar.Header{Name: "/tmp/evil", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			_, _ = w.Write([]byte("x"))
		},
		"a link": func(w *tar.Writer) {
			_ = w.WriteHeader(&tar.Header{Name: "trivy.db", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
		},
		"a nested path": func(w *tar.Writer) {
			_ = w.WriteHeader(&tar.Header{Name: "a/b", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			_, _ = w.Write([]byte("x"))
		},
	} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		e(w)
		_ = w.Close()
		untouched(TrivyDB, name, "unexpected", func() { r.publish("aquasec/trivy-db", "2", trivyLayer, gz(b.Bytes())) })
	}
	good := scantest.OSVRecord("GHSA-ok", "npm", "x", "2", "")
	for name, c := range map[string]struct {
		do   func()
		want string
	}{
		// The scanner would drop this record without a word.
		"one record with an unknown field": {func() { r.osv(20, strings.Replace(good, `"id"`, `"new_field":1,"id"`, 1)) }, "cannot parse"},
		"one broken record":                {func() { r.osv(20, "{") }, "cannot parse"},
		"a record without an id":           {func() { r.osv(20, `{"modified":"2026-01-01T00:00:00Z"}`) }, "cannot parse"},
		"a missing ecosystem":              {func() { r.set("/osv/Rocky Linux/all.zip", nil) }, "Rocky Linux: the source answered 404"},
		"an empty ecosystem":               {func() { r.set("/osv/Rocky Linux/all.zip", scantest.Zip()) }, "no records"},
		"not a zip":                        {func() { r.set("/osv/npm/all.zip", []byte("x")) }, "not a zip"},
		"far fewer":                        {func() { r.osv(1, strings.Replace(good, "2026-01-01T00:00:00Z", fresh.Format(time.RFC3339), 1)) }, "only 3 records"},
	} {
		untouched(OSV, name, c.want, c.do)
	}
	for name, body := range map[string]string{
		"wrong count": `{"dateReleased":"2026-11-29T13:59:00Z","count":2,"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`,
		"no date":     `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`,
		"empty":       `{"dateReleased":"2026-11-29T13:59:00Z","count":0,"vulnerabilities":[]}`,
		"not JSON":    `<html>`,
	} {
		untouched(KEV, name, "rejected", func() { r.set("/kev.json", []byte(body)) })
	}
	for name, body := range map[string]string{
		"a score above 1": "#score_date:2026-11-29T13:59:00Z\ncve,epss,percentile\nCVE-2026-0001,1.5,1\n", "NaN": "#score_date:2026-11-29T13:59:00Z\ncve,epss,percentile\nCVE-2026-0001,NaN,1\n",
		"a duplicate": "#score_date:2026-11-29T13:59:00Z\ncve,epss,percentile\nCVE-2026-0001,0.1,1\nCVE-2026-0001,0.2,1\n", "no date": "cve,epss,percentile\n",
		"columns": "#score_date:2026-11-29T13:59:00Z\nepss,cve\n0.1,CVE-2026-0001\n",
	} {
		untouched(EPSS, name, "rejected", func() { r.set("/epss.csv.gz", gz([]byte(body))) })
	}
	untouched(NVD, "not gzip", "rejected", func() { r.set("/nvd/nvdcve-2.0-2026.json.gz", []byte("x")) })
	untouched(NVD, "missing", "404", func() { r.set("/nvd/nvdcve-2.0-2026.json.gz", nil) })

	// One bad feed does not stop the others, and a good run clears the message.
	r.good()
	before := r.run()
	r.set("/kev.json", nil)
	r.trivy(fresh, 12)
	after := r.run()
	if after[TrivyDB].Digest == before[TrivyDB].Digest || after[KEV].Message == "" {
		t.Errorf("%+v %+v", after[TrivyDB], after[KEV])
	}
	r.good()
	r.set("/kev.json", []byte(`{"dateReleased":"2026-11-29T13:59:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`))
	if f := r.run()[KEV]; f.Message != "" {
		t.Errorf("%+v", f)
	}
}

// TestMain keeps expected failures out of the output.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	m.Run()
}

func TestSnapshotCompleteness(t *testing.T) {
	r := newRig(t)
	r.run()
	has := func(want ...string) {
		t.Helper()
		if s := r.snapshot(); !slices.Equal(s.Reasons, want) {
			t.Errorf("got %v, want %v", s.Reasons, want)
		}
	}
	set := func(name string, on bool) {
		if err := r.Store.SetFeed(context.Background(), gen.SetFeedParams{Name: name, Enabled: on, MaxAgeHours: 48}); err != nil {
			t.Fatal(err)
		}
	}
	has()
	start := r.now
	r.now = start.Add(48 * time.Hour)
	has("the osv database is older than 48 hours", "the trivy-db database is older than 48 hours")
	set(TrivyDB, false)
	has("the osv database is older than 48 hours") // the Java database is only Trivy's
	if s := r.snapshot(); s.TrivyDir != "" || s.JavaDir != "" || s.OSVDir == "" {
		t.Errorf("%+v", s)
	}
	set(OSV, false)
	has("no vulnerability source is enabled")
	r.now = start
	set(TrivyDB, true)
	has()
	// Enrichment never makes a scan incomplete.
	for _, f := range []string{NVD, KEV, EPSS} {
		set(f, false)
	}
	has()
}

// Only the version that was validated may be used, whatever the registry holds.
func TestTamperedInternalRegistry(t *testing.T) {
	r := newRig(t)
	want := r.run()[TrivyDB].Digest
	ctx := context.Background()
	evil := filepath.Join(t.TempDir(), "db.tar.gz")
	_ = os.WriteFile(evil, tarDir(t, scantest.TrivyDB(t, r.now)), 0o600) // no advisories at all
	if _, err := r.Internal.Push(ctx, TrivyDB, &content{files: []file{{"db.tar.gz", evil}}, updated: r.now, records: 99}); err != nil {
		t.Fatal(err)
	}
	s := r.snapshot()
	if s.Digests[TrivyDB] != want || !strings.HasSuffix(s.TrivyDir, strings.TrimPrefix(want, "sha256:")) {
		t.Errorf("%+v", s)
	}
	if _, n, err := checkTrivyDB(s.TrivyDir); err != nil || n != 10 {
		t.Errorf("%d advisories, %v", n, err)
	}
	if err := r.Store.FeedFetched(ctx, gen.FeedFetchedParams{Name: OSV, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("gone"))), UpdatedAt: &r.now, Records: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Snapshot(ctx); err == nil {
		t.Error("a missing version was ignored")
	}
}

func TestPreviousVersionIsKept(t *testing.T) {
	r := newRig(t)
	first := r.run()[TrivyDB].Digest
	r.now = r.now.Add(2 * time.Hour)
	r.trivy(r.now, 11)
	second := r.run()[TrivyDB].Digest
	rc, ref, _ := r.Internal.open(TrivyDB)
	for tag, want := range map[string]string{"previous": first, "latest": second} {
		m, err := rc.ManifestHead(context.Background(), ref.SetTag(tag))
		if err != nil || m.GetDescriptor().Digest.String() != want {
			t.Errorf("%s: %v", tag, err)
		}
	}
	if first == second {
		t.Error("the version did not change")
	}
}

// The same against the registry we recommend.
func TestMirrorOnZot(t *testing.T) {
	host, ca := zottest.Start(t)
	r := newRig(t)
	c, err := r.f.Client(egress.Options{Direct: true, CA: []byte(ca), CredentialHost: host})
	if err != nil {
		t.Fatal(err)
	}
	r.Internal = &Internal{Host: host, Project: "oci-sync-db", User: "u", Password: "p", Client: c.Client}
	for name, f := range r.run() {
		if f.Message != "" || f.Digest == "" {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if s := r.snapshot(); len(s.Reasons) != 0 || s.TrivyDir == "" || s.OSVDir == "" || s.JavaDir == "" {
		t.Errorf("%+v", s)
	}
	r.now = r.now.Add(2 * time.Hour)
	r.trivy(r.now, 11)
	if f := r.run()[TrivyDB]; f.Message != "" {
		t.Errorf("%+v", f)
	}
	r.Internal.Password = "wrong"
	r.now = r.now.Add(2 * time.Hour)
	r.trivy(r.now, 12)
	if f := r.run()[TrivyDB]; !strings.Contains(f.Message, "internal registry") && f.Message != "the registry returned an unexpected status" {
		t.Errorf("a push that failed was not reported: %+v", f)
	}
}

// NVD is 25 files, and real servers drop connections.
func TestDroppedConnections(t *testing.T) {
	r := newRig(t)
	const nvd = "/nvd/nvdcve-2.0-2026.json.gz"
	r.drop[nvd], r.drop["/osv/npm/all.zip"], r.drop["/kev.json"] = 3, 1, 2
	for name, f := range r.run() {
		if f.Message != "" || f.Digest == "" {
			t.Errorf("%s: %+v", name, f)
		}
	}
	r.drop[nvd] = 99
	if f := r.run()[NVD]; f.Message == "" || f.Digest == "" {
		t.Errorf("a persistent failure must be reported, and keep the last version: %+v", f)
	}
	// What will not change is not repeated.
	r.drop[nvd] = 0
	r.set(nvd, nil)
	start := time.Now()
	r.Backoff = time.Minute
	if f := r.run()[NVD]; !strings.Contains(f.Message, "404") || time.Since(start) > 30*time.Second {
		t.Errorf("%+v", f)
	}
}

// OSV is gigabytes, most of it unchanged from one run to the next.
func TestUnchangedFilesAreReused(t *testing.T) {
	r := newRig(t)
	first := r.run()[OSV]
	r.snapshot() // unpacks the local copy
	osv := func() []string {
		r.mu.Lock()
		defer r.mu.Unlock()
		out := []string{}
		for _, p := range r.sent {
			if strings.HasPrefix(p, "/osv/") {
				out = append(out, p)
			}
		}
		r.sent = nil
		return out
	}
	osv()
	if f := r.run()[OSV]; f.Digest != first.Digest || f.Message != "" {
		t.Errorf("%+v", f)
	}
	if got := osv(); len(got) != 0 {
		t.Errorf("unchanged files were downloaded: %v", got)
	}
	r.now = r.now.Add(time.Hour)
	r.osv(12, strings.Replace(scantest.OSVRecord("GHSA-newer", "npm", "x", "2", ""), "2026-01-01T00:00:00Z", r.now.Format(time.RFC3339), 1))
	if f := r.run()[OSV]; f.Digest == first.Digest || f.Records != 14 {
		t.Errorf("%+v", f)
	}
	if got := osv(); !slices.Equal(got, []string{"/osv/npm/all.zip"}) {
		t.Errorf("only npm changed, but %v were downloaded", got)
	}
	// Without the local copy there is nothing to reuse.
	s := r.snapshot()
	if err := os.RemoveAll(s.OSVDir); err != nil {
		t.Fatal(err)
	}
	if f := r.run()[OSV]; f.Message != "" {
		t.Errorf("%+v", f)
	}
	if got := osv(); len(got) != 2 {
		t.Errorf("%v", got)
	}
	// Changing how severities are decided outdates scans.
	was := r.snapshot().Digests["rating"]
	if err := r.Store.SetRating(context.Background(), gen.SetRatingParams{IgnoreCopiedScores: true}); err != nil {
		t.Fatal(err)
	}
	if s := r.snapshot(); s.Digests["rating"] == was || !s.Rating.IgnoreCopied {
		t.Errorf("%+v", s)
	}
}

// Checks judge charts only. They must be usable, and change nothing about images.
func TestChecksFeed(t *testing.T) {
	r := newRig(t)
	const mt = "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip"
	first := r.run()[Checks]
	s := r.snapshot()
	if s.ChecksDir == "" || s.ChecksVersion != first.Digest || s.Digests[Checks] != "" {
		t.Errorf("%+v", s)
	}
	if _, err := os.Stat(s.ChecksDir + "/policies/lib/kubernetes/kubernetes.rego"); err != nil {
		t.Error(err)
	}
	// The same bundle keeps its version, so nothing is checked again.
	r.now = r.now.Add(time.Hour)
	if f := r.run()[Checks]; f.Digest != first.Digest || f.Message != "" {
		t.Errorf("%+v", f)
	}
	r.publish("aquasec/trivy-checks", "2", mt, scantest.Checks(t, map[string]string{"policies/x.rego": "package x\n"}))
	second := r.run()[Checks]
	if second.Digest == first.Digest || second.Records != first.Records+1 {
		t.Errorf("%+v", second)
	}
	for name, body := range map[string][]byte{
		"not a check":  scantest.Checks(t, map[string]string{"policies/x.rego": "this is not rego"}),
		"escaping":     scantest.Checks(t, map[string]string{"../../x.rego": "package x\n"}),
		"few":          scantest.Tar(t, map[string]string{"policies/x.rego": "package x\n"}),
		"none":         scantest.Tar(t, map[string]string{"README": "x"}),
		"far too much": scantest.Checks(t, map[string]string{"big.json": strings.Repeat("0", maxChecks)}),
		"not a tar":    []byte("x"),
	} {
		r.publish("aquasec/trivy-checks", "2", mt, body)
		if f := r.run()[Checks]; f.Digest != second.Digest || f.Message == "" {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// Off or never fetched, charts are checked with the scanner's own checks, and
	// images are not affected.
	if err := r.Store.SetFeed(context.Background(), gen.SetFeedParams{Name: Checks, Enabled: false, MaxAgeHours: 8760}); err != nil {
		t.Fatal(err)
	}
	if s := r.snapshot(); s.ChecksDir != "" || len(s.Reasons) != 0 {
		t.Errorf("%+v", s)
	}
}

// The firewall allowlist is made from these.
func TestSourcesHosts(t *testing.T) {
	want := map[string]string{TrivyDB: "registry-1.docker.io", JavaDB: "registry-1.docker.io", Checks: "registry-1.docker.io", OSV: "osv-vulnerabilities.storage.googleapis.com", NVD: "nvd.nist.gov", KEV: "www.cisa.gov", EPSS: "epss.empiricalsecurity.com"}
	if got := Defaults().Configured(); !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
	if got := (Sources{TrivyDB: "mirror.corp:5000/aquasec/trivy-db:2", OSV: "https://mirror.corp:8443/osv"}).Configured(); got[TrivyDB] != "mirror.corp:5000" || got[OSV] != "mirror.corp:8443" || len(got) != 2 {
		t.Errorf("%v", got)
	}
	r := newRig(t)
	r.run()
	seen := r.Seen()
	for _, f := range []string{TrivyDB, JavaDB, Checks, OSV, NVD, KEV, EPSS} {
		if len(seen[f]) != 1 || !strings.HasPrefix(seen[f][0], "127.0.0.1:") {
			t.Errorf("%s: %v", f, seen[f])
		}
	}
	if seen[TrivyDB][0] != r.upstream || seen[NVD][0] == r.upstream {
		t.Errorf("%v", seen)
	}
}
