// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"encoding/pem"

	godigest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"helm.sh/helm/v3/pkg/chart/loader"

	"ocisync/internal/httpapi/oas"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/trust/trusttest"
)

const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: x}\nspec:\n  containers:\n  - {name: x, image: \"evil.example/x:1\", securityContext: {privileged: true}}\n"

func chartFiles(name, version string, deps ...string) map[string]string {
	y := fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\ndescription: a test\n", name, version)
	if len(deps) > 0 {
		y += "dependencies:\n"
		for _, d := range deps {
			p := strings.Split(d, " ")
			y += fmt.Sprintf("- {name: %s, version: %q, repository: %q}\n", p[0], p[1], p[2])
		}
	}
	return map[string]string{name + "/Chart.yaml": y, name + "/values.yaml": "a: 1\n", name + "/templates/pod.yaml": pod}
}

// helmRepo is a classic chart repository.
type helmRepo struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte
	index map[string][]string
	lie   bool // the index gives another digest
	got   []string
}

func newHelm(t *testing.T) *helmRepo {
	h := &helmRepo{files: map[string][]byte{}, index: map[string][]string{}}
	h.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.got = append(h.got, r.URL.Path)
		if r.URL.Path == "/index.yaml" {
			fmt.Fprint(w, "apiVersion: v1\nentries:\n")
			for n, vs := range h.index {
				fmt.Fprintf(w, "  %s:\n", n)
				for _, v := range vs {
					b := h.files["/"+n+"-"+v+".tgz"]
					d := godigest.FromBytes(b).Encoded()
					if h.lie {
						d = strings.Repeat("0", 64)
					}
					fmt.Fprintf(w, "  - {apiVersion: v2, name: %s, version: %q, digest: %s, created: 2026-01-01T00:00:00Z, urls: [%q]}\n", n, v, d, n+"-"+v+".tgz")
				}
			}
			return
		}
		if b, ok := h.files[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *helmRepo) put(name, version string, tgz []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.files["/"+name+"-"+version+".tgz"] == nil {
		h.index[name] = append(h.index[name], version)
	}
	h.files["/"+name+"-"+version+".tgz"] = tgz
}

func (h *helmRepo) downloads() (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.got {
		if strings.HasSuffix(p, ".tgz") {
			n++
		}
	}
	return
}

func (l *line) helmRegistry(h *helmRepo, alias string) oas.Registry {
	l.t.Helper()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}))
	test := l.test(l.bg, oas.RegistryTestRequest{Connection: oas.RegistryConnection{Type: "helm", Url: h.URL, Auth: "anonymous", Direct: true, Ca: &ca}})
	req := create(test.Id, alias)
	req.RateLimitPerHour, req.Name = 0, alias
	r := decode[oas.Registry](l.t, l.must(201, l.bg, "POST", "/platform/registries", req))
	l.must(204, l.olivia, "PUT", "/projects/"+l.project+"/settings/registries/"+r.Id.String(), nil)
	return r
}

func (l *line) chartRule(r oas.Registry, name string) oas.Rule {
	s := l.spec(name, oas.Filter{})
	s.RegistryId = r.Id
	return l.create(s)
}

// pulled reads a chart back from the internal registry.
func (l *line) pulled(repo, tag string) (ocispec.Manifest, []byte) {
	l.t.Helper()
	var m ocispec.Manifest
	if err := json.Unmarshal(l.internal.fetch(l.t, repo+"/manifests/"+tag), &m); err != nil {
		l.t.Fatal(err)
	}
	if len(m.Layers) != 1 {
		l.t.Fatalf("%+v", m)
	}
	return m, l.internal.fetch(l.t, repo+"/blobs/"+m.Layers[0].Digest.String())
}

func TestCharts(t *testing.T) {
	l := newLine(t)
	l.feeds()
	h := newHelm(t)
	reg := l.helmRegistry(h, "charts")
	dest := func(n string) string { return "mine/charts/" + n }

	app := scantest.Tar(t, chartFiles("app", "1.0.0+build.1"))
	h.put("app", "1.0.0+build.1", app)
	rule := l.chartRule(reg, "app")
	l.is(l.sync(rule)["1.0.0+build.1"], "pushed", "")
	const tag = "1.0.0_build.1"
	m, got := l.pulled(dest("app"), tag)
	if string(got) != string(app) || m.Config.MediaType != "application/vnd.cncf.helm.config.v1+json" || m.Layers[0].MediaType != "application/vnd.cncf.helm.chart.content.v1.tar+gzip" {
		t.Errorf("%+v: the archive must be byte-identical", m)
	}
	if c, err := loader.LoadArchive(strings.NewReader(string(got))); err != nil || c.Metadata.Name != "app" {
		t.Error(err)
	}
	if err := l.internal.admitted(t, dest("app"), tag, l.ca, "first"); err != nil {
		t.Error(err)
	}
	d := l.internal.digest(t, dest("app"), tag)
	refs := l.internal.referrers(t, dest("app"), d)
	if len(refs[reportType]) != 1 || len(refs["application/spdx+json"]) != 0 {
		t.Errorf("%v", refs)
	}
	if p := l.pushes("?limit=1").Items[0]; p.Source != godigest.FromBytes(app).String() || *p.Digest != d || p.Repackaged != nil {
		t.Errorf("%+v", p)
	}
	var detail oas.ImageDetail
	for _, i := range l.images() {
		if i.Repository == "app" {
			if i.Platform != "chart" || i.Counts == nil || i.Counts.High == 0 {
				t.Errorf("%+v", i)
			}
			detail = decode[oas.ImageDetail](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/images/"+i.Id.String(), nil))
		}
	}
	if len(detail.Misconfigurations) == 0 || detail.Unchecked != nil || len(detail.Findings) != 0 || len(detail.Signatures) != 1 || !detail.Complete {
		t.Fatalf("%+v", detail)
	}
	privileged := false
	for _, x := range detail.Misconfigurations {
		privileged = privileged || strings.Contains(strings.ToLower(x.Title+x.Message), "privileged") && x.Severity == "high"
	}
	if !privileged {
		t.Errorf("the privileged container was not reported: %+v", detail.Misconfigurations)
	}
	// They are reported and block nothing, and are no risk to accept.
	if in := decode[[]oas.InboxItem](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/risks/inbox", nil)); len(in) != 0 {
		t.Errorf("%+v", in)
	}
	// Images named in templates are never pulled.
	if n := l.up.blobs(); n != 0 {
		t.Errorf("%d blobs", n)
	}
	n := h.downloads()
	l.is(l.sync(rule)["1.0.0+build.1"], "pushed", "already up to date")
	if h.downloads() != n {
		t.Error("an unchanged chart was downloaded again")
	}

	t.Run("already vendored", func(t *testing.T) {
		f := chartFiles("full", "1.0.0", "dep ^1.0 https://unknown.example")
		f["full/charts/dep-1.2.0.tgz"] = string(scantest.Tar(t, chartFiles("dep", "1.2.0")))
		full := scantest.Tar(t, f)
		h.put("full", "1.0.0", full)
		l.is(l.sync(l.chartRule(reg, "full"))["1.0.0"], "pushed", "")
		if _, got := l.pulled(dest("full"), "1.0.0"); string(got) != string(full) {
			t.Error("it was changed")
		}
	})
	t.Run("vendoring", func(t *testing.T) {
		for _, v := range []string{"1.0.0", "1.9.0", "1.10.0", "2.0.0", "1.11.0-rc.1"} {
			h.put("dep", v, scantest.Tar(t, chartFiles("dep", v)))
		}
		f := chartFiles("parent", "1.0.0", "dep ^1.0 "+h.URL+"/")
		f["parent/odd.txt"] = "kept\r\nas it is"
		h.put("parent", "1.0.0", scantest.Tar(t, f))
		r := l.chartRule(reg, "parent")
		l.is(l.sync(r)["1.0.0"], "pushed", "")
		_, got := l.pulled(dest("parent"), "1.0.0")
		c, err := loader.LoadArchive(strings.NewReader(string(got)))
		if err != nil || len(c.Dependencies()) != 1 || c.Dependencies()[0].Metadata.Version != "1.10.0" {
			t.Fatalf("%v %+v", err, c)
		}
		kept := false
		for _, x := range c.Raw {
			kept = kept || x.Name == "odd.txt" && string(x.Data) == "kept\r\nas it is"
		}
		if !kept || string(c.Raw[0].Data) == "" {
			t.Error("other files changed")
		}
		p := l.pushes("?limit=1").Items[0]
		if p.Repackaged == nil || !*p.Repackaged || p.Source != godigest.FromBytes(h.files["/parent-1.0.0.tgz"]).String() {
			t.Errorf("%+v", p)
		}
		before := l.internal.digest(t, dest("parent"), "1.0.0")
		l.is(l.sync(r)["1.0.0"], "pushed", "already up to date")
		l.resetInternal()
		l.is(l.sync(r)["1.0.0"], "pushed", "")
		if after := l.internal.digest(t, dest("parent"), "1.0.0"); after != before {
			t.Error("the same chart was packaged differently")
		}
	})
	t.Run("a lock file decides", func(t *testing.T) {
		f := chartFiles("locked", "1.0.0", "dep ^1.0 "+h.URL)
		f["locked/Chart.lock"] = fmt.Sprintf("dependencies:\n- {name: dep, version: 1.9.0, repository: %q}\ndigest: sha256:x\ngenerated: \"2026-01-01T00:00:00Z\"\n", h.URL)
		h.put("locked", "1.0.0", scantest.Tar(t, f))
		l.is(l.sync(l.chartRule(reg, "locked"))["1.0.0"], "pushed", "")
		_, got := l.pulled(dest("locked"), "1.0.0")
		if c, err := loader.LoadArchive(strings.NewReader(string(got))); err != nil || c.Dependencies()[0].Metadata.Version != "1.9.0" {
			t.Errorf("%v", err)
		}
	})
	status := "failed"
	refuse := func(name string, tgz []byte, why string) {
		t.Helper()
		h.put(name, "1.0.0", tgz)
		l.is(l.sync(l.chartRule(reg, name))["1.0.0"], status, why)
		if l.internal.digest(t, dest(name), "1.0.0") != "" {
			t.Errorf("%s was pushed", name)
		}
	}
	t.Run("dependencies from elsewhere", func(t *testing.T) {
		other := newHelm(t)
		other.put("dep", "1.0.0", scantest.Tar(t, chartFiles("dep", "1.0.0")))
		refuse("stranger", scantest.Tar(t, chartFiles("stranger", "1.0.0", "dep ^1.0 "+other.URL)), "not a registry this project may use")
		refuse("local", scantest.Tar(t, chartFiles("local", "1.0.0", "dep ^1.0 file:///etc")), "not a registry this project may use")
		refuse("prefix", scantest.Tar(t, chartFiles("prefix", "1.0.0", "dep ^1.0 "+h.URL+".evil.example")), "not a registry this project may use")
		refuse("alias", scantest.Tar(t, chartFiles("alias", "1.0.0", "dep ^1.0 @charts")), "not a registry this project may use")
		if len(other.got) != 0 {
			t.Errorf("a host outside the project was contacted: %v", other.got)
		}
		refuse("nothing", scantest.Tar(t, chartFiles("nothing", "1.0.0", "dep ^9.0 "+h.URL)), "no version")
		h.put("hollow", "1.0.0", scantest.Tar(t, chartFiles("hollow", "1.0.0", "dep ^1.0 "+h.URL)))
		f := chartFiles("inside", "1.0.0", "dep ^1.0 "+h.URL)
		f["inside/charts/dep-1.0.0.tgz"] = string(scantest.Tar(t, chartFiles("dep", "1.0.0", "other ^1.0 "+h.URL)))
		refuse("inside", scantest.Tar(t, f), "does not contain")
		refuse("deep", scantest.Tar(t, chartFiles("deep", "1.0.0", "hollow ^1.0 "+h.URL)), "does not contain")
	})
	t.Run("hostile archives", func(t *testing.T) {
		status = "incomplete"
		refuse("garbage", []byte("not an archive"), "cannot be read")
		status = "failed"
		refuse("renamed", scantest.Tar(t, chartFiles("other", "1.0.0")), "another chart or version")
		refuse("version", scantest.Tar(t, chartFiles("version", "9.0.0")), "another chart or version")
		status = "incomplete"
		f := chartFiles("up", "1.0.0", "dep ^1.0 "+h.URL)
		f["up/../../evil"] = "x"
		refuse("up", scantest.Tar(t, f), "cannot be read")
		status = "failed"
		h.put("lie", "1.0.0", scantest.Tar(t, chartFiles("lie", "1.0.0")))
		h.lie = true
		l.is(l.sync(l.chartRule(reg, "lie"))["1.0.0"], "failed", "does not match the digest")
		h.lie = false
	})
	t.Run("templates that do not render", func(t *testing.T) {
		f := chartFiles("needs", "1.0.0")
		f["needs/templates/x.yaml"] = `{{ required "a value is required" .Values.missing }}`
		h.put("needs", "1.0.0", scantest.Tar(t, f))
		l.is(l.sync(l.chartRule(reg, "needs"))["1.0.0"], "pushed", "")
		for _, i := range l.images() {
			if i.Repository == "needs" {
				d := decode[oas.ImageDetail](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/images/"+i.Id.String(), nil))
				if d.Unchecked == nil || !strings.Contains(*d.Unchecked, "do not render") {
					t.Errorf("an unchecked chart looks clean: %+v", d)
				}
			}
		}
	})
	t.Run("a required signature", func(t *testing.T) {
		_, pub := trusttest.Key(t)
		raw, _ := json.Marshal(oas.TrustSpec{Method: "cosign_key", Scope: ".*/app", Enforcement: "required", PublicKey: &pub})
		if err := l.asOwner("INSERT INTO trust_policies (name, spec, tested_at) VALUES ('p', $1, now())", raw); err != nil {
			t.Fatal(err)
		}
		l.is(l.sync(rule)["1.0.0+build.1"], "untrusted", "no signature")
		l.mustOwnerExec("DELETE FROM trust_policies")
	})
}

func TestOCICharts(t *testing.T) {
	l := newLine(t)
	l.feeds()
	push := func(repo, tag string, tgz []byte, layers ...string) string {
		cfg := []byte(`{"name":"x","version":"1.0.0"}`)
		ls := fmt.Sprintf(`{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip","digest":"%s","size":%d}`, godigest.FromBytes(tgz), len(tgz))
		for _, x := range layers {
			ls += "," + x
		}
		raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.cncf.helm.config.v1+json","digest":"%s","size":%d},"layers":[%s]}`, godigest.FromBytes(cfg), len(cfg), ls)
		l.up.raw(t, repo, tag, raw, cfg, tgz, []byte("extra"))
		return godigest.FromBytes(raw).String()
	}
	run := func(repo string) oas.RunItem { return l.sync(l.create(l.spec(repo, oas.Filter{})))["1.0.0"] }
	d := push("team/app", "1.0.0", scantest.Tar(t, chartFiles("app", "1.0.0")))
	l.is(run("team/app"), "pushed", "")
	if got := l.internal.digest(t, l.dest("team/app"), "1.0.0"); got != d {
		t.Errorf("the digest changed: %s", got)
	}
	if err := l.internal.admitted(t, l.dest("team/app"), "1.0.0", l.ca, "first"); err != nil {
		t.Error(err)
	}
	prov := fmt.Sprintf(`{"mediaType":"application/vnd.cncf.helm.chart.provenance.v1.prov","digest":"%s","size":5}`, godigest.FromString("extra"))
	d = push("team/prov", "1.0.0", scantest.Tar(t, chartFiles("prov", "1.0.0")), prov)
	l.is(run("team/prov"), "pushed", "")
	if l.internal.digest(t, l.dest("team/prov"), "1.0.0") != d || string(l.internal.fetch(t, l.dest("team/prov")+"/blobs/"+godigest.FromString("extra").String())) != "extra" {
		t.Error("the provenance is missing")
	}
	push("team/rider", "1.0.0", scantest.Tar(t, chartFiles("rider", "1.0.0")), strings.Replace(prov, "vnd.cncf.helm.chart.provenance.v1.prov", "octet-stream", 1))
	l.is(run("team/rider"), "failed", "something unexpected")

	push("team/evil", "1.0.0", scantest.Tar(t, chartFiles("evil", "1.0.0")))
	evil := l.create(l.spec("team/evil", oas.Filter{}))
	l.up.mu.Lock()
	l.up.evil = true
	l.up.mu.Unlock()
	i := l.sync(evil)["1.0.0"]
	l.up.mu.Lock()
	l.up.evil = false
	l.up.mu.Unlock()
	if i.Status != "failed" || l.internal.digest(t, l.dest("team/evil"), "1.0.0") != "" {
		t.Errorf("%+v", i)
	}

	// A subchart from the same registry, through oci://.
	push("deps/dep", "1.4.0", scantest.Tar(t, chartFiles("dep", "1.4.0")))
	d = push("team/parent", "1.0.0", scantest.Tar(t, chartFiles("parent", "1.0.0", "dep ^1.0 oci://"+l.up.host+"/deps")))
	l.is(run("team/parent"), "pushed", "")
	_, got := l.pulled(l.dest("team/parent"), "1.0.0")
	if c, err := loader.LoadArchive(strings.NewReader(string(got))); err != nil || len(c.Dependencies()) != 1 || c.Dependencies()[0].Metadata.Version != "1.4.0" {
		t.Errorf("%v", err)
	}
	p := l.pushes("?limit=1").Items[0]
	if p.Source != d || *p.Digest == d || p.Repackaged == nil {
		t.Errorf("%+v", p)
	}
	// Upstream's signature is checked on what upstream published, and is not
	// carried over to something else.
	key, pub := trusttest.Key(t)
	raw, _ := json.Marshal(oas.TrustSpec{Method: "cosign_key", Scope: ".*", Enforcement: "required", PublicKey: &pub})
	if err := l.asOwner("INSERT INTO trust_policies (name, spec, tested_at) VALUES ('p', $1, now())", raw); err != nil {
		t.Fatal(err)
	}
	l.is(run("team/parent"), "untrusted", "no signature")
	pl := trusttest.Payload(d, trusttest.SimpleType)
	sig := l.up.cosign(t, "team/parent", d, pl, trusttest.KeyAnnotations(key, pl))
	l.is(run("team/parent"), "untrusted", "no signature") // the subchart is in scope too
	dep := l.up.digest(t, "deps/dep", "1.4.0")
	pl = trusttest.Payload(dep, trusttest.SimpleType)
	l.up.cosign(t, "deps/dep", dep, pl, trusttest.KeyAnnotations(key, pl))
	l.is(run("team/parent"), "pushed", "")
	if l.internal.digest(t, l.dest("team/parent"), sig) != "" {
		t.Error("a signature of something else came along")
	}
}
