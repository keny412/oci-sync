// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/uuid"
	vault "github.com/hashicorp/vault/api"
	"github.com/jackc/pgx/v5"
	"github.com/notaryproject/notation-go"
	nregistry "github.com/notaryproject/notation-go/registry"
	"github.com/notaryproject/notation-go/signer"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	godigest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient/types/manifest"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/pipeline"
	"ocisync/internal/scan/scantest"
	"ocisync/internal/signing"
	"ocisync/internal/signing/signtest"
	"ocisync/internal/target"
	"ocisync/internal/trust/trusttest"
	"ocisync/internal/zottest"
)

var bg = context.Background()

func (l *line) dest(repo string) string { return "mine/hub/" + repo }

// inside resolves a reference in the internal registry; empty if absent.
func (o *oci) digest(t *testing.T, repo, reference string) string {
	t.Helper()
	req, _ := http.NewRequest("HEAD", o.URL+"/v2/"+repo+"/manifests/"+reference, nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json")
	resp, err := o.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 404 {
		return ""
	}
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d", reference, resp.StatusCode)
	}
	return resp.Header.Get("Docker-Content-Digest")
}

func (o *oci) fetch(t *testing.T, path string) []byte {
	t.Helper()
	req, _ := http.NewRequest("GET", o.URL+"/v2/"+path, nil)
	req.Header.Set("Accept", "*/*")
	resp, err := o.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 1<<16)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d %s", path, resp.StatusCode, b.String())
	}
	return []byte(b.String())
}

func (o *oci) remove(t *testing.T, repo, reference string) {
	t.Helper()
	req, _ := http.NewRequest("DELETE", o.URL+"/v2/"+repo+"/manifests/"+reference, nil)
	resp, err := o.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 202 {
		t.Fatalf("%s: %d", reference, resp.StatusCode)
	}
}

// referrers lists what is attached to a digest, by type.
func (o *oci) referrers(t *testing.T, repo, dig string) map[string][]ocispec.Descriptor {
	t.Helper()
	var idx ocispec.Index
	if err := json.Unmarshal(o.fetch(t, repo+"/referrers/"+dig), &idx); err != nil {
		t.Fatal(err)
	}
	out := map[string][]ocispec.Descriptor{}
	for _, d := range idx.Manifests {
		out[d.ArtifactType] = append(out[d.ArtifactType], d)
	}
	return out
}

type certs []*x509.Certificate

func (c certs) GetCertificates(context.Context, truststore.Type, string) ([]*x509.Certificate, error) {
	return c, nil
}

// admitted decides as an admission controller would, knowing only the CA and,
// when given, who must have signed.
func (o *oci) admitted(t *testing.T, repo, reference string, ca *signtest.CA, cn string) error {
	t.Helper()
	r, err := remote.NewRepository(o.host + "/" + repo)
	if err != nil {
		t.Fatal(err)
	}
	r.Client = o.Client()
	id := "*"
	if cn != "" {
		id = "x509.subject: C=CH, ST=ZH, O=Test, CN=" + cn
	}
	v, err := verifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "t", RegistryScopes: []string{"*"}, TrustStores: []string{"ca:x"},
		TrustedIdentities: []string{id}, SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict"}}}}, certs{ca.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = notation.Verify(bg, v, nregistry.NewRepository(r), notation.VerifyOptions{ArtifactReference: o.host + "/" + repo + "@" + o.digest(t, repo, reference), MaxSignatureAttempts: 50})
	return err
}

func (l *line) pushes(query string) oas.PushPage {
	l.t.Helper()
	return decode[oas.PushPage](l.t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/pushes"+query, nil))
}

func (l *line) calls() int {
	l.keys.mu.Lock()
	defer l.keys.mu.Unlock()
	return l.keys.calls
}

func (l *line) hook(o *oci, fn func(http.ResponseWriter, *http.Request) bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.hook = fn
}

func imgDigest(t *testing.T, img v1.Image) string {
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

const sigType, reportType = "application/vnd.cncf.notary.signature", pipeline.ReportType

func TestPush(t *testing.T) {
	l := newLine(t)
	l.feeds()
	img := scantest.Image(t, scantest.Alpine())
	l.up.image(t, "team/app", "1.0", img)
	rule := l.create(l.spec("team/app", oas.Filter{}))
	repo := l.dest("team/app")
	l.is(l.sync(rule)["1.0"], "pushed", "")

	want := imgDigest(t, img)
	if got := l.internal.digest(t, repo, "1.0"); got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	l.internal.mu.Lock()
	puts := slices.Clone(l.internal.puts)
	l.internal.mu.Unlock()
	if i := slices.Index(puts, "1.0"); i != len(puts)-1 {
		t.Errorf("the tag must be written last: %v", puts)
	}
	refs := l.internal.referrers(t, repo, want)
	for kind, n := range map[string]int{"application/spdx+json": 1, "application/vnd.cyclonedx+json": 1, reportType: 1, sigType: 1} {
		if len(refs[kind]) != n {
			t.Errorf("%d %s", len(refs[kind]), kind)
		}
	}
	if err := l.internal.admitted(t, repo, "1.0", l.ca, "first"); err != nil {
		t.Error(err)
	}
	if l.internal.admitted(t, repo, "1.0", signtest.NewCA(t, "other"), "") == nil {
		t.Error("another CA accepts it")
	}
	// Every blob can be read back, so the image is whole.
	var m ocispec.Manifest
	if err := json.Unmarshal(l.internal.fetch(t, repo+"/manifests/1.0"), &m); err != nil {
		t.Fatal(err)
	}
	for _, d := range append(m.Layers, m.Config) {
		if b := l.internal.fetch(t, repo+"/blobs/"+d.Digest.String()); godigest.FromBytes(b) != d.Digest {
			t.Errorf("%s is damaged", d.Digest)
		}
	}
	var rep map[string]any
	var rm ocispec.Manifest
	_ = json.Unmarshal(l.internal.fetch(t, repo+"/manifests/"+refs[reportType][0].Digest.String()), &rm)
	if err := json.Unmarshal(l.internal.fetch(t, repo+"/blobs/"+rm.Layers[0].Digest.String()), &rep); err != nil || rep["digest"] != want || rep["image"] != "hub/team/app" {
		t.Errorf("%v %v", rep, err)
	}

	h := l.pushes("")
	if len(h.Items) != 1 || h.Items[0].Result != "pushed" || *h.Items[0].Destination != repo+":1.0" || *h.Items[0].Digest != want || *h.Items[0].Key != "first" ||
		*h.Items[0].Signature != refs[sigType][0].Digest.String() || h.Items[0].Source != want {
		t.Errorf("%+v", h)
	}
	d := decode[oas.ImageDetail](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/images/"+l.images()[0].Id.String(), nil))
	if len(d.Signatures) != 1 || d.Signatures[0].Key != "first" || d.Signatures[0].KeyState != "active" || d.Signatures[0].Digest != want {
		t.Errorf("%+v", d.Signatures)
	}
	l.must(403, l.login("oscar"), "GET", "/projects/"+l.project+"/pushes", nil)
	// A signature counts only for the key that really made it, even under one CA.
	in, err := l.work.Pipeline.Target.Repo(repo)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := l.store.ActiveSigningKey(bg)
	mine, _ := signing.ParseStored(k.Chain)
	_, otherPEM := l.chain("impostor")
	other, _ := signing.ParseStored(otherPEM)
	sig := refs[sigType][0].Digest.String()
	if err := in.Verify(bg, want, sig, mine); err != nil {
		t.Error(err)
	}
	if in.Verify(bg, want, sig, other) == nil {
		t.Error("another key of the same CA passes for the signer")
	}

	t.Run("nothing changed, nothing is written", func(t *testing.T) {
		n, w := l.calls(), len(puts)
		l.is(l.sync(rule)["1.0"], "pushed", "already up to date")
		if h := l.pushes(""); len(h.Items) != 1 {
			t.Errorf("a run that pushed nothing is in the history: %+v", h.Items)
		}
		l.internal.mu.Lock()
		defer l.internal.mu.Unlock()
		if l.calls() != n || len(l.internal.puts) != w {
			t.Errorf("%d signatures, %v", l.calls()-n, l.internal.puts[w:])
		}
	})
	t.Run("someone moved the tag", func(t *testing.T) {
		other := scantest.Image(t, scantest.Node(scantest.Alpine(), "other", "1.0.0"))
		l.internal.image(t, repo, "1.0", other)
		l.is(l.sync(rule)["1.0"], "pushed", "")
		if got := l.internal.digest(t, repo, "1.0"); got != want {
			t.Errorf("the tag still points at %s", got)
		}
		if n := len(l.internal.referrers(t, repo, want)[sigType]); n != 1 {
			t.Errorf("%d signatures: the one that is there was enough", n)
		}
	})
	t.Run("someone deleted the signature", func(t *testing.T) {
		l.internal.remove(t, repo, l.internal.referrers(t, repo, want)[sigType][0].Digest.String())
		l.is(l.sync(rule)["1.0"], "pushed", "")
		if err := l.internal.admitted(t, repo, "1.0", l.ca, "first"); err != nil {
			t.Error(err)
		}
	})
	t.Run("the tag moves upstream", func(t *testing.T) {
		next := scantest.Image(t, scantest.Node(scantest.Alpine(), "next", "1.0.0"))
		l.up.image(t, "team/app", "1.0", next)
		l.is(l.sync(rule)["1.0"], "pushed", "")
		if got := l.internal.digest(t, repo, "1.0"); got != imgDigest(t, next) {
			t.Error(got)
		}
		if err := l.internal.admitted(t, repo, "1.0", l.ca, "first"); err != nil {
			t.Error(err)
		}
		if l.internal.digest(t, repo, want) != want {
			t.Error("the previous image was deleted")
		}
	})
	t.Run("refusals are recorded once", func(t *testing.T) {
		l.up.image(t, "team/bad", "1.0", scantest.Image(t, scantest.Alpine()))
		bad := l.create(l.spec("team/bad", oas.Filter{}))
		l.feeds(opensslHigh)
		l.settled("mirror_feeds")
		for range 2 {
			l.is(l.sync(bad)["1.0"], "blocked", "")
		}
		if p := l.pushes("?result=not_pushed&search=team/bad"); len(p.Items) != 1 || !strings.Contains(p.Items[0].Reason, "blocked: 1 Critical") || p.Items[0].Destination != nil {
			t.Errorf("%+v", p)
		}
		if l.internal.digest(t, l.dest("team/bad"), "1.0") != "" {
			t.Error("a blocked image reached the internal registry")
		}
		// What was pushed before stays; it is only not pushed again.
		l.is(l.sync(rule)["1.0"], "blocked", "")
		if l.internal.digest(t, repo, "1.0") == "" {
			t.Error("the image was removed")
		}
		l.feeds()
	})
	t.Run("pages", func(t *testing.T) {
		all := l.pushes("").Items
		p := l.pushes("?limit=2")
		if len(p.Items) != 2 || p.Next == nil {
			t.Fatalf("%+v", p)
		}
		rest := l.pushes(fmt.Sprintf("?limit=200&before=%d", *p.Next))
		if len(rest.Items)+2 != len(all) || rest.Next != nil || rest.Items[0].Id != all[2].Id {
			t.Errorf("%d of %d", len(rest.Items), len(all))
		}
		if _, err := l.store.Pool.Exec(bg, "UPDATE push_history SET reason = 'x'"); err == nil {
			t.Error("the history can be changed")
		}
	})
}

// process runs one item outside the queue, so that a test sees the error.
func (l *line) process(rule oas.Rule, repo string) (pipeline.Outcome, error) {
	l.t.Helper()
	return l.work.Pipeline.Process(bg, newRun(l.t, l, rule, repo, "1.0"), repo, "1.0")
}

// Whatever fails or changes between the decision and the tag, the tag must not
// move, and nothing may be signed.
func TestPushRaces(t *testing.T) {
	l := newLine(t)
	l.feeds(opensslHigh)
	l.up.image(t, "team/app", "1.0", scantest.Image(t, scantest.Alpine()))
	rule := l.create(l.spec("team/app", oas.Filter{}))
	repo := l.dest("team/app")
	l.is(l.sync(rule)["1.0"], "blocked", "")
	l.mustOwnerExec(fmt.Sprintf(`INSERT INTO risk_entries (project_id, registry_id, registry, repository, vuln, family, package, version, severity, kev, state, expires_on, requested_by, requester)
		SELECT '%s', '%s', 'hub', 'team/app', 'CVE-2026-0001', f->>'family', f->>'package', f->>'version', 4, true, 'validated', current_date + 30, u.id, 'dave'
		FROM users u, scans s, jsonb_array_elements(s.findings) f WHERE u.username = 'dave' LIMIT 1`, l.project, l.reg.Id))
	var id uuid.UUID
	if err := l.store.Pool.QueryRow(bg, "SELECT id FROM risk_entries").Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"rita", "rene"} {
		l.must(204, l.bg, "PUT", "/platform/risk-managers/"+l.project+"/"+u, nil)
		l.login(u)
		l.mustOwnerExec(fmt.Sprintf("INSERT INTO risk_decisions (entry_id, actor_id, actor, action) SELECT '%s', id, '%s', 'validated' FROM users WHERE username = '%s'", id, u, u))
	}
	// once runs fn when the first blob is uploaded: after the gate, before the tag.
	once := func(fn func()) {
		done := false
		l.hook(l.internal, func(_ http.ResponseWriter, r *http.Request) bool {
			if !done && r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/blobs/uploads") && strings.Contains(r.URL.Path, repo) {
				done = true
				fn()
			}
			return false
		})
	}
	nothing := func(what string, before int) {
		t.Helper()
		l.hook(l.internal, nil)
		if l.internal.digest(t, repo, "1.0") != "" {
			t.Errorf("%s: the tag moved", what)
		}
		if l.calls() != before {
			t.Errorf("%s: it was signed", what)
		}
	}
	fresh := func() { // so that the next attempt uploads again
		l.hook(l.internal, nil)
		l.internal.mu.Lock()
		l.internal.puts = nil
		l.internal.mu.Unlock()
	}
	for _, c := range []struct{ name, change, undo, status, wait string }{
		{"the acceptance is revoked", "UPDATE risk_entries SET state = 'rejected'", "UPDATE risk_entries SET state = 'validated'", "blocked", ""},
		{"the acceptance expires", "UPDATE risk_entries SET expires_on = current_date - 5", "UPDATE risk_entries SET expires_on = current_date + 30", "blocked", ""},
		{"the finding is worse than what was accepted", `UPDATE risk_entries SET severity = 3; UPDATE scans SET findings = jsonb_set(findings, '{0,severity}', '4')`, `UPDATE risk_entries SET severity = 4; UPDATE scans SET findings = jsonb_set(findings, '{0,severity}', '3')`, "blocked", ""},
		{"a rescan finds more", `UPDATE scans SET findings = jsonb_set(findings, '{0,vuln}', '"CVE-2026-7777"')`, `UPDATE scans SET findings = jsonb_set(findings, '{0,vuln}', '"CVE-2026-0001"')`, "blocked", ""},
		{"a rescan is incomplete", "UPDATE scans SET reasons = '{damaged}'", "UPDATE scans SET reasons = '{}'", "incomplete", ""},
		{"the scan is gone", "UPDATE images SET scan_id = NULL", "UPDATE images SET scan_id = (SELECT id FROM scans s WHERE s.image_id = images.id LIMIT 1)", "incomplete", ""},
		{"the registry is withdrawn", "UPDATE registries SET enabled = false", "UPDATE registries SET enabled = true", "failed", ""},
		{"the project may not use it", "CREATE TABLE pr AS SELECT * FROM project_registries; DELETE FROM project_registries", "INSERT INTO project_registries SELECT * FROM pr; DROP TABLE pr", "failed", ""},
		{"the project is archived", "UPDATE projects SET archived_at = now()", "UPDATE projects SET archived_at = NULL", "failed", ""},
		{"signing is turned off", "UPDATE platform_settings SET sign_images = false", "UPDATE platform_settings SET sign_images = true", "", "turned on or off"},
		{"the key is rotated", "UPDATE signing_keys SET state = 'verify_only'", "UPDATE signing_keys SET state = 'active'", "", "rotated"},
	} {
		fresh()
		before := l.calls()
		ran := false
		once(func() { ran = true; l.mustOwnerExec(c.change) })
		out, err := l.process(rule, "team/app")
		if !ran {
			// Everything is there from an earlier attempt: change it now instead.
			t.Errorf("%s: nothing was uploaded, so nothing was tested", c.name)
		}
		var w pipeline.Wait
		switch {
		case c.wait != "":
			if !errors.As(err, &w) || !strings.Contains(w.Reason, c.wait) {
				t.Errorf("%s: %+v %v", c.name, out, err)
			}
		case err != nil || out.Status != c.status:
			t.Errorf("%s: %+v %v, want %s", c.name, out, err, c.status)
		}
		nothing(c.name, before)
		if c.status != "" && l.cached() != 0 {
			t.Errorf("%s: it stayed in the cache", c.name)
		}
		l.mustOwnerExec(c.undo)
		// A registry keeps blobs. Empty it, so the next attempt uploads.
		l.resetInternal()
	}

	t.Run("a trust policy arrives", func(t *testing.T) {
		_, pub := trusttest.Key(t)
		before := l.calls()
		fresh()
		once(func() {
			raw, _ := json.Marshal(map[string]string{"method": "cosign_key", "scope": ".*", "enforcement": "required", "publicKey": pub})
			if _, err := l.store.CreateTrustPolicy(bg, gen.CreateTrustPolicyParams{Name: "late", Spec: raw, TestedAt: time.Now()}); err != nil {
				t.Error(err)
			}
		})
		_, err := l.process(rule, "team/app")
		var w pipeline.Wait
		if !errors.As(err, &w) {
			t.Errorf("%v", err)
		}
		nothing("a trust policy", before)
		out, err := l.process(rule, "team/app")
		if err != nil || out.Status != "untrusted" {
			t.Errorf("%+v %v", out, err)
		}
		l.mustOwnerExec("DELETE FROM trust_policies")
		l.resetInternal()
	})
	t.Run("the key service fails", func(t *testing.T) {
		l.keys.mu.Lock()
		l.keys.fail = errors.New("sealed")
		l.keys.mu.Unlock()
		_, err := l.process(rule, "team/app")
		l.keys.mu.Lock()
		l.keys.fail = nil
		l.keys.mu.Unlock()
		if err == nil || !strings.Contains(err.Error(), "sealed") {
			t.Errorf("%v", err)
		}
		if l.internal.digest(t, repo, "1.0") != "" {
			t.Error("an unsigned image was tagged")
		}
	})
	t.Run("the registry loses the signature", func(t *testing.T) {
		// It accepts the push, and does not list it: no Referrers API.
		l.hook(l.internal, func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/referrers/") {
				w.WriteHeader(404)
				return true
			}
			return false
		})
		_, err := l.process(rule, "team/app")
		l.hook(l.internal, nil)
		if err == nil || !strings.Contains(err.Error(), "cannot be verified") {
			t.Errorf("%v", err)
		}
		if l.internal.digest(t, repo, "1.0") != "" {
			t.Error("an image was tagged whose signature cannot be found")
		}
	})
	t.Run("the registry fails", func(t *testing.T) {
		for name, match := range map[string]string{"blobs": "/blobs/uploads", "manifests": "/manifests/sha256", "the tag": "/manifests/1.0"} {
			l.resetInternal()
			l.hook(l.internal, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodHead && r.Method != http.MethodGet && strings.Contains(r.URL.Path, match) {
					w.WriteHeader(500)
					return true
				}
				return false
			})
			_, err := l.process(rule, "team/app")
			l.hook(l.internal, nil)
			if err == nil || l.internal.digest(t, repo, "1.0") != "" {
				t.Errorf("%s: %v", name, err)
			}
			var n int
			if err := l.store.Pool.QueryRow(bg, "SELECT count(*) FROM pushed_tags").Scan(&n); err != nil || n != 0 {
				t.Errorf("%s: %d tags on record", name, n)
			}
		}
	})
	t.Run("the registry lies about the tag", func(t *testing.T) {
		l.resetInternal()
		l.hook(l.internal, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/manifests/1.0") {
				w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
				w.WriteHeader(201)
				return true
			}
			return false
		})
		_, err := l.process(rule, "team/app")
		l.hook(l.internal, nil)
		if err == nil {
			t.Error("a tag that was not written counts as pushed")
		}
		// Even when it names the right digest.
		l.resetInternal()
		want := l.up.digest(t, "team/app", "1.0")
		l.hook(l.internal, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/manifests/1.0") {
				w.Header().Set("Docker-Content-Digest", want)
				w.WriteHeader(201)
				return true
			}
			return false
		})
		_, err = l.process(rule, "team/app")
		l.hook(l.internal, nil)
		if err == nil || !strings.Contains(err.Error(), "did not move the tag") {
			t.Errorf("%v", err)
		}
	})
	t.Run("a revocation waits for the tag", func(t *testing.T) {
		l.resetInternal()
		revoked := make(chan time.Time, 1)
		l.keys.mu.Lock()
		l.keys.hook = func() {
			l.keys.mu.Lock()
			l.keys.hook = nil
			l.keys.mu.Unlock()
			go func() {
				_, _ = l.store.Pool.Exec(bg, "UPDATE risk_entries SET state = 'rejected'")
				revoked <- time.Now()
			}()
			time.Sleep(300 * time.Millisecond)
		}
		l.keys.mu.Unlock()
		var tagged time.Time
		l.hook(l.internal, func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/manifests/1.0") {
				tagged = time.Now()
			}
			return false
		})
		out, err := l.process(rule, "team/app")
		l.hook(l.internal, nil)
		at := <-revoked
		if err != nil || out.Status != "pushed" || tagged.IsZero() || !at.After(tagged) {
			t.Errorf("%+v %v: revoked %v, tagged %v", out, err, at, tagged)
		}
		// And from then on it blocks.
		if out, err := l.process(rule, "team/app"); err != nil || out.Status != "blocked" {
			t.Errorf("%+v %v", out, err)
		}
		l.mustOwnerExec("UPDATE risk_entries SET state = 'validated'")
	})
	t.Run("no key is active", func(t *testing.T) {
		l.resetInternal()
		l.mustOwnerExec("UPDATE signing_keys SET state = 'staged'")
		if out, err := l.process(rule, "team/app"); err != nil || out.Status != "failed" || !strings.Contains(out.Message, "no signing key") {
			t.Errorf("%+v %v", out, err)
		}
		l.mustOwnerExec("UPDATE signing_keys SET state = 'active'")
	})
	t.Run("the active key expired", func(t *testing.T) {
		k, _ := l.store.ActiveSigningKey(bg)
		ref, _ := l.chain("old")
		l.keys.mu.Lock()
		pem := l.ca.Issue(l.keys.m[ref].Public(), "old", time.Now().AddDate(-1, 0, 0), time.Now().Add(-time.Hour))
		l.keys.mu.Unlock()
		if err := l.asOwner("UPDATE signing_keys SET chain = $1, ref = $2", pem, ref); err != nil {
			t.Fatal(err)
		}
		before := l.calls()
		if out, err := l.process(rule, "team/app"); err != nil || out.Status != "failed" || !strings.Contains(out.Message, "cannot sign") {
			t.Errorf("%+v %v", out, err)
		}
		nothing("an expired key", before)
		if err := l.asOwner("UPDATE signing_keys SET chain = $1, ref = $2", k.Chain, k.Ref); err != nil {
			t.Fatal(err)
		}
	})
}

// --- platforms

func (o *oci) index(t *testing.T, repo, tag string, entries ...string) string {
	raw := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + strings.Join(entries, ",") + `]}`)
	o.raw(t, repo, tag, raw)
	return godigest.FromBytes(raw).String()
}

func (o *oci) entry(t *testing.T, repo, platform string, body []byte, kind string, blobs ...[]byte) string {
	o.raw(t, repo, "", body, blobs...)
	p := strings.Split(platform, "/")
	v := ""
	if len(p) == 3 {
		v = fmt.Sprintf(`,"variant":%q`, p[2])
	}
	return fmt.Sprintf(`{"mediaType":%q,"digest":"%s","size":%d,"platform":{"os":%q,"architecture":%q%s}}`, kind, godigest.FromBytes(body), len(body), p[0], p[1], v)
}

func (o *oci) platform(t *testing.T, repo, platform string, img v1.Image) string {
	o.image(t, repo, "", img)
	raw, _ := img.RawManifest()
	mt, _ := img.MediaType()
	return o.entry(t, repo, platform, raw, string(mt))
}

func TestPushPlatforms(t *testing.T) {
	l := newLine(t)
	l.feeds()
	amd := scantest.Image(t, scantest.Alpine())
	arm := arch(t, scantest.Image(t, scantest.Node(scantest.Alpine(), "a", "1.0.0")), "arm64")
	v7 := arch(t, scantest.Image(t, scantest.Node(scantest.Alpine(), "b", "1.0.0")), "arm")
	v6 := arch(t, scantest.Image(t, scantest.Node(scantest.Alpine(), "c", "1.0.0")), "arm")
	const at = "application/vnd.in-toto+json"
	attestation := func(kind string, body string) ([]byte, [][]byte) {
		return fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":2},"layers":[{"mediaType":%q,"digest":"%s","size":%d}]}`,
			godigest.FromString("{}"), kind, godigest.FromString(body), len(body)), [][]byte{[]byte("{}"), []byte(body)}
	}
	man := "application/vnd.oci.image.manifest.v1+json"
	body, blobs := attestation(at, "provenance")
	entries := []string{l.up.platform(t, "team/multi", "linux/amd64", amd), l.up.platform(t, "team/multi", "linux/arm64/v8", arm),
		l.up.platform(t, "team/multi", "linux/arm/v7", v7), l.up.platform(t, "team/multi", "linux/arm/v6", v6), l.up.entry(t, "team/multi", "unknown/unknown", body, man, blobs...)}
	root := l.up.index(t, "team/multi", "1.0", entries...)
	repo := l.dest("team/multi")
	run := func(archs ...string) oas.RunItem {
		f := oas.Filter{Include: &[]string{"^1"}}
		if archs != nil {
			f.Architectures = &archs
		}
		l.resetInternal()
		return l.sync(l.create(l.spec("team/multi", f)))["1.0"]
	}
	signed := func(tag, want string) {
		t.Helper()
		if got := l.internal.digest(t, repo, tag); got != want {
			t.Errorf("%s is %q, want %s", tag, got, want)
		} else if err := l.internal.admitted(t, repo, tag, l.ca, "first"); err != nil {
			t.Errorf("%s: %v", tag, err)
		}
	}
	absent := func(refs ...string) {
		t.Helper()
		for _, r := range refs {
			if l.internal.digest(t, repo, r) != "" {
				t.Errorf("%s is there", r)
			}
		}
	}

	l.is(run(), "pushed", "") // everything, with the attestation
	signed("1.0", root)
	for _, d := range []string{imgDigest(t, amd), imgDigest(t, arm), imgDigest(t, v7), imgDigest(t, v6), godigest.FromBytes(body).String()} {
		if l.internal.digest(t, repo, d) != d {
			t.Errorf("%s is missing", d)
		}
	}
	for _, img := range []v1.Image{amd, arm} {
		if r := l.internal.referrers(t, repo, imgDigest(t, img)); len(r["application/spdx+json"]) != 1 || len(r[reportType]) != 1 {
			t.Errorf("%v", r)
		}
	}
	if b := l.internal.fetch(t, repo+"/blobs/"+godigest.FromString("provenance").String()); string(b) != "provenance" {
		t.Error("the attestation's content is missing")
	}

	l.is(run("linux/amd64"), "pushed", "") // one: the tag is the platform itself
	signed("1.0", imgDigest(t, amd))
	absent(root, imgDigest(t, arm), "1.0-amd64")

	l.is(run("linux/amd64", "linux/arm64"), "pushed", "")
	signed("1.0-amd64", imgDigest(t, amd))
	signed("1.0-arm64", imgDigest(t, arm))
	absent("1.0", root)
	if p := l.pushes("?limit=1").Items[0]; *p.Destination != repo+":1.0-amd64 "+repo+":1.0-arm64" || p.Source != root {
		t.Errorf("%+v", p)
	}

	l.is(run("linux/arm64", "linux/arm"), "pushed", "") // two arm: the variant tells them apart
	signed("1.0-arm64-v8", imgDigest(t, arm))
	signed("1.0-arm-v7", imgDigest(t, v7))
	signed("1.0-arm-v6", imgDigest(t, v6))
	absent("1.0", "1.0-arm64", "1.0-arm")

	t.Run("the same platform in a new index", func(t *testing.T) {
		// What upstream signs is the index, so a new one must be verified again
		// although every byte that would be pushed is already there.
		f := oas.Filter{Include: &[]string{"^1"}, Architectures: &[]string{"linux/amd64"}}
		r := l.create(l.spec("team/multi", f))
		l.resetInternal()
		l.is(l.sync(r)["1.0"], "pushed", "")
		l.is(l.sync(r)["1.0"], "pushed", "already up to date")
		l.up.index(t, "team/multi", "1.0", entries[0], entries[1])
		i := l.sync(r)["1.0"]
		if i.Status != "pushed" || i.Message != "" {
			t.Errorf("%+v", i)
		}
		signed("1.0", imgDigest(t, amd))
		l.up.index(t, "team/multi", "1.0", entries...)
	})
	t.Run("the scan of one platform is gone", func(t *testing.T) {
		l.resetInternal()
		r := l.create(l.spec("team/multi", oas.Filter{Include: &[]string{"^1"}, Architectures: &[]string{"linux/amd64", "linux/arm64"}}))
		done := false
		l.hook(l.internal, func(_ http.ResponseWriter, q *http.Request) bool {
			if !done && q.Method == http.MethodPost && strings.Contains(q.URL.Path, "/blobs/uploads") {
				done = true
				l.mustOwnerExec("UPDATE images SET scan_id = NULL WHERE digest = '" + imgDigest(t, arm) + "'")
			}
			return false
		})
		out, err := l.process(r, "team/multi")
		l.hook(l.internal, nil)
		if err == nil && out.Status == "pushed" {
			t.Errorf("a platform without a scan was pushed: %+v", out)
		}
		absent("1.0-amd64", "1.0-arm64")
	})
	t.Run("an attestation that is something else", func(t *testing.T) {
		evil, b := attestation("application/vnd.oci.image.layer.v1.tar+gzip", "a runnable layer nobody scanned")
		l.up.index(t, "team/evil", "1.0", l.up.platform(t, "team/evil", "linux/amd64", amd), l.up.entry(t, "team/evil", "unknown/unknown", evil, man, b...))
		l.is(l.sync(l.create(l.spec("team/evil", oas.Filter{})))["1.0"], "failed", "holds something else")
		if l.internal.digest(t, l.dest("team/evil"), "1.0") != "" {
			t.Error("it was pushed")
		}
		// Without it there is nothing wrong.
		l.is(l.sync(l.create(l.spec("team/evil", oas.Filter{Architectures: &[]string{"linux/amd64"}})))["1.0"], "pushed", "")
	})
	t.Run("a tag that would be too long", func(t *testing.T) {
		long := strings.Repeat("1", 124)
		l.up.index(t, "team/long", long, entriesIn(t, l, "team/long", amd, arm)...)
		i := l.sync(l.create(l.spec("team/long", oas.Filter{Architectures: &[]string{"linux/amd64", "linux/arm64"}})))[long]
		l.is(i, "failed", "too long")
	})
}

func entriesIn(t *testing.T, l *line, repo string, imgs ...v1.Image) []string {
	var out []string
	for _, i := range imgs {
		c, _ := i.ConfigFile()
		out = append(out, l.up.platform(t, repo, "linux/"+c.Architecture, i))
	}
	return out
}

// --- trust policies

// cosign attaches a signature the older way, under a tag.
func (o *oci) cosign(t *testing.T, repo, dig string, payload []byte, ann map[string]string) string {
	a, _ := json.Marshal(ann)
	raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":2},"layers":[{"mediaType":%q,"digest":"%s","size":%d,"annotations":%s}]}`,
		godigest.FromString("{}"), trusttest.SimpleLayer, godigest.FromBytes(payload), len(payload), a)
	tag := strings.Replace(dig, ":", "-", 1) + ".sig"
	o.raw(t, repo, tag, raw, []byte("{}"), payload)
	return tag
}

// attached attaches an artifact through the Referrers API.
func (o *oci) attach(t *testing.T, repo, subject string, size int, artifactType, layerType string, body []byte) string {
	raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":%q,"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"%s","size":2},"layers":[{"mediaType":%q,"digest":"%s","size":%d}],"subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d}}`,
		artifactType, godigest.FromString("{}"), layerType, godigest.FromBytes(body), len(body), subject, size)
	o.raw(t, repo, "", raw, []byte("{}"), body)
	return godigest.FromBytes(raw).String()
}

func (l *line) trustTest(spec oas.TrustSpec, policy *uuid.UUID) oas.TrustTest {
	l.t.Helper()
	x := decode[oas.TrustTest](l.t, l.must(202, l.bg, "POST", "/platform/trust-tests", oas.TrustTestRequest{Spec: spec, PolicyId: policy}))
	return eventually(l.t, "the trust test", func() (oas.TrustTest, bool) {
		x = decode[oas.TrustTest](l.t, l.must(200, l.bg, "GET", "/platform/trust-tests/"+x.Id.String(), nil))
		return x, x.Status != "pending"
	})
}

func TestTrustPolicies(t *testing.T) {
	l := newLine(t)
	l.feeds()
	img := func(name string) v1.Image { return scantest.Image(t, scantest.Node(scantest.Alpine(), name, "1.0.0")) }
	push := func(repo string) (string, int) {
		i := img(repo[5:])
		l.up.image(t, repo, "1.0", i)
		raw, _ := i.RawManifest()
		return imgDigest(t, i), len(raw)
	}
	rule := map[string]oas.Rule{}
	sync := func(repo string) oas.RunItem {
		if _, ok := rule[repo]; !ok {
			rule[repo] = l.create(l.spec(repo, oas.Filter{Include: &[]string{"^1"}}))
		}
		return l.sync(rule[repo])["1.0"]
	}
	key, pub := trusttest.Key(t)
	scope := func(s string) string { return strings.ReplaceAll(l.up.host, ".", `\.`) + "/" + s }
	spec := oas.TrustSpec{Method: "cosign_key", Scope: scope("team/signed"), Enforcement: "required", PublicKey: &pub}

	d, _ := push("team/signed")
	payload := trusttest.Payload(d, trusttest.SimpleType)
	ann := trusttest.KeyAnnotations(key, payload)

	// Nothing in scope was ever synced: there is no sample to verify.
	if x := l.trustTest(spec, nil); x.Status != "failed" || !strings.Contains(x.Message, "no synced image") {
		t.Errorf("%+v", x)
	}
	l.is(sync("team/signed"), "pushed", "") // unsigned, and nobody asks
	if x := l.trustTest(spec, nil); x.Status != "failed" || len(x.Samples) != 1 || x.Samples[0].Ok || !strings.Contains(x.Samples[0].Detail, "no signature") {
		t.Errorf("%+v", x)
	} else {
		l.refused(409, "test_required", l.bg, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: x.Id, Name: "p"})
	}
	tag := l.up.cosign(t, "team/signed", d, payload, ann)
	x := l.trustTest(spec, nil)
	if x.Status != "passed" || !x.Samples[0].Ok {
		t.Fatalf("%+v", x)
	}
	p := decode[oas.TrustPolicy](t, l.must(201, l.bg, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: x.Id, Name: "acme"}))
	l.refused(409, "test_required", l.bg, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: x.Id, Name: "again"})
	if !p.Enabled || p.Spec.Scope != spec.Scope || *p.Spec.PublicKey != pub {
		t.Errorf("%+v", p)
	}

	repo := l.dest("team/signed")
	l.is(sync("team/signed"), "pushed", "")
	if h := l.pushes("?limit=1").Items[0]; h.Upstream == nil || *h.Upstream != "acme: verified" {
		t.Errorf("%+v", h)
	}
	if got := l.internal.digest(t, repo, tag); got != l.up.digest(t, "team/signed", tag) || got == "" {
		t.Errorf("upstream's signature was not carried over: %q", got)
	}
	if err := l.internal.admitted(t, repo, "1.0", l.ca, "first"); err != nil {
		t.Errorf("upstream's signature must not replace ours: %v", err)
	}
	if n := len(l.internal.referrers(t, repo, d)[sigType]); n != 1 {
		t.Errorf("%d signatures after a second push", n)
	}

	set := func(s oas.TrustSpec) { // past the sample, which such a policy would fail
		t.Helper()
		raw, _ := json.Marshal(s)
		if err := l.asOwner("UPDATE trust_policies SET spec = $1", raw); err != nil {
			t.Fatal(err)
		}
	}
	untrusted := func(repo, why string) {
		t.Helper()
		l.is(sync(repo), "untrusted", why)
		if l.internal.digest(t, l.dest(repo), "1.0") != "" {
			t.Errorf("%s was pushed", repo)
		}
	}
	// A required policy must fit everything in scope, an audit policy something.
	push("team/plain")
	l.is(sync("team/plain"), "pushed", "")
	both := spec
	both.Scope = scope("team/(signed|plain)")
	if x := l.trustTest(both, nil); x.Status != "failed" || len(x.Samples) != 2 || x.Samples[0].Ok == x.Samples[1].Ok || !strings.Contains(x.Message, "would be blocked") {
		t.Errorf("%+v", x)
	}
	both.Enforcement = "audit"
	if x := l.trustTest(both, nil); x.Status != "passed" || len(x.Samples) != 2 {
		t.Errorf("%+v", x)
	}
	both.Scope = scope("team/plain")
	if x := l.trustTest(both, nil); x.Status != "failed" {
		t.Errorf("%+v", x)
	}
	all := spec
	all.Scope = scope("team/.*")
	set(all)
	t.Run("required", func(t *testing.T) {
		push("team/none")
		untrusted("team/none", "acme: there is no signature")
		if h := l.pushes("?search=team/none").Items; len(h) != 1 || !strings.Contains(h[0].Reason, "untrusted: ") {
			t.Errorf("%+v", h)
		}
		if l.cached() != 0 {
			var n int
			_ = l.store.Pool.QueryRow(bg, "SELECT count(*) FROM cache_images WHERE repository = 'team/none'").Scan(&n)
			if n != 0 {
				t.Error("an untrusted image stayed in the cache")
			}
		}
		evil, _ := trusttest.Key(t)
		d, _ := push("team/evil")
		pl := trusttest.Payload(d, trusttest.SimpleType)
		l.up.cosign(t, "team/evil", d, pl, trusttest.KeyAnnotations(evil, pl))
		untrusted("team/evil", "no signature satisfies")
		d, _ = push("team/stolen") // a good signature, of another image
		l.up.cosign(t, "team/stolen", d, payload, ann)
		untrusted("team/stolen", "no signature satisfies")
	})
	t.Run("audit", func(t *testing.T) {
		a := all
		a.Enforcement = "audit"
		set(a)
		l.is(sync("team/none"), "pushed", "")
		if h := l.pushes("?search=team/none&limit=1").Items[0]; h.Upstream == nil || !strings.Contains(*h.Upstream, "(audit)") {
			t.Errorf("%+v", h)
		}
		set(all)
		l.is(sync("team/none"), "untrusted", "") // pushed before, and no longer pushed
	})
	t.Run("out of scope, or disabled", func(t *testing.T) {
		push("team/free")
		s := all
		s.Scope = scope("team/fre") // the whole name must match
		set(s)
		l.is(sync("team/free"), "pushed", "")
		set(all)
		l.is(sync("team/free"), "untrusted", "")
		l.must(200, l.bg, "PUT", "/platform/trust-policies/"+p.Id.String(), oas.UpdateTrustPolicyRequest{Name: "acme", Enabled: false})
		l.is(sync("team/free"), "pushed", "")
		l.must(200, l.bg, "PUT", "/platform/trust-policies/"+p.Id.String(), oas.UpdateTrustPolicyRequest{Name: "acme", Enabled: true})
	})
	t.Run("keyless bundle", func(t *testing.T) {
		sig := trusttest.New(t)
		const who, iss = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main", "https://token.actions.githubusercontent.com"
		s := oas.TrustSpec{Method: "cosign_keyless", Scope: scope("team/.*"), Enforcement: "required", Identity: ptr(`https://github\.com/acme/.*`), Issuer: ptr(iss), TrustedRoot: &sig.TrustedRoot}
		set(s)
		d, n := push("team/keyless")
		untrusted("team/keyless", "no signature")
		l.up.attach(t, "team/keyless", d, n, trusttest.BundleType, trusttest.BundleType, sig.Bundle("https://github.com/evil/app", iss, trusttest.Statement(d, trusttest.SignPredicate)))
		untrusted("team/keyless", "no signature satisfies")
		l.up.attach(t, "team/keyless", d, n, trusttest.BundleType, trusttest.BundleType, sig.Bundle(who, iss, trusttest.Statement(d, "https://spdx.dev/Document")))
		untrusted("team/keyless", "no signature satisfies")
		ref := l.up.attach(t, "team/keyless", d, n, trusttest.BundleType, trusttest.BundleType, sig.Bundle(who, iss, trusttest.Statement(d, trusttest.SignPredicate)))
		// Something else attached upstream is content nobody scanned.
		other := l.up.attach(t, "team/keyless", d, n, "application/vnd.example.tool", "application/octet-stream", []byte("a program"))
		// And a "signature" that also carries a layer.
		l.is(sync("team/keyless"), "pushed", "")
		if l.internal.digest(t, l.dest("team/keyless"), ref) != ref {
			t.Error("the bundle was not carried over")
		}
		if l.internal.digest(t, l.dest("team/keyless"), other) != "" {
			t.Error("an unscanned artifact was carried over")
		}
	})
	t.Run("a signature with a passenger", func(t *testing.T) {
		set(all)
		d, _ := push("team/rider")
		pl := trusttest.Payload(d, trusttest.SimpleType)
		a, _ := json.Marshal(trusttest.KeyAnnotations(key, pl))
		raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":2},"layers":[{"mediaType":%q,"digest":"%s","size":%d,"annotations":%s},{"mediaType":"application/octet-stream","digest":"%s","size":5}]}`,
			godigest.FromString("{}"), trusttest.SimpleLayer, godigest.FromBytes(pl), len(pl), a, godigest.FromString("rider"))
		sigTag := strings.Replace(d, ":", "-", 1) + ".sig"
		l.up.raw(t, "team/rider", sigTag, raw, []byte("{}"), pl, []byte("rider"))
		l.is(sync("team/rider"), "pushed", "")
		if l.internal.digest(t, l.dest("team/rider"), sigTag) != "" {
			t.Error("unscanned content came along with a signature")
		}
	})
	t.Run("notation", func(t *testing.T) {
		good := signtest.NewCA(t, "publisher")
		ca := good.PEM()
		set(oas.TrustSpec{Method: "notation", Scope: scope("team/.*"), Enforcement: "required", Ca: &ca})
		d, n := push("team/notation")
		sign := func(c *signtest.CA) []byte {
			ref, chain := l.chain("publisher")
			var list []*x509.Certificate
			for rest := []byte(c.Year(l.keys.m[ref].Public(), "publisher")); ; {
				var b *pem.Block
				if b, rest = pem.Decode(rest); b == nil {
					break
				}
				x, _ := x509.ParseCertificate(b.Bytes)
				list = append(list, x)
			}
			_ = chain
			s, err := signer.New(l.keys.m[ref], list)
			if err != nil {
				t.Fatal(err)
			}
			env, _, err := s.Sign(bg, ocispec.Descriptor{MediaType: man(t, l, "team/notation", d), Digest: godigest.Digest(d), Size: int64(n)}, notation.SignerSignOptions{SignatureMediaType: "application/jose+json"})
			if err != nil {
				t.Fatal(err)
			}
			return env
		}
		l.up.attach(t, "team/notation", d, n, sigType, "application/jose+json", sign(signtest.NewCA(t, "rogue")))
		untrusted("team/notation", "no signature satisfies")
		ref := l.up.attach(t, "team/notation", d, n, sigType, "application/jose+json", sign(good))
		l.is(sync("team/notation"), "pushed", "")
		if l.internal.digest(t, l.dest("team/notation"), ref) != ref {
			t.Error("the signature was not carried over")
		}
		if err := l.internal.admitted(t, l.dest("team/notation"), "1.0", l.ca, "first"); err != nil {
			t.Errorf("ours is missing next to theirs: %v", err)
		}
	})
	t.Run("administration", func(t *testing.T) {
		path := "/platform/trust-policies/" + p.Id.String()
		for name, s := range map[string]oas.TrustSpec{"scope": {Method: "cosign_key", Scope: "(", Enforcement: "required", PublicKey: &pub}, "key": {Method: "cosign_key", Scope: ".*", Enforcement: "required"},
			"issuer": {Method: "cosign_keyless", Scope: ".*", Enforcement: "audit", Identity: ptr(".*"), Issuer: ptr("http://x")}} {
			if w := l.do(l.bg, "POST", "/platform/trust-tests", oas.TrustTestRequest{Spec: s}); w.Code != 422 {
				t.Errorf("%s: %d", name, w.Code)
			}
		}
		l.must(200, l.bg, "PUT", path, oas.UpdateTrustPolicyRequest{Name: "acme 2", Enabled: true})
		set(all)
		// A test belongs to the policy it was made for.
		fresh := l.trustTest(spec, nil)
		if fresh.Status != "passed" {
			t.Fatalf("%+v", fresh)
		}
		l.refused(409, "test_required", l.bg, "PUT", path, oas.UpdateTrustPolicyRequest{Name: "acme 2", Enabled: true, TestId: &fresh.Id})
		own := l.trustTest(spec, &p.Id)
		if got := decode[oas.TrustPolicy](t, l.must(200, l.bg, "PUT", path, oas.UpdateTrustPolicyRequest{Name: "acme 2", Enabled: true, TestId: &own.Id})); got.Spec.Scope != spec.Scope {
			t.Errorf("%+v", got)
		}
		l.must(204, l.bg, "PUT", "/platform/roles/platform_admin/adam", nil)
		adam := l.login("adam")
		l.must(404, adam, "GET", "/platform/trust-tests/"+own.Id.String(), nil) // someone else's
		l.must(201, l.bg, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: fresh.Id, Name: "second"})
		again := l.trustTest(spec, nil)
		l.refused(409, "exists", l.bg, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: again.Id, Name: "second"})
		l.refused(409, "test_required", adam, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: again.Id, Name: "third"})
		l.mustOwnerExec("UPDATE trust_tests SET finished_at = now() - interval '2 hours', used_at = NULL")
		l.refused(409, "test_required", l.bg, "POST", "/platform/trust-policies", oas.CreateTrustPolicyRequest{TestId: again.Id, Name: "third"})
		l.must(204, l.bg, "DELETE", path, nil)
		if n := len(decode[[]oas.TrustPolicy](t, l.must(200, l.bg, "GET", "/platform/trust-policies", nil))); n != 1 {
			t.Errorf("%d policies", n)
		}
		body := l.must(200, l.bg, "GET", "/platform/audit?limit=200", nil).Body.String()
		for _, want := range []string{"trust_policy.created", "trust_policy.updated", "trust_policy.deleted", "signing_key.created"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s was not audited", want)
			}
		}
	})
}

func man(t *testing.T, l *line, repo, d string) string {
	rc, r := l.up.client(t, repo)
	m, err := rc.ManifestGet(bg, r.SetDigest(d))
	if err != nil {
		t.Fatal(err)
	}
	return manifest.GetMediaType(m)
}

// --- keys

func TestSigningKeys(t *testing.T) {
	l := newLine(t)
	l.feeds()
	list := func() map[string]oas.SigningKey {
		out := map[string]oas.SigningKey{}
		for _, k := range decode[[]oas.SigningKey](t, l.must(200, l.bg, "GET", "/platform/signing-keys", nil)) {
			out[k.Name] = k
		}
		return out
	}
	for _, n := range []string{"a", "b", "c"} {
		l.up.image(t, "team/"+n, "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), n, "1.0.0")))
		l.is(l.sync(l.create(l.spec("team/"+n, oas.Filter{})))["1.0"], "pushed", "")
	}
	first := list()["first"]
	if first.State != "active" || first.Signed != 3 || first.Pending != 0 || first.ExpiresSoon || !strings.Contains(first.Subject, "CN=first") {
		t.Errorf("%+v", first)
	}
	path := func(k oas.SigningKey) string { return "/platform/signing-keys/" + k.Id.String() }
	l.refused(409, "key_active", l.bg, "DELETE", path(first), nil)

	t.Run("a key must be proven first", func(t *testing.T) {
		ref, pem := l.chain("x")
		for name, r := range map[string]oas.SigningTestRequest{"reference": {Source: "vault", Ref: "../sys/seal", Chain: pem}, "chain": {Source: "vault", Ref: ref, Chain: "nothing"},
			"private key": {Source: "vault", Ref: ref, Chain: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}} {
			l.refused(422, "invalid_key", l.bg, "POST", "/platform/signing-tests", r)
			_ = name
		}
		_, wrong := l.chain("y")
		if x := l.keyTest(ref, wrong); x.Status != "failed" || !strings.Contains(x.Message, "do not belong together") {
			t.Errorf("%+v", x)
		} else {
			l.refused(409, "test_required", l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: x.Id, Name: "x", Activate: true})
		}
		if x := l.keyTest("transit/none", pem); x.Status != "failed" || !strings.Contains(x.Message, "no such key") {
			t.Errorf("%+v", x)
		}
		good := l.keyTest(ref, pem)
		l.must(204, l.bg, "PUT", "/platform/roles/platform_admin/adam", nil)
		adam := l.login("adam")
		l.must(404, adam, "GET", "/platform/signing-tests/"+good.Id.String(), nil)
		l.refused(409, "test_required", adam, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: good.Id, Name: "x"})
		l.mustOwnerExec("UPDATE signing_tests SET finished_at = now() - interval '2 hours'")
		l.refused(409, "test_required", l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: good.Id, Name: "x"})
		again := l.keyTest(ref, pem)
		l.refused(409, "exists", l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: again.Id, Name: "first"})
		l.must(201, l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: again.Id, Name: "x"})
		l.refused(409, "test_required", l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: again.Id, Name: "twice"})
		same := l.keyTest(ref, pem)
		l.refused(409, "exists", l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: same.Id, Name: "same certificate"})
		k := list()["x"]
		if k.State != "staged" || list()["first"].State != "active" {
			t.Errorf("%+v", k)
		}
		l.must(204, l.bg, "DELETE", path(k), nil)
	})
	t.Run("rotation", func(t *testing.T) {
		second := l.key("second", false)
		d := map[string]string{}
		for _, n := range []string{"a", "b", "c"} {
			d[n] = l.internal.digest(t, l.dest("team/"+n), "1.0")
		}
		// One was removed by hand, one cannot be read, the third is fine.
		l.internal.remove(t, l.dest("team/b"), d["b"])
		l.hook(l.internal, func(w http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "/team/c/") {
				w.WriteHeader(403)
				return true
			}
			return false
		})
		pulled := l.up.blobs()
		l.must(200, l.bg, "POST", path(second)+"/activate", nil)
		l.must(200, l.bg, "POST", path(second)+"/activate", nil) // twice does nothing
		k := list()
		if k["first"].State != "verify_only" || k["second"].State != "active" {
			t.Fatalf("%+v", k)
		}
		l.refused(409, "key_retired", l.bg, "POST", path(first)+"/activate", nil)
		eventually(t, "the images to be signed again", func() (int, bool) { k = list(); return 0, k["second"].Signed == 1 && k["first"].Pending == 1 })
		// c could not be read, which is not the same as gone: its old key stays.
		l.refused(409, "key_in_use", l.bg, "DELETE", path(first), nil)
		l.hook(l.internal, nil)
		if err := l.work.Pipeline.Resign(bg); err != nil {
			t.Error(err)
		}
		if k = list(); k["second"].Signed != 2 || k["first"].Pending != 0 || k["first"].Signed != 2 {
			t.Errorf("%+v", k)
		}
		for _, n := range []string{"a", "c"} {
			for _, cn := range []string{"first", "second"} {
				if err := l.internal.admitted(t, l.dest("team/"+n), "1.0", l.ca, cn); err != nil {
					t.Errorf("%s by %s: %v", n, cn, err)
				}
			}
		}
		if l.up.blobs() != pulled {
			t.Error("signing again must not pull")
		}
		if n := len(l.internal.referrers(t, l.dest("team/a"), d["a"])[sigType]); n != 2 {
			t.Errorf("%d signatures", n)
		}
		l.must(204, l.bg, "DELETE", path(first), nil)
		if _, ok := list()["first"]; ok {
			t.Error("it is still listed")
		}
	})
	t.Run("something of ours that we did not sign", func(t *testing.T) {
		// A row alone must not make the key vouch for content.
		evil := scantest.Image(t, scantest.Node(scantest.Alpine(), "evil", "1.0.0"))
		l.internal.image(t, l.dest("team/a"), "evil", evil)
		old := l.key("third", false)
		l.mustOwnerExec(fmt.Sprintf("INSERT INTO signatures (destination, digest, key_id, media_type, size, signature) VALUES ('%s', '%s', '%s', 'x', 1, '%s')", l.dest("team/a"), imgDigest(t, evil), old.Id, imgDigest(t, evil)))
		before := l.calls()
		if err := l.work.Pipeline.Resign(bg); err == nil {
			t.Error("nothing was reported")
		}
		if l.calls() != before {
			t.Error("it was signed")
		}
		l.mustOwnerExec("DELETE FROM signatures WHERE digest = '" + imgDigest(t, evil) + "'")
	})
	t.Run("an expired key's images can still be taken over", func(t *testing.T) {
		ref, _ := l.chain("short")
		l.keys.mu.Lock()
		pem := l.ca.Issue(l.keys.m[ref].Public(), "short", time.Now().Add(-time.Hour), time.Now().Add(6*time.Second))
		l.keys.mu.Unlock()
		x := l.keyTest(ref, pem)
		short := decode[oas.SigningKey](t, l.must(201, l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: x.Id, Name: "short", Activate: true}))
		if !short.ExpiresSoon {
			t.Error("it expires in seconds, and nobody is told")
		}
		eventually(t, "the short-lived key", func() (int, bool) { return 0, list()["short"].Signed >= 2 })
		// Only the expired key vouches for them now.
		l.mustOwnerExec("DELETE FROM signatures WHERE key_id <> '" + short.Id.String() + "'")
		time.Sleep(time.Until(short.ValidUntil) + time.Second)
		l.refused(422, "invalid_key", l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: l.staleTest(ref, pem), Name: "expired"})
		l.key("fourth", true)
		eventually(t, "the images to be taken over", func() (int, bool) { return 0, list()["fourth"].Signed >= 2 && list()["short"].Pending == 0 })
	})
	t.Run("warned once a week", func(t *testing.T) {
		l.mustOwnerExec("UPDATE signing_keys SET warned_at = NULL, not_after = now() + interval '59 days' WHERE state = 'active'")
		for i, want := range []int{1, 0} {
			got, err := l.store.KeysToWarn(bg)
			if n := len(slices.DeleteFunc(got, func(k gen.SigningKey) bool { return k.State != "active" })); err != nil || n != want {
				t.Errorf("%d: %d %v", i, n, err)
			}
		}
		l.mustOwnerExec("UPDATE signing_keys SET warned_at = NULL, not_after = now() + interval '61 days'")
		if got, err := l.store.KeysToWarn(bg); err != nil || len(got) != 0 {
			t.Errorf("%v %v", got, err)
		}
	})
	t.Run("reconcile", func(t *testing.T) {
		missing := func(table string) (n int) {
			_ = l.store.Pool.QueryRow(bg, "SELECT count(*) FROM "+table+" WHERE missing_at IS NOT NULL").Scan(&n)
			return
		}
		if err := l.work.Pipeline.Reconcile(bg); err != nil {
			t.Error(err)
		}
		n := missing("signatures")
		l.hook(l.internal, func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(503); return true })
		if err := l.work.Pipeline.Reconcile(bg); err == nil || missing("signatures") != n {
			t.Error("an unreachable registry made images look removed")
		}
		l.hook(l.internal, nil)
		l.internal.remove(t, l.dest("team/a"), l.internal.digest(t, l.dest("team/a"), "1.0"))
		l.internal.image(t, l.dest("team/c"), "1.0", scantest.Image(t, scantest.Alpine())) // moved by hand
		if err := l.work.Pipeline.Reconcile(bg); err != nil {
			t.Error(err)
		}
		if missing("signatures") <= n {
			t.Errorf("%d signatures", missing("signatures"))
		}
		for _, x := range []string{"a", "c"} {
			var at *time.Time
			if err := l.store.Pool.QueryRow(bg, "SELECT missing_at FROM pushed_tags WHERE destination = $1", l.dest("team/"+x)).Scan(&at); err != nil || at == nil {
				t.Errorf("%s was removed or moved, and nobody noticed: %v", x, err)
			}
		}
	})
	t.Run("export", func(t *testing.T) {
		for format, want := range map[string][]string{"kyverno": {"kind: ClusterPolicy", "type: Notary", "registry.internal/*", "BEGIN CERTIFICATE"},
			"ratify": {"kind: KeyManagementProvider", "trustPolicyDoc", "BEGIN CERTIFICATE"}, "notation": {"trustpolicy.json", "x509.subject: C=CH, ST=ZH, O=Test, CN=fourth", "BEGIN CERTIFICATE"}} {
			b := l.must(200, l.bg, "GET", "/platform/trust-export/"+format, nil).Body.String()
			for _, w := range want {
				if !strings.Contains(b, w) {
					t.Errorf("%s lacks %q:\n%s", format, w, b)
				}
			}
		}
		l.must(400, l.bg, "GET", "/platform/trust-export/other", nil)
	})
}

// staleTest is a passed test of a key whose certificate expired since.
func (l *line) staleTest(ref, pem string) uuid.UUID {
	var id uuid.UUID
	id = uuid.New()
	err := l.asOwner("INSERT INTO signing_tests (id, requested_by, source, ref, chain, status, finished_at) SELECT $1, id, 'vault', $2, $3, 'passed', now() FROM users WHERE username = 'breakglass'", id, ref, pem)
	if err != nil {
		l.t.Fatal(err)
	}
	return id
}

// resetInternal empties the internal registry and forgets what was pushed.
func (l *line) resetInternal() {
	l.t.Helper()
	l.internal.reset()
	l.mustOwnerExec("DELETE FROM pushed_tags; DELETE FROM signatures")
}

func (l *line) asOwner(sql string, args ...any) error {
	c, err := pgx.Connect(bg, l.owner)
	if err != nil {
		return err
	}
	defer c.Close(bg)
	_, err = c.Exec(bg, sql, args...)
	return err
}

// Without signing, everything but the signature stays as it is.
func TestPushUnsigned(t *testing.T) {
	l := newLine(t)
	l.feeds()
	img := scantest.Image(t, scantest.Alpine())
	want := imgDigest(t, img)
	l.up.image(t, "team/app", "1.0", img)
	rule := l.create(l.spec("team/app", oas.Filter{}))
	repo := l.dest("team/app")
	set := func(on bool) {
		t.Helper()
		if got := decode[oas.Signing](t, l.must(200, l.bg, "PUT", "/platform/signing", oas.Signing{Enabled: on})); got.Enabled != on {
			t.Errorf("%+v", got)
		}
	}
	if !decode[oas.Signing](t, l.must(200, l.bg, "GET", "/platform/signing", nil)).Enabled {
		t.Fatal("signing is not on by default")
	}
	l.must(403, l.olivia, "PUT", "/platform/signing", oas.Signing{Enabled: false})
	l.must(403, l.olivia, "GET", "/platform/signing", nil)
	set(false)
	set(false) // twice is one change
	if n := strings.Count(l.must(200, l.bg, "GET", "/platform/audit", nil).Body.String(), `"signing.set"`); n != 1 {
		t.Errorf("%d audit entries", n)
	}
	if p := decode[oas.Pipeline](t, l.must(200, l.dave, "GET", "/projects/"+l.project+"/pipeline", nil)); p.SignImages || !p.Signing {
		t.Errorf("%+v", p)
	}

	// No key is needed, and none is used.
	l.mustOwnerExec("UPDATE signing_keys SET state = 'staged'")
	calls := l.calls()
	l.is(l.sync(rule)["1.0"], "pushed", "")
	if got := l.internal.digest(t, repo, "1.0"); got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	refs := l.internal.referrers(t, repo, want)
	for kind, n := range map[string]int{"application/spdx+json": 1, "application/vnd.cyclonedx+json": 1, reportType: 1, sigType: 0} {
		if len(refs[kind]) != n {
			t.Errorf("%d %s", len(refs[kind]), kind)
		}
	}
	if l.calls() != calls {
		t.Error("something was signed")
	}
	if l.internal.admitted(t, repo, "1.0", l.ca, "") == nil {
		t.Error("a cluster that requires a signature admits it")
	}
	h := l.pushes("?search=team/app")
	if len(h.Items) != 1 || h.Items[0].Result != "pushed" || h.Items[0].Key != nil || h.Items[0].Signature != nil || *h.Items[0].Digest != want {
		t.Errorf("%+v", h)
	}
	l.is(l.sync(rule)["1.0"], "pushed", "already up to date")
	if h := l.pushes("?search=team/app"); len(h.Items) != 1 {
		t.Errorf("%+v", h)
	}

	t.Run("the gate still decides", func(t *testing.T) {
		l.feeds(opensslHigh)
		l.settled("mirror_feeds")
		l.up.image(t, "team/bad", "1.0", scantest.Image(t, scantest.Alpine()))
		l.is(l.sync(l.create(l.spec("team/bad", oas.Filter{})))["1.0"], "blocked", "")
		if l.internal.digest(t, l.dest("team/bad"), "1.0") != "" {
			t.Error("a blocked image was pushed")
		}
	})
	t.Run("on again, the gate comes before the signature", func(t *testing.T) {
		l.mustOwnerExec("UPDATE signing_keys SET state = 'active'")
		set(true)
		calls := l.calls()
		l.is(l.sync(rule)["1.0"], "blocked", "") // the finding above is in this image as well
		if l.calls() != calls || len(l.internal.referrers(t, repo, want)[sigType]) != 0 {
			t.Error("a blocked image was signed")
		}
		l.feeds()
		l.settled("mirror_feeds")
		l.is(l.sync(rule)["1.0"], "pushed", "")
		if err := l.internal.admitted(t, repo, "1.0", l.ca, "first"); err != nil {
			t.Error(err)
		}
		if h := l.pushes("?search=team/app&result=pushed"); len(h.Items) != 2 || h.Items[0].Key == nil || *h.Items[0].Key != "first" {
			t.Errorf("%+v", h)
		}
	})
	t.Run("off again, signatures stay and nothing is signed again", func(t *testing.T) {
		set(false)
		second := l.key("second", true)
		l.settled("resign")
		calls := l.calls()
		if err := l.work.Pipeline.Resign(bg); err != nil {
			t.Fatal(err)
		}
		if l.calls() != calls || len(l.internal.referrers(t, repo, want)[sigType]) != 1 {
			t.Error("it was signed again while signing is off")
		}
		l.is(l.sync(rule)["1.0"], "pushed", "already up to date")
		set(true)
		eventually(t, "the image to be signed with the new key", func() (int, bool) {
			return 0, l.internal.admitted(t, repo, "1.0", l.ca, second.Name) == nil
		})
	})
	t.Run("without a key, signing fails closed", func(t *testing.T) {
		l.resetInternal()
		l.mustOwnerExec("UPDATE signing_keys SET state = 'staged'")
		if out, err := l.process(rule, "team/app"); err != nil || out.Status != "failed" || !strings.Contains(out.Message, "no signing key") {
			t.Errorf("%+v %v", out, err)
		}
	})
	t.Run("turned on during a push", func(t *testing.T) {
		l.mustOwnerExec("UPDATE signing_keys SET state = 'active' WHERE name = 'second'")
		set(false)
		done := false
		l.hook(l.internal, func(_ http.ResponseWriter, r *http.Request) bool {
			if !done && r.Method == http.MethodPost && strings.Contains(r.URL.Path, repo+"/blobs/uploads") {
				done = true
				l.mustOwnerExec("UPDATE platform_settings SET sign_images = true")
			}
			return false
		})
		_, err := l.process(rule, "team/app")
		l.hook(l.internal, nil)
		var w pipeline.Wait
		if !done || !errors.As(err, &w) || !strings.Contains(w.Reason, "turned on or off") {
			t.Errorf("%v %v", done, err)
		}
		if l.internal.digest(t, repo, "1.0") != "" {
			t.Error("the tag moved to an unsigned image")
		}
	})
}

// Zot stores Docker-format images only when told to. Converting them would
// change the digest, so this must be a clear message and nothing else.
func TestPushOnZotWithoutDocker(t *testing.T) {
	host, ca := zottest.Start(t)
	l := newLine(t)
	hc, err := (&egress.Factory{}).AllowLoopbackForTests().Client(egress.Options{Direct: true, CA: []byte(ca), CredentialHost: host})
	if err != nil {
		t.Fatal(err)
	}
	l.work.Pipeline.Target = &target.Registry{Host: host, User: "u", Password: "p", Client: hc.Client}
	l.feeds()
	l.up.image(t, "team/app", "1.0", scantest.Image(t, scantest.Alpine()))
	rule := l.create(l.spec("team/app", oas.Filter{}))
	l.is(l.sync(rule)["1.0"], "failed", "docker2s2")
	l.work.Pipeline.Target.Password = "wrong"
	if _, err := l.process(rule, "team/app"); err == nil || !strings.Contains(err.Error(), "answered 401") {
		t.Errorf("%v", err)
	}
}

// Nothing is simulated here but upstream: the registry we recommend, and a key
// service whose token may only sign.
func TestPushOnZotWithOpenBao(t *testing.T) {
	host, ca := zottest.Start(t, "docker2s2")
	bao := signtest.StartBao(t)
	l := newLine(t)
	f := (&egress.Factory{}).AllowLoopbackForTests()
	hc, err := f.Client(egress.Options{Direct: true, CA: []byte(ca), CredentialHost: host})
	if err != nil {
		t.Fatal(err)
	}
	vc, err := vault.NewClient(&vault.Config{Address: bao.Addr})
	if err != nil {
		t.Fatal(err)
	}
	reg := &target.Registry{Host: host, User: "u", Password: "p", Client: hc.Client}
	l.work.Pipeline.Target = reg
	l.work.Pipeline.Signers.Backends[signing.Vault] = &signing.VaultBackend{Client: vc, TokenFile: bao.TokenFile}
	add := func(name, kind string) oas.SigningKey {
		pub := bao.Key(name, kind)
		x := l.keyTest("transit/"+name+"@1", l.ca.Year(pub, name))
		if x.Status != "passed" {
			t.Fatalf("%+v", x)
		}
		return decode[oas.SigningKey](t, l.must(201, l.bg, "POST", "/platform/signing-keys", oas.CreateSigningKeyRequest{TestId: x.Id, Name: name, Activate: true}))
	}
	add("ec", "ecdsa-p256")
	l.feeds()
	img, arm := scantest.Image(t, scantest.Alpine()), arch(t, scantest.Image(t, scantest.Node(scantest.Alpine(), "arm", "1.0.0")), "arm64")
	root := l.up.index(t, "team/app", "1.0", l.up.platform(t, "team/app", "linux/amd64", img), l.up.platform(t, "team/app", "linux/arm64", arm))
	rule := l.create(l.spec("team/app", oas.Filter{Include: &[]string{"^1"}}))
	l.is(l.sync(rule)["1.0"], "pushed", "")

	repo, err := remote.NewRepository(host + "/" + l.dest("team/app"))
	if err != nil {
		t.Fatal(err)
	}
	repo.Client = &auth.Client{Client: hc.Client, Credential: auth.StaticCredential(host, auth.Credential{Username: "u", Password: "p"})}
	admitted := func(cn string) error {
		v, err := verifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "t", RegistryScopes: []string{"*"}, TrustStores: []string{"ca:x"},
			TrustedIdentities: []string{"x509.subject: C=CH, ST=ZH, O=Test, CN=" + cn}, SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict"}}}}, certs{l.ca.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = notation.Verify(bg, v, nregistry.NewRepository(repo), notation.VerifyOptions{ArtifactReference: host + "/" + l.dest("team/app") + "@" + root, MaxSignatureAttempts: 50})
		return err
	}
	if d, err := repo.Resolve(bg, "1.0"); err != nil || d.Digest.String() != root {
		t.Errorf("%v %v", d, err)
	}
	if err := admitted("ec"); err != nil {
		t.Error(err)
	}
	kinds := map[string]int{}
	err = repo.Referrers(bg, ocispec.Descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: godigest.Digest(imgDigest(t, img)), Size: 1}, "", func(list []ocispec.Descriptor) error {
		for _, d := range list {
			kinds[d.ArtifactType]++
		}
		return nil
	})
	if err != nil || kinds["application/spdx+json"] != 1 || kinds["application/vnd.cyclonedx+json"] != 1 || kinds[reportType] != 1 {
		t.Errorf("%v %v", kinds, err)
	}
	l.is(l.sync(rule)["1.0"], "pushed", "already up to date")

	add("rsa", "rsa-2048") // rotation, to another kind of key
	eventually(t, "the rotation", func() (int, bool) { return 0, admitted("rsa") == nil })
	if err := admitted("ec"); err != nil {
		t.Errorf("the old signature must stay: %v", err)
	}

	// A chart, and then a token that was withdrawn.
	h := newHelm(t)
	charts := l.helmRegistry(h, "charts")
	h.put("app", "1.0.0", scantest.Tar(t, chartFiles("app", "1.0.0")))
	l.is(l.sync(l.chartRule(charts, "app"))["1.0.0"], "pushed", "")
	bao.SetToken("withdrawn")
	l.up.image(t, "team/late", "1.0", scantest.Image(t, scantest.Node(scantest.Alpine(), "late", "1.0.0")))
	late := l.create(l.spec("team/late", oas.Filter{}))
	if _, err := l.process(late, "team/late"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("%v", err)
	}
	r, _ := reg.Repo(l.dest("team/late"))
	if d, err := r.Digest(bg, "1.0"); d != "" || err != nil {
		t.Errorf("an unsigned image was tagged: %s %v", d, err)
	}
}
