// SPDX-License-Identifier: Apache-2.0

package trust

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/signer"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"ocisync/internal/signing/signtest"
	"ocisync/internal/trust/trusttest"
)

var (
	image = desc("the image")
	other = desc("another image")
	ctx   = context.Background()
)

func desc(s string) ocispec.Descriptor {
	return ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString(s), Size: int64(len(s))}
}

func payload(d ocispec.Descriptor, kind string) []byte {
	return trusttest.Payload(d.Digest.String(), kind)
}

func statement(d ocispec.Descriptor, predicate string) []byte {
	return trusttest.Statement(d.Digest.String(), predicate)
}

const simpleType = trusttest.SimpleType

func signed(k crypto.Signer, p []byte) Signature {
	return Signature{Payload: p, Annotations: trusttest.KeyAnnotations(k, p)}
}

func compile(t *testing.T, p Policy) *Verifier {
	t.Helper()
	if p.Scope == "" {
		p.Scope = ".*"
	}
	if p.Enforcement == "" {
		p.Enforcement = Required
	}
	v, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCosignKey(t *testing.T) {
	k, pub := trusttest.Key(t)
	evil, _ := trusttest.Key(t)
	v := compile(t, Policy{Method: CosignKey, PublicKey: pub})
	good := signed(k, payload(image, simpleType))
	if err := v.Verify(ctx, image, []Signature{good}); err != nil {
		t.Error(err)
	}
	if err := v.Verify(ctx, image, []Signature{signed(evil, payload(image, simpleType)), good}); err != nil {
		t.Errorf("one good signature is enough: %v", err)
	}
	tampered := good
	tampered.Payload = bytes.Replace(good.Payload, []byte("null"), []byte("true"), 1)
	noSig := good
	noSig.Annotations = nil
	for name, s := range map[string]Signature{"another key": signed(evil, payload(image, simpleType)), "for another image": signed(k, payload(other, simpleType)), "tampered": tampered,
		"no signature": noSig, "garbage": {Payload: []byte("x"), Annotations: good.Annotations}, "another type": signed(k, payload(image, "something else"))} {
		if v.Verify(ctx, image, []Signature{s}) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := v.Verify(ctx, image, nil); !errors.Is(err, ErrUnsigned) {
		t.Errorf("%v", err)
	}
	// Many wrong signatures are worth no more than one.
	wrong := []Signature{signed(evil, payload(image, simpleType)), tampered, noSig, signed(k, payload(other, simpleType))}
	if err := v.Verify(ctx, image, wrong); err == nil || errors.Is(err, ErrUnsigned) {
		t.Errorf("%v", err)
	}
	if err := v.Verify(ctx, image, append(wrong, good)); err != nil {
		t.Error(err)
	}
	// Other kinds of signature do not count as a wrong one.
	if err := v.Verify(ctx, image, []Signature{{Envelope: []byte("x"), EnvelopeType: "application/jose+json"}}); !errors.Is(err, ErrUnsigned) {
		t.Errorf("%v", err)
	}
}

// What cosign v3 attaches when it signs with a key.
func TestCosignKeyBundle(t *testing.T) {
	k, pub := trusttest.Key(t)
	evil, _ := trusttest.Key(t)
	v := compile(t, Policy{Method: CosignKey, PublicKey: pub})
	good := trusttest.KeyBundle(t, k, statement(image, predicateSign))
	if err := v.verifyBundle(image, good); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"another key": trusttest.KeyBundle(t, evil, statement(image, predicateSign)), "another image": trusttest.KeyBundle(t, k, statement(other, predicateSign)),
		"an attestation": trusttest.KeyBundle(t, k, statement(image, "https://slsa.dev/provenance/v1")),
		"tampered": edit(t, good, func(m map[string]any) {
			m["dsseEnvelope"].(map[string]any)["payload"] = statement(image, predicateSign+"x")
		})} {
		if v.Verify(ctx, image, []Signature{{Bundle: b}}) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// --- keyless, against a whole Sigstore in memory

const (
	who    = "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v1"
	issuer = "https://token.actions.githubusercontent.com"
)

func TestKeylessBundle(t *testing.T) {
	vs, rogue, unlogged := trusttest.New(t), trusttest.New(t), trusttest.New(t)
	unlogged.NoSCT = true
	v := compile(t, Policy{Method: CosignKeyless, Identity: `https://github\.com/acme/.*`, Issuer: issuer, TrustedRoot: vs.TrustedRoot})
	attest := func(vs *trusttest.Sigstore, who, issuer string, body []byte) Signature {
		t.Helper()
		return Signature{Bundle: vs.Bundle(who, issuer, body)}
	}
	sign := statement(image, predicateSign)
	good := attest(vs, who, issuer, sign)
	if err := v.verifyBundle(image, good.Bundle); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(ctx, image, []Signature{good}); err != nil {
		t.Error(err)
	}
	// Its trusted root is its own: only the missing proof is wrong.
	vu := compile(t, Policy{Method: CosignKeyless, Identity: ".*", Issuer: issuer, TrustedRoot: unlogged.TrustedRoot})
	if vu.Verify(ctx, image, []Signature{attest(unlogged, who, issuer, sign)}) == nil {
		t.Error("a certificate that was never logged was accepted")
	}
	for name, s := range map[string]Signature{
		"another identity":       attest(vs, "https://github.com/evil/app", issuer, sign),
		"an identity around it":  attest(vs, "https://evil.example/https://github.com/acme/x", issuer, sign),
		"another issuer":         attest(vs, who, "https://evil.example", sign),
		"another image":          attest(vs, who, issuer, statement(other, predicateSign)),
		"another Sigstore":       attest(rogue, who, issuer, sign),
		"an SBOM attestation":    attest(vs, who, issuer, statement(image, "https://spdx.dev/Document")),
		"a provenance statement": attest(vs, who, issuer, statement(image, "https://slsa.dev/provenance/v1")),
		"garbage":                {Bundle: []byte("{}")},
		"not JSON":               {Bundle: []byte("x")},
		"tampered": {Bundle: edit(t, good.Bundle, func(m map[string]any) {
			m["dsseEnvelope"].(map[string]any)["payload"] = statement(image, predicateSign+"x")
		})},
		"without its log entry": {Bundle: edit(t, good.Bundle, func(m map[string]any) { delete(m["verificationMaterial"].(map[string]any), "tlogEntries") })},
	} {
		if err := v.Verify(ctx, image, []Signature{s}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	_, pub := trusttest.Key(t)
	if compile(t, Policy{Method: CosignKey, PublicKey: pub}).Verify(ctx, image, []Signature{good}) == nil {
		t.Error("a keyless bundle satisfied a key policy")
	}
}

func edit(t *testing.T, raw []byte, fn func(map[string]any)) []byte {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, _ := json.Marshal(m)
	return out
}

// Keyless signatures in the older layout, as most images carry them.
func TestKeylessSimple(t *testing.T) {
	vs, rogue, unlogged := trusttest.New(t), trusttest.New(t), trusttest.New(t)
	unlogged.NoSCT = true
	v := compile(t, Policy{Method: CosignKeyless, Identity: `https://github\.com/acme/.*`, Issuer: issuer, TrustedRoot: vs.TrustedRoot})
	make := func(vs *trusttest.Sigstore, who, issuer string, p []byte) Signature {
		t.Helper()
		return Signature{Payload: p, Annotations: vs.Simple(who, issuer, p)}
	}
	vu := compile(t, Policy{Method: CosignKeyless, Identity: ".*", Issuer: issuer, TrustedRoot: unlogged.TrustedRoot})
	if vu.Verify(ctx, image, []Signature{make(unlogged, who, issuer, payload(image, simpleType))}) == nil {
		t.Error("a certificate that was never logged was accepted")
	}
	p := payload(image, simpleType)
	good := make(vs, who, issuer, p)
	if err := v.verifySimple(ctx, image, good); err != nil {
		t.Fatal(err)
	}
	without := func(s Signature, k string) Signature {
		a := map[string]string{}
		for x, y := range s.Annotations {
			if x != k {
				a[x] = y
			}
		}
		s.Annotations = a
		return s
	}
	for name, s := range map[string]Signature{
		"another identity": make(vs, "https://github.com/evil/app", issuer, p), "an identity around it": make(vs, "https://evil.example/https://github.com/acme/x", issuer, p),
		"another issuer": make(vs, who, "https://evil.example", p), "another image": make(vs, who, issuer, payload(other, simpleType)), "another Sigstore": make(rogue, who, issuer, p),
		"without its log entry": without(good, "dev.sigstore.cosign/bundle"), "without its certificate": without(good, "dev.sigstore.cosign/certificate"),
	} {
		if err := v.Verify(ctx, image, []Signature{s}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestNotation(t *testing.T) {
	good, rogue := signtest.NewCA(t, "good"), signtest.NewCA(t, "rogue")
	make := func(c *signtest.CA, cn string, d ocispec.Descriptor, from, until time.Time) Signature {
		t.Helper()
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		var chain []*x509.Certificate
		rest := []byte(c.Issue(k.Public(), cn, from, until))
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			x, _ := x509.ParseCertificate(b.Bytes)
			chain = append(chain, x)
		}
		s, err := signer.New(k, chain)
		if err != nil {
			t.Fatal(err)
		}
		env, _, err := s.Sign(ctx, d, notation.SignerSignOptions{SignatureMediaType: "application/jose+json"})
		if err != nil {
			t.Fatal(err)
		}
		return Signature{Envelope: env, EnvelopeType: "application/jose+json", Manifest: ocispec.Descriptor{Digest: digest.FromBytes(env), Size: int64(len(env)), MediaType: ocispec.MediaTypeImageManifest}}
	}
	now := time.Now()
	year := func(c *signtest.CA, cn string, d ocispec.Descriptor) Signature {
		return make(c, cn, d, now.Add(-time.Hour), now.AddDate(1, 0, 0))
	}
	v := compile(t, Policy{Method: Notation, CA: good.PEM()})
	if err := v.verifyNotation(ctx, image, year(good, "x", image)); err != nil {
		t.Fatal(err)
	}
	short := make(good, "x", image, now.Add(-time.Hour), now.Add(2*time.Second))
	time.Sleep(2100 * time.Millisecond)
	bad := year(good, "x", image)
	bad.Envelope = bytes.Replace(bad.Envelope, []byte(`"payload":"`), []byte(`"payload":"A`), 1)
	for name, s := range map[string]Signature{"another CA": year(rogue, "x", image), "another image": year(good, "x", other), "tampered": bad, "garbage": {Envelope: []byte("x"), EnvelopeType: "application/jose+json"},
		"an expired certificate": short} {
		if v.Verify(ctx, image, []Signature{s}) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	pinned := compile(t, Policy{Method: Notation, CA: good.PEM(), Identities: []string{"x509.subject: C=CH, ST=ZH, O=Test, CN=release"}})
	if err := pinned.Verify(ctx, image, []Signature{year(good, "release", image)}); err != nil {
		t.Error(err)
	}
	if pinned.Verify(ctx, image, []Signature{year(good, "intern", image)}) == nil {
		t.Error("another identity of the same CA was accepted")
	}
}

func TestCompile(t *testing.T) {
	_, pub := trusttest.Key(t)
	trusted := trusttest.New(t).TrustedRoot
	caPEM := signtest.NewCA(t, "ca").PEM()
	k, _ := trusttest.Key(t)
	leaf := strings.SplitAfter(signtest.NewCA(t, "x").Year(k.Public(), "x"), "END CERTIFICATE-----\n")[0]
	base := Policy{Scope: "docker.io/.*", Enforcement: Required}
	with := func(fn func(*Policy)) Policy { p := base; fn(&p); return p }
	ok := []Policy{with(func(p *Policy) { p.Method, p.PublicKey = CosignKey, pub }), with(func(p *Policy) { p.Method, p.Identity, p.Issuer, p.TrustedRoot = CosignKeyless, ".*", issuer, trusted }),
		with(func(p *Policy) { p.Method, p.CA, p.Enforcement = Notation, caPEM, Audit })}
	for _, p := range ok {
		if _, err := Compile(p); err != nil {
			t.Errorf("%s: %v", p.Method, err)
		}
	}
	for name, p := range map[string]Policy{
		"no method": base, "no scope": {Method: CosignKey, PublicKey: pub, Enforcement: Required}, "bad scope": {Method: CosignKey, PublicKey: pub, Enforcement: Required, Scope: "("},
		"escaping scope": {Method: CosignKey, PublicKey: pub, Enforcement: Required, Scope: "a)|(b"}, "no enforcement": {Method: CosignKey, PublicKey: pub, Scope: ".*"},
		"no key": with(func(p *Policy) { p.Method = CosignKey }), "a certificate as key": with(func(p *Policy) { p.Method, p.PublicKey = CosignKey, "junk" }),
		"no identity": with(func(p *Policy) { p.Method, p.Issuer, p.TrustedRoot = CosignKeyless, issuer, trusted }),
		"http issuer": with(func(p *Policy) {
			p.Method, p.Identity, p.Issuer, p.TrustedRoot = CosignKeyless, ".*", "http://x", trusted
		}),
		"no root": with(func(p *Policy) { p.Method, p.Identity, p.Issuer = CosignKeyless, ".*", issuer }),
		"empty root": with(func(p *Policy) {
			p.Method, p.Identity, p.Issuer, p.TrustedRoot = CosignKeyless, ".*", issuer, `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`
		}),
		"no authority": with(func(p *Policy) {
			p.Method, p.Identity, p.Issuer, p.TrustedRoot = CosignKeyless, ".*", issuer, string(edit(t, []byte(trusted), func(m map[string]any) { delete(m, "certificateAuthorities") }))
		}),
		"no log": with(func(p *Policy) {
			p.Method, p.Identity, p.Issuer, p.TrustedRoot = CosignKeyless, ".*", issuer, string(edit(t, []byte(trusted), func(m map[string]any) { delete(m, "tlogs") }))
		}),
		"no CA": with(func(p *Policy) { p.Method = Notation }), "a leaf as CA": with(func(p *Policy) { p.Method, p.CA = Notation, leaf }),
		"bad identity": with(func(p *Policy) { p.Method, p.CA, p.Identities = Notation, caPEM, []string{"nonsense"} }),
	} {
		if _, err := Compile(p); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	v := compile(t, with(func(p *Policy) { p.Method, p.PublicKey, p.Scope = CosignKey, pub, "docker.io/library/(nginx|redis)" }))
	for img, want := range map[string]bool{"docker.io/library/nginx": true, "docker.io/library/redis": true, "docker.io/library/nginx-evil": false, "evil.example/docker.io/library/nginx": false, "docker.io/library/nginx/x": false} {
		if v.InScope(img) != want {
			t.Errorf("%s: %v", img, !want)
		}
	}
}

func TestFromManifest(t *testing.T) {
	blobs := 0
	get := func(d ocispec.Descriptor) ([]byte, error) { blobs++; return []byte("blob"), nil }
	parse := func(raw string) []Signature {
		t.Helper()
		s, err := FromManifest([]byte(raw), image, get)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := parse(`{"layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json","annotations":{"a":"b"}},{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json"}]}`); len(s) != 2 || s[0].Annotations["a"] != "b" {
		t.Errorf("%+v", s)
	}
	if s := parse(`{"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json","layers":[{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}]}`); len(s) != 1 || s[0].Bundle == nil {
		t.Errorf("%+v", s)
	}
	for _, kind := range []string{`"artifactType":"application/vnd.cncf.notary.signature"`, `"config":{"mediaType":"application/vnd.cncf.notary.signature"}`} {
		if s := parse(`{` + kind + `,"layers":[{"mediaType":"application/jose+json"}]}`); len(s) != 1 || s[0].Envelope == nil || s[0].EnvelopeType != "application/jose+json" || s[0].Manifest.Digest != image.Digest {
			t.Errorf("%+v", s)
		}
	}
	blobs = 0
	if s := parse(`{"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip"}]}`); len(s) != 0 || blobs != 0 {
		t.Errorf("image layers were fetched as signatures: %+v", s)
	}
	many := `{"layers":[` + strings.TrimSuffix(strings.Repeat(`{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json"},`, 500), ",") + `]}`
	if s := parse(many); len(s) != maxLayers || blobs != maxLayers {
		t.Errorf("%d signatures, %d downloads", len(s), blobs)
	}
	if _, err := FromManifest([]byte("x"), image, get); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := FromManifest([]byte(`{"layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json"}]}`), image, func(ocispec.Descriptor) ([]byte, error) { return nil, errors.New("x") }); err == nil {
		t.Error("a missing blob was ignored")
	}
}
