// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"sigs.k8s.io/yaml"

	"ocisync/internal/signing/signtest"
)

// What is exported must accept what we sign, and nothing else.
func TestExport(t *testing.T) {
	ca, other := signtest.NewCA(t, "ca"), signtest.NewCA(t, "other")
	keys := signtest.Keys(t)
	key := keys["ecdsa-p256"]
	s := &Signers{map[string]Backend{Vault: &local{key: key}}}
	mod := func(fn func(*pkix.Name)) string {
		return ca.Issue(key.Public(), "signer", time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0), func(c *x509.Certificate) { fn(&c.Subject) })
	}
	chain := ca.Year(key.Public(), "signer")
	env, err := sign(s, Key{Vault, "transit/k", must(t, chain)}, subject)
	if err != nil {
		t.Fatal(err)
	}
	policy := func(chains ...string) (trustpolicy.Document, string) {
		t.Helper()
		text, err := Export("notation", "registry.internal", chains)
		if err != nil {
			t.Fatal(err)
		}
		var d trustpolicy.Document
		raw, err := yaml.YAMLToJSON([]byte(text)) // the comments are YAML's
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d, text
	}
	accepts := func(d trustpolicy.Document, ca *signtest.CA) bool {
		v, err := verifier.New(&d, trustStore{ca.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(context.Background(), subject, env, notation.VerifierVerifyOptions{ArtifactReference: "registry.internal/a@" + subject.Digest.String(), SignatureMediaType: "application/jose+json"})
		return err == nil
	}
	mine, text := policy(chain)
	if !accepts(mine, ca) || accepts(mine, other) || strings.Count(text, "BEGIN CERTIFICATE") != 1 {
		t.Errorf("%+v", mine)
	}
	if d, _ := policy(ca.Year(key.Public(), "someone else")); accepts(d, ca) {
		t.Error("another signer of the same CA is accepted")
	}
	if d, text := policy(chain, other.Year(key.Public(), "next")); !accepts(d, ca) || strings.Count(text, "BEGIN CERTIFICATE") != 2 || len(d.TrustPolicies[0].TrustedIdentities) != 2 {
		t.Errorf("during a rotation both keys must be accepted: %+v", d)
	}
	for name, fn := range map[string]func(*pkix.Name){"bare comma": func(n *pkix.Name) { n.CommonName = "a,b" }, "bare plus": func(n *pkix.Name) { n.CommonName = "a+b" }, "comma": func(n *pkix.Name) { n.CommonName = "a, O=Other" }, "no country": func(n *pkix.Name) { n.Country = nil }, "two units": func(n *pkix.Name) { n.OrganizationalUnit = []string{"a", "b"} },
		"plus": func(n *pkix.Name) { n.Organization = []string{"a+CN=x"} }, "quote": func(n *pkix.Name) { n.CommonName = `a"` }} {
		d, _ := policy(mod(fn))
		if id := d.TrustPolicies[0].TrustedIdentities; len(id) != 1 || id[0] != "*" {
			t.Errorf("%s: %v", name, id)
		}
	}
	if d, _ := policy(chain, mod(func(n *pkix.Name) { n.Country = nil })); len(d.TrustPolicies[0].TrustedIdentities) != 1 || d.TrustPolicies[0].TrustedIdentities[0] != "*" {
		t.Errorf("%+v", d.TrustPolicies[0])
	}
	for _, f := range []string{"kyverno", "ratify"} {
		text, err := Export(f, "registry.internal", []string{chain})
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range strings.Split(text, "\n---\n") {
			var m map[string]any
			if err := yaml.UnmarshalStrict([]byte(doc), &m); err != nil || m["kind"] == nil {
				t.Errorf("%s: %v\n%s", f, err, doc)
			}
		}
	}
	k, _ := Export("kyverno", "registry.internal", []string{chain})
	var kp struct {
		Spec struct {
			Rules []struct {
				VerifyImages []struct {
					Type            string
					ImageReferences []string
					Required        bool
					FailureAction   string
					Attestors       []struct {
						Count   int
						Entries []struct{ Certificates struct{ Cert string } }
					}
				}
			}
		}
	}
	if err := yaml.Unmarshal([]byte(k), &kp); err != nil {
		t.Fatal(err)
	}
	if v := kp.Spec.Rules[0].VerifyImages[0]; v.Type != "Notary" || !v.Required || v.FailureAction != "Enforce" || v.ImageReferences[0] != "registry.internal/*" || v.Attestors[0].Count != 1 || v.Attestors[0].Entries[0].Certificates.Cert != ca.PEM() {
		t.Errorf("%+v", v)
	}
	if _, err := Export("x", "r", []string{chain}); err == nil {
		t.Error("an unknown format was accepted")
	}
	if _, err := Export("kyverno", "r", []string{"junk"}); err == nil {
		t.Error("a damaged chain was accepted")
	}
}
