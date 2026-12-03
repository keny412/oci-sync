// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"

	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"sigs.k8s.io/yaml"
)

// Export writes what an admission controller needs to accept only what these
// keys signed. Each chain is PEM, leaf first.
func Export(format, host string, chains []string) (string, error) {
	var roots, identities []string
	for _, text := range chains {
		c, err := ParseStored(text)
		if err != nil {
			return "", err
		}
		root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c[len(c)-1].Raw}))
		if !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
		if id := identity(c[0]); !slices.Contains(identities, id) {
			identities = append(identities, id)
		}
	}
	if slices.Contains(identities, "*") {
		identities = []string{"*"} // it cannot be combined with others
	}
	policy := trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "oci-sync", RegistryScopes: []string{"*"},
		SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict"}, TrustStores: []string{"ca:oci-sync"}, TrustedIdentities: identities}}}
	if err := policy.Validate(); err != nil {
		return "", err
	}
	switch format {
	case "kyverno":
		return kyverno(host, roots)
	case "ratify":
		return ratify(policy, roots)
	case "notation":
		b, err := json.MarshalIndent(policy, "", "  ")
		if err != nil {
			return "", err
		}
		// JSON is YAML, so this stays one valid document.
		return "# Save as trustpolicy.json, without these lines. Save each certificate\n# below in truststore/x509/ca/oci-sync/.\n#\n" + comment(strings.Join(roots, "")) + string(b) + "\n", nil
	}
	return "", fmt.Errorf("unknown format %q", format)
}

// identity pins the signer where Notation can: it needs a country, state and
// organization, and refuses characters it would have to escape.
func identity(c *x509.Certificate) string {
	s := c.Subject
	if len(s.Country) != 1 || len(s.Province) != 1 || len(s.Organization) != 1 {
		return "*"
	}
	parts := []string{"C=" + s.Country[0], "ST=" + s.Province[0], "O=" + s.Organization[0]}
	for _, ou := range s.OrganizationalUnit {
		parts = append(parts, "OU="+ou)
	}
	if s.CommonName != "" {
		parts = append(parts, "CN="+s.CommonName)
	}
	if len(s.OrganizationalUnit) > 1 || slices.ContainsFunc(parts, func(p string) bool { return strings.ContainsAny(p[strings.IndexByte(p, '=')+1:], `,+"\<>;=#`) }) {
		return "*"
	}
	return "x509.subject: " + strings.Join(parts, ", ")
}

func comment(s string) string {
	var b strings.Builder
	for l := range strings.Lines(s) {
		b.WriteString("# " + l)
	}
	return b.String()
}

type m = map[string]any

func kyverno(host string, roots []string) (string, error) {
	var entries []any
	for _, r := range roots {
		entries = append(entries, m{"certificates": m{"cert": r}})
	}
	b, err := yaml.Marshal(m{"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": m{"name": "oci-sync-signed"}, "spec": m{
		"webhookConfiguration": m{"failurePolicy": "Fail", "timeoutSeconds": 30}, "background": false,
		"rules": []any{m{"name": "signed-by-oci-sync", "match": m{"any": []any{m{"resources": m{"kinds": []any{"Pod"}}}}},
			"verifyImages": []any{m{"type": "Notary", "imageReferences": []any{host + "/*"}, "failureAction": "Enforce", "required": true, "verifyDigest": true, "mutateDigest": true,
				"attestors": []any{m{"count": 1, "entries": entries}}}}}}}})
	return "# Kyverno. It trusts every certificate of these CAs, so sign with a CA used for\n# nothing else. Images from other registries need a policy of their own.\n" + string(b), err
}

func ratify(policy trustpolicy.Document, roots []string) (string, error) {
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	certs, err := yaml.Marshal(m{"apiVersion": "config.ratify.deislabs.io/v1beta1", "kind": "KeyManagementProvider", "metadata": m{"name": "oci-sync"},
		"spec": m{"type": "inline", "parameters": m{"contentType": "certificate", "value": strings.Join(roots, "")}}})
	if err != nil {
		return "", err
	}
	ver, err := yaml.Marshal(m{"apiVersion": "config.ratify.deislabs.io/v1beta1", "kind": "Verifier", "metadata": m{"name": "verifier-notation"},
		"spec": m{"name": "notation", "artifactTypes": "application/vnd.cncf.notary.signature",
			"parameters": m{"verificationCertStores": m{"ca": m{"oci-sync": []any{"oci-sync"}}}, "trustPolicyDoc": doc}}})
	return "# Ratify v1, with Gatekeeper.\n" + string(certs) + "---\n" + string(ver), err
}
