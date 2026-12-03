// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	vault "github.com/hashicorp/vault/api"
	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"ocisync/internal/signing/signtest"
)

// local signs in this process, the way a key service would.
type local struct {
	key  crypto.Signer
	bad  func([]byte) []byte
	fail error
	saw  Algorithm
	ref  string
}

func (l *local) SignDigest(_ context.Context, ref string, a Algorithm, d []byte) ([]byte, error) {
	l.saw, l.ref = a, ref
	if l.fail != nil {
		return nil, l.fail
	}
	if k, ok := l.key.(*rsa.PrivateKey); ok {
		return rsa.SignPSS(rand.Reader, k, a.Hash, d, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	r, s, err := ecdsa.Sign(rand.Reader, l.key.(*ecdsa.PrivateKey), d)
	n := (l.key.(*ecdsa.PrivateKey).Params().BitSize + 7) / 8
	out := make([]byte, 2*n)
	r.FillBytes(out[:n])
	s.FillBytes(out[n:])
	if l.bad != nil {
		out = l.bad(out)
	}
	return out, err
}

type trustStore []*x509.Certificate

func (s trustStore) GetCertificates(context.Context, truststore.Type, string) ([]*x509.Certificate, error) {
	return s, nil
}

// accepted verifies an envelope the way Notation, Ratify or Kyverno would.
func accepted(t *testing.T, env []byte, subject ocispec.Descriptor, ca *signtest.CA) error {
	t.Helper()
	v, err := verifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "t", RegistryScopes: []string{"*"}, TrustStores: []string{"ca:x"},
		TrustedIdentities: []string{"*"}, SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict"}}}}, trustStore{ca.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(context.Background(), subject, env, notation.VerifierVerifyOptions{ArtifactReference: "registry.internal/a@" + subject.Digest.String(), SignatureMediaType: "application/jose+json"})
	return err
}

func sign(s *Signers, k Key, d ocispec.Descriptor) ([]byte, error) {
	n, err := s.Signer(k)
	if err != nil {
		return nil, err
	}
	env, _, err := n.Sign(context.Background(), d, notation.SignerSignOptions{SignatureMediaType: "application/jose+json"})
	return env, err
}

var subject = ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString("image"), Size: 5}

func must(t *testing.T, pemText string) []*x509.Certificate {
	t.Helper()
	c, err := ParseChain(pemText, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEveryKeyKind(t *testing.T) {
	ca, other := signtest.NewCA(t, "ca"), signtest.NewCA(t, "other")
	keys := signtest.Keys(t)
	for name, key := range keys {
		b := &local{key: key}
		s := &Signers{map[string]Backend{Vault: b}}
		k := Key{Vault, "transit/k", must(t, ca.Year(key.Public(), name))}
		if err := s.Test(context.Background(), k); err != nil || b.ref != "transit/k" {
			t.Errorf("%s: %v", name, err)
		}
		env, err := sign(s, k, subject)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := accepted(t, env, subject, ca); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if accepted(t, env, subject, other) == nil {
			t.Errorf("%s: another CA accepted it", name)
		}
		d := subject
		d.Digest = digest.FromString("another image")
		if accepted(t, env, d, ca) == nil {
			t.Errorf("%s: the signature passes for another image", name)
		}
	}
	// A certificate for another key is caught by the test, before anything is
	// signed that no one can verify.
	s := &Signers{map[string]Backend{Vault: &local{key: keys["ecdsa-p256"]}}}
	for _, wrong := range []string{"rsa-2048", "ecdsa-p384"} {
		k := Key{Vault, "transit/k", must(t, ca.Year(keys[wrong].Public(), "x"))}
		if err := s.Test(context.Background(), k); err == nil {
			t.Errorf("%s: a mismatch passed", wrong)
		}
	}
	p256 := must(t, ca.Year(keys["ecdsa-p256"].Public(), "x"))
	for name, bad := range map[string]func([]byte) []byte{"truncated": func(b []byte) []byte { return b[:63] }, "empty": func([]byte) []byte { return nil }, "padded": func(b []byte) []byte { return append(append(append([]byte{}, b[:32]...), 0), b[32:]...) },
		"flipped": func(b []byte) []byte { b[5] ^= 1; return b }, "zero": func(b []byte) []byte { return make([]byte, 64) }} {
		s := &Signers{map[string]Backend{Vault: &local{key: keys["ecdsa-p256"], bad: bad}}}
		if _, err := sign(s, Key{Vault, "transit/k", p256}, subject); err == nil {
			t.Errorf("%s signature was used", name)
		}
		if s.Test(context.Background(), Key{Vault, "transit/k", p256}) == nil {
			t.Errorf("%s signature passed the test", name)
		}
	}
	if err := (&Signers{}).Test(context.Background(), Key{Azure, "x", p256}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("%v", err)
	}
	if err := (&Signers{map[string]Backend{Vault: &local{fail: errors.New("sealed")}}}).Test(context.Background(), Key{Vault, "x", p256}); err == nil {
		t.Error("a failure was ignored")
	}
}

func TestParseChain(t *testing.T) {
	ca := signtest.NewCA(t, "ca")
	keys := signtest.Keys(t)
	pub := keys["ecdsa-p256"].Public()
	now := time.Now()
	for name, text := range map[string]string{
		"empty": "", "text": "hello", "a private key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"a private key after it": ca.Year(pub, "x") + "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
		"garbage":                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "trailing text": ca.Year(pub, "x") + "junk",
		"expired": ca.Issue(pub, "x", now.AddDate(-1, 0, 0), now.Add(-time.Hour)), "not yet valid": ca.Issue(pub, "x", now.Add(time.Hour), now.AddDate(1, 0, 0)),
		"wrong order":   reverse(ca.Year(pub, "x")),
		"server auth":   ca.Issue(pub, "x", now.Add(-time.Hour), now.AddDate(1, 0, 0), func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }),
		"no signing":    ca.Issue(pub, "x", now.Add(-time.Hour), now.AddDate(1, 0, 0), func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }),
		"a CA as leaf":  ca.Issue(pub, "x", now.Add(-time.Hour), now.AddDate(1, 0, 0), func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }),
		"broken chain":  strings.SplitAfter(ca.Year(pub, "x"), "END CERTIFICATE-----\n")[0] + signtest.NewCA(t, "other").PEM(),
		"leaf only":     strings.SplitAfter(ca.Year(pub, "x"), "END CERTIFICATE-----\n")[0],
		"far too large": strings.Repeat(ca.PEM(), 200),
	} {
		_, err := ParseChain(text, now)
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(name, "private key") && !strings.Contains(err.Error(), "only certificates belong here") {
			t.Errorf("%s: %v", name, err)
		}
	}
	until := now.AddDate(0, 3, 0).Truncate(time.Second).UTC()
	c := must(t, ca.Issue(pub, "x", now.Add(-time.Hour), until))
	if _, got := Validity(c); !got.Equal(until) {
		t.Errorf("valid until %v", got)
	}
	if len(Thumbprint(c[0])) != 64 || Thumbprint(c[0]) == Thumbprint(c[1]) {
		t.Error("thumbprint")
	}
}

func reverse(p string) string {
	s := strings.SplitAfter(p, "END CERTIFICATE-----\n")
	return s[1] + s[0]
}

func TestCheckRef(t *testing.T) {
	good := map[string][]string{
		Vault: {"transit/my-key", "transit/my-key@3", "ns/team/transit/k"}, PKCS11: {"my token/key one"},
		AWSKMS: {"arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab", "arn:aws:kms:eu-west-1:123456789012:alias/sign"},
		Azure:  {"https://myvault.vault.azure.net/keys/k/0123456789abcdef0123456789abcdef"},
	}
	for src, list := range good {
		for _, r := range list {
			if err := CheckRef(src, r); err != nil {
				t.Errorf("%s %s: %v", src, r, err)
			}
		}
	}
	for src, list := range map[string][]string{
		Vault: {"", "key", "transit/", "/key", "transit/../sys/seal", "transit/k/../../sys", "transit/k@0", "transit/k@x", "transit/k?x=1", "http://x/k", "transit/..", "../x"}, PKCS11: {"", "a", "a/b/c", "a/b\n"},
		AWSKMS: {"", "alias/x", "arn:aws:s3:eu-west-1:123456789012:key/x", "arn:aws:kms:eu-west-1:1:key/x"},
		Azure: {"", "http://myvault.vault.azure.net/keys/k/0123456789abcdef0123456789abcdef", "https://evil.example/keys/k/0123456789abcdef0123456789abcdef",
			"https://myvault.vault.azure.net.evil.example/keys/k/0123456789abcdef0123456789abcdef", "https://myvault.vault.azure.net/keys/k", "https://a@evil.example/.vault.azure.net/keys/k/0123456789abcdef0123456789abcdef"},
		"file": {"/etc/passwd"},
	} {
		for _, r := range list {
			if CheckRef(src, r) == nil {
				t.Errorf("%s %q was accepted", src, r)
			}
		}
	}
}

// The real thing: an OpenBao transit engine, with a token that may only sign.
func TestOpenBao(t *testing.T) {
	b := signtest.StartBao(t)
	c, err := vault.NewClient(&vault.Config{Address: b.Addr})
	if err != nil {
		t.Fatal(err)
	}
	s := &Signers{map[string]Backend{Vault: &VaultBackend{Client: c, TokenFile: b.TokenFile}}}
	ca := signtest.NewCA(t, "ca")
	for _, kind := range []string{"rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521"} {
		k := Key{Vault, "transit/" + kind, must(t, ca.Year(b.Key(kind, kind), kind))}
		for range 20 { // leading zeros in r and s appear only sometimes
			if err := s.Test(context.Background(), k); err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if !strings.HasPrefix(kind, "ecdsa") {
				break
			}
		}
		env, err := sign(s, k, subject)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if err := accepted(t, env, subject, ca); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	// A pinned version keeps working after the key is rotated in the key service.
	old := Key{Vault, "transit/ecdsa-p256@1", must(t, ca.Year(b.Public("ecdsa-p256", 1), "v1"))}
	latest := old
	latest.Ref = "transit/ecdsa-p256"
	b.Do("POST", "transit/keys/ecdsa-p256/rotate", nil)
	if err := s.Test(context.Background(), old); err != nil {
		t.Errorf("pinned: %v", err)
	}
	if err := s.Test(context.Background(), latest); err == nil {
		t.Error("an unpinned reference now signs with a key the certificate does not match")
	}
	if err := s.Test(context.Background(), Key{Vault, "transit/missing", old.Chain}); err == nil {
		t.Error("a missing key signed")
	}
	good := b.TokenFile
	b.SetToken("wrong")
	if err := s.Test(context.Background(), old); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("%v", err)
	}
	_ = good
}

func TestAWSKMS(t *testing.T) {
	keys := signtest.Keys(t)
	ca := signtest.NewCA(t, "ca")
	var region string
	var in struct{ KeyId, Message, MessageType, SigningAlgorithm string }
	var key crypto.Signer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&in)
		d, _ := base64.StdEncoding.DecodeString(in.Message)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if in.MessageType != "DIGEST" {
			w.WriteHeader(400)
			return
		}
		h := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[in.SigningAlgorithm[len(in.SigningAlgorithm)-3:]]
		var sig []byte
		if k, ok := key.(*rsa.PrivateKey); ok && strings.HasPrefix(in.SigningAlgorithm, "RSASSA_PSS") {
			sig, _ = rsa.SignPSS(rand.Reader, k, h, d, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else if k, ok := key.(*ecdsa.PrivateKey); ok && strings.HasPrefix(in.SigningAlgorithm, "ECDSA") {
			sig, _ = ecdsa.SignASN1(rand.Reader, k, d)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyId, "Signature": sig})
	}))
	defer srv.Close()
	s := &Signers{map[string]Backend{AWSKMS: &KMSBackend{Client: func(r string) *kms.Client {
		region = r
		return kms.New(kms.Options{Region: r, BaseEndpoint: aws.String(srv.URL), Credentials: credentials.NewStaticCredentialsProvider("a", "b", "")})
	}}}}
	const ref = "arn:aws:kms:eu-central-1:123456789012:alias/sign"
	for name, k := range keys {
		key = k
		for range 10 {
			if err := s.Test(context.Background(), Key{AWSKMS, ref, must(t, ca.Year(k.Public(), name))}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
	if region != "eu-central-1" || in.KeyId != ref {
		t.Errorf("%s %+v", region, in)
	}
}

type azureCred struct{}

func (azureCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "t", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestAzure(t *testing.T) {
	keys := signtest.Keys(t)
	ca := signtest.NewCA(t, "ca")
	var key crypto.Signer
	var path string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/t", resource="https://vault.azure.net"`)
			w.WriteHeader(401)
			return
		}
		path = r.URL.Path
		var in struct{ Alg, Value string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		d, _ := base64.RawURLEncoding.DecodeString(in.Value)
		h := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[in.Alg[2:]]
		var sig []byte
		switch k := key.(type) {
		case *rsa.PrivateKey:
			if strings.HasPrefix(in.Alg, "PS") {
				sig, _ = rsa.SignPSS(rand.Reader, k, h, d, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			}
		case *ecdsa.PrivateKey:
			if strings.HasPrefix(in.Alg, "ES") {
				rr, ss, _ := ecdsa.Sign(rand.Reader, k, d)
				n := (k.Params().BitSize + 7) / 8
				sig = make([]byte, 2*n)
				rr.FillBytes(sig[:n])
				ss.FillBytes(sig[n:])
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"kid": "x", "value": base64.RawURLEncoding.EncodeToString(sig)})
	}))
	defer srv.Close()
	s := &Signers{map[string]Backend{Azure: &AzureBackend{Credential: azureCred{}, Transport: srv.Client(), vaultURL: srv.URL}}}
	ref := "https://myvault.vault.azure.net/keys/sign/0123456789abcdef0123456789abcdef"
	for name, k := range keys {
		key = k
		if err := s.Test(context.Background(), Key{Azure, ref, must(t, ca.Year(k.Public(), name))}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if path != "/keys/sign/0123456789abcdef0123456789abcdef/sign" {
		t.Errorf("%s", path)
	}
}

func TestSocket(t *testing.T) {
	keys := signtest.Keys(t)
	ca := signtest.NewCA(t, "ca")
	t.Chdir(t.TempDir()) // a socket's path has about 100 characters at most
	const path = "s"
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var got SocketRequest
	reply := func(r SocketRequest) SocketResponse {
		a, _ := algorithm(must(t, ca.Year(keys["ecdsa-p384"].Public(), "x"))[0])
		sig, err := (&local{key: keys["ecdsa-p384"]}).SignDigest(context.Background(), "", a, r.Digest)
		if err != nil {
			return SocketResponse{Error: err.Error()}
		}
		return SocketResponse{Signature: sig}
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_ = json.NewEncoder(w).Encode(reply(got))
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	s := &Signers{map[string]Backend{PKCS11: &SocketBackend{Path: path}}}
	k := Key{PKCS11, "token/key", must(t, ca.Year(keys["ecdsa-p384"].Public(), "x"))}
	if err := s.Test(context.Background(), k); err != nil || got.Ref != "token/key" || got.Hash != "sha2-384" || got.PSS || len(got.Digest) != 48 {
		t.Errorf("%v %+v", err, got)
	}
	reply = func(SocketRequest) SocketResponse { return SocketResponse{Error: "there is no such key on the token"} }
	if err := s.Test(context.Background(), k); err == nil || !strings.Contains(err.Error(), "no such key") {
		t.Errorf("%v", err)
	}
	srv.Close()
	if err := s.Test(context.Background(), k); err == nil {
		t.Error("no sidecar")
	}
}

func TestRawECDSA(t *testing.T) {
	enc := func(r, s int64) []byte {
		b, _ := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(r), big.NewInt(s)})
		return b
	}
	if out, err := rawECDSA(enc(1, 256), 32); err != nil || len(out) != 64 || out[31] != 1 || out[62] != 1 || out[63] != 0 {
		t.Errorf("%x %v", out, err)
	}
	big1, _ := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).Lsh(big.NewInt(1), 300), big.NewInt(1)})
	for name, b := range map[string][]byte{"garbage": []byte("x"), "negative": enc(-1, 1), "zero": enc(0, 1), "trailing": append(enc(1, 1), 0), "too big": big1, "empty": nil} {
		if _, err := rawECDSA(b, 32); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
