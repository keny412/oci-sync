// SPDX-License-Identifier: Apache-2.0

// Package signing signs with Notation. The private key never leaves its key
// service: only digests are sent there. Only the builder signs.
package signing

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"

	corex509 "github.com/notaryproject/notation-core-go/x509"
	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/signer"
	"github.com/notaryproject/notation-plugin-framework-go/plugin"
)

// Sources of keys.
const (
	Vault  = "vault"
	PKCS11 = "pkcs11"
	AWSKMS = "awskms"
	Azure  = "azurekv"
)

// Algorithm is what a key service is asked to do with a digest.
type Algorithm struct {
	Hash crypto.Hash
	PSS  bool // RSASSA-PSS with a salt as long as the hash; otherwise ECDSA
	// FieldBytes is the size of r and s. ECDSA only.
	FieldBytes int

	spec plugin.KeySpec
	name plugin.SignatureAlgorithm
}

// Backend signs a digest with a key it names. ECDSA signatures are r||s.
type Backend interface {
	SignDigest(ctx context.Context, ref string, a Algorithm, digest []byte) ([]byte, error)
}

var refs = map[string]*regexp.Regexp{
	Vault:  regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}(?:/[A-Za-z0-9_-]{1,64}){0,3}/[A-Za-z0-9_.-]{1,128}(?:@[1-9][0-9]{0,5})?$`),
	PKCS11: regexp.MustCompile(`^[A-Za-z0-9 _.-]{1,32}/[A-Za-z0-9 _.-]{1,128}$`),
	AWSKMS: regexp.MustCompile(`^arn:aws(?:-[a-z]+)*:kms:[a-z0-9-]{1,32}:[0-9]{12}:(?:key|alias)/[A-Za-z0-9/_-]{1,256}$`),
	// The host is fixed to Azure's own domains: tokens are sent there.
	Azure: regexp.MustCompile(`^https://[a-zA-Z0-9-]{3,24}\.(?:vault\.azure\.net|managedhsm\.azure\.net|vault\.azure\.cn|vault\.usgovcloudapi\.net)/keys/[A-Za-z0-9-]{1,127}/[a-f0-9]{32}$`),
}

var examples = map[string]string{Vault: "transit/my-key@1", PKCS11: "token label/key label", AWSKMS: "arn:aws:kms:eu-west-1:123456789012:key/…", Azure: "https://name.vault.azure.net/keys/name/version"}

// CheckRef validates a key reference for its source.
func CheckRef(source, ref string) error {
	re, ok := refs[source]
	if !ok {
		return errors.New("unknown key source")
	}
	if !re.MatchString(ref) {
		return fmt.Errorf("the key reference must look like %q", examples[source])
	}
	if strings.Contains(ref, "..") {
		return errors.New("the key reference is not valid")
	}
	return nil
}

// Key is a signing key as configured.
type Key struct {
	Source, Ref string
	Chain       []*x509.Certificate // leaf first
}

const maxChain = 64 << 10

// ParseChain reads a PEM chain, leaf first, and checks that it can sign for
// Notation at the given time.
func ParseChain(text string, at time.Time) ([]*x509.Certificate, error) {
	if len(text) > maxChain {
		return nil, errors.New("the certificate chain is too large")
	}
	chain, err := certificates(text)
	if err != nil {
		return nil, err
	}
	if err := corex509.ValidateCodeSigningCertChain(chain, &at); err != nil {
		return nil, fmt.Errorf("the certificate chain cannot sign: %w", err)
	}
	if _, err := algorithm(chain[0]); err != nil {
		return nil, err
	}
	return chain, nil
}

// ParseStored reads a chain that was valid when it was stored. It may have
// expired since: it is used to recognize old signatures, not to make new ones.
func ParseStored(text string) ([]*x509.Certificate, error) { return certificates(text) }

func certificates(text string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(strings.TrimSpace(text))
	for len(rest) > 0 {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return nil, errors.New("the certificate chain is not PEM")
		}
		// A private key pasted here by mistake must not be stored.
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the certificate chain holds a %s; only certificates belong here", strings.ToLower(b.Type))
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("a certificate is not readable")
		}
		out = append(out, c)
		rest = []byte(strings.TrimSpace(string(rest)))
	}
	if len(out) == 0 {
		return nil, errors.New("the certificate chain is empty")
	}
	if len(out) > 10 {
		return nil, errors.New("the certificate chain is too long")
	}
	return out, nil
}

// Validity is when every certificate of a chain is valid.
func Validity(chain []*x509.Certificate) (from, until time.Time) {
	for i, c := range chain {
		if i == 0 || c.NotBefore.After(from) {
			from = c.NotBefore
		}
		if i == 0 || c.NotAfter.Before(until) {
			until = c.NotAfter
		}
	}
	return from, until
}

// Thumbprint identifies a certificate.
func Thumbprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

func algorithm(leaf *x509.Certificate) (Algorithm, error) {
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		switch k.Size() * 8 {
		case 2048:
			return Algorithm{crypto.SHA256, true, 0, plugin.KeySpecRSA2048, plugin.SignatureAlgorithmRSASSA_PSS_SHA256}, nil
		case 3072:
			return Algorithm{crypto.SHA384, true, 0, plugin.KeySpecRSA3072, plugin.SignatureAlgorithmRSASSA_PSS_SHA384}, nil
		case 4096:
			return Algorithm{crypto.SHA512, true, 0, plugin.KeySpecRSA4096, plugin.SignatureAlgorithmRSASSA_PSS_SHA512}, nil
		}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return Algorithm{crypto.SHA256, false, 32, plugin.KeySpecEC256, plugin.SignatureAlgorithmECDSA_SHA256}, nil
		case elliptic.P384():
			return Algorithm{crypto.SHA384, false, 48, plugin.KeySpecEC384, plugin.SignatureAlgorithmECDSA_SHA384}, nil
		case elliptic.P521():
			return Algorithm{crypto.SHA512, false, 66, plugin.KeySpecEC521, plugin.SignatureAlgorithmECDSA_SHA512}, nil
		}
	}
	return Algorithm{}, errors.New("the key must be RSA 2048, 3072 or 4096, or ECDSA P-256, P-384 or P-521")
}

// verify checks a raw signature against the certificate that is supposed to
// match the key.
func verify(leaf *x509.Certificate, a Algorithm, digest, sig []byte) error {
	bad := errors.New("the signature does not match the certificate: the key and the certificate do not belong together")
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPSS(k, a.Hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return bad
		}
	case *ecdsa.PublicKey:
		if len(sig) != 2*a.FieldBytes || !ecdsa.Verify(k, digest, new(big.Int).SetBytes(sig[:a.FieldBytes]), new(big.Int).SetBytes(sig[a.FieldBytes:])) {
			return bad
		}
	default:
		return bad
	}
	return nil
}

// Signers signs with every configured source.
type Signers struct {
	Backends map[string]Backend
}

// raw signs a payload and proves that the certificate verifies it.
func (s *Signers) raw(ctx context.Context, k Key, payload []byte) ([]byte, Algorithm, error) {
	a, err := algorithm(k.Chain[0])
	if err != nil {
		return nil, a, err
	}
	b := s.Backends[k.Source]
	if b == nil {
		return nil, a, fmt.Errorf("the builder is not configured for %s keys", k.Source)
	}
	h := a.Hash.New()
	h.Write(payload)
	digest := h.Sum(nil)
	sig, err := b.SignDigest(ctx, k.Ref, a, digest)
	if err != nil {
		return nil, a, err
	}
	return sig, a, verify(k.Chain[0], a, digest, sig)
}

// Test signs something worthless, to prove that the key works and matches its
// certificate.
func (s *Signers) Test(ctx context.Context, k Key) error {
	_, _, err := s.raw(ctx, k, []byte("OCI Sync signing test, not an artifact"))
	return err
}

// Signer is a Notation signer for a key.
func (s *Signers) Signer(k Key) (notation.Signer, error) {
	return signer.NewFromPlugin(&inProcess{s, k}, k.Ref, nil)
}

// inProcess is a Notation signing plugin that is not a separate program.
type inProcess struct {
	s *Signers
	k Key
}

func (p *inProcess) GetMetadata(context.Context, *plugin.GetMetadataRequest) (*plugin.GetMetadataResponse, error) {
	return &plugin.GetMetadataResponse{Name: "oci-sync", Description: "OCI Sync signer", Version: "1.0.0", URL: "https://oci-sync.invalid",
		SupportedContractVersions: []string{plugin.ContractVersion}, Capabilities: []plugin.Capability{plugin.CapabilitySignatureGenerator}}, nil
}

func (p *inProcess) DescribeKey(_ context.Context, r *plugin.DescribeKeyRequest) (*plugin.DescribeKeyResponse, error) {
	a, err := algorithm(p.k.Chain[0])
	return &plugin.DescribeKeyResponse{KeyID: r.KeyID, KeySpec: a.spec}, err
}

func (p *inProcess) GenerateSignature(ctx context.Context, r *plugin.GenerateSignatureRequest) (*plugin.GenerateSignatureResponse, error) {
	sig, a, err := p.s.raw(ctx, p.k, r.Payload)
	if err != nil {
		return nil, err
	}
	out := &plugin.GenerateSignatureResponse{KeyID: r.KeyID, Signature: sig, SigningAlgorithm: a.name}
	for _, c := range p.k.Chain {
		out.CertificateChain = append(out.CertificateChain, c.Raw)
	}
	return out, nil
}

func (p *inProcess) GenerateEnvelope(context.Context, *plugin.GenerateEnvelopeRequest) (*plugin.GenerateEnvelopeResponse, error) {
	return nil, errors.New("not supported")
}
