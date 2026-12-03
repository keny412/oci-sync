// SPDX-License-Identifier: Apache-2.0

// Package trust verifies upstream signatures. It works on bytes already fetched
// and makes no network request: no TUF updates, no transparency log lookups, no
// OCSP. Everything it trusts comes from the policy.
package trust

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/notaryproject/notation-go"
	nregistry "github.com/notaryproject/notation-go/registry"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	cbundle "github.com/sigstore/cosign/v3/pkg/cosign/bundle"
	"github.com/sigstore/cosign/v3/pkg/oci"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	sigpayload "github.com/sigstore/sigstore/pkg/signature/payload"
)

// Methods of verification.
const (
	CosignKey     = "cosign_key"
	CosignKeyless = "cosign_keyless"
	Notation      = "notation"

	Required = "required"
	Audit    = "audit"
)

// Media types of signatures.
const (
	TypeNotation     = "application/vnd.cncf.notary.signature"
	TypeBundlePrefix = "application/vnd.dev.sigstore.bundle"
	typeSimple       = "application/vnd.dev.cosign.simplesigning.v1+json"
	predicateSign    = "https://sigstore.dev/cosign/sign/v1"
)

// Policy is one upstream verification rule.
type Policy struct {
	Method      string `json:"method"`
	Scope       string `json:"scope"` // RE2, matches the whole registry/repository
	Enforcement string `json:"enforcement"`
	// cosign_key
	PublicKey string `json:"publicKey,omitempty"`
	// cosign_keyless
	Identity    string `json:"identity,omitempty"` // RE2, matches the whole identity
	Issuer      string `json:"issuer,omitempty"`   // exact
	TrustedRoot string `json:"trustedRoot,omitempty"`
	// notation
	CA         string   `json:"ca,omitempty"`
	Identities []string `json:"identities,omitempty"` // x509.subject: …; empty accepts any
}

const maxField = 256 << 10

// Verifier is a checked policy.
type Verifier struct {
	Policy
	scope    *regexp.Regexp
	key      signature.Verifier
	material root.TrustedMaterial
	identity string
	cas      []*x509.Certificate
}

func whole(re string) (*regexp.Regexp, error) {
	if re == "" || len(re) > 512 {
		return nil, errors.New("a pattern has 1 to 512 characters")
	}
	if _, err := regexp.Compile(re); err != nil {
		return nil, fmt.Errorf("%q is not a valid RE2 pattern", re)
	}
	return regexp.Compile(`^(?:` + re + `)$`)
}

// Compile validates a policy.
func Compile(p Policy) (*Verifier, error) {
	v := &Verifier{Policy: p}
	var err error
	if v.scope, err = whole(p.Scope); err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	if p.Enforcement != Required && p.Enforcement != Audit {
		return nil, errors.New("the enforcement is required or audit")
	}
	if len(p.PublicKey) > maxField || len(p.TrustedRoot) > maxField || len(p.CA) > maxField {
		return nil, errors.New("a field is too long")
	}
	switch p.Method {
	case CosignKey:
		pub, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(p.PublicKey))
		if err != nil {
			return nil, errors.New("the public key is not PEM")
		}
		if v.key, err = signature.LoadVerifier(pub, crypto.SHA256); err != nil {
			return nil, errors.New("this kind of public key is not supported")
		}
	case CosignKeyless:
		if _, err := whole(p.Identity); err != nil {
			return nil, fmt.Errorf("identity: %w", err)
		}
		v.identity = `^(?:` + p.Identity + `)$`
		if !strings.HasPrefix(p.Issuer, "https://") || len(p.Issuer) > 512 {
			return nil, errors.New("the OIDC issuer must be an https URL")
		}
		if v.material, err = root.NewTrustedRootFromJSON([]byte(p.TrustedRoot)); err != nil {
			return nil, errors.New("the Sigstore trusted root is not valid JSON")
		}
		if len(v.material.FulcioCertificateAuthorities()) == 0 || len(v.material.RekorLogs()) == 0 {
			return nil, errors.New("the Sigstore trusted root has no certificate authority or no transparency log")
		}
	case Notation:
		rest := []byte(p.CA)
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if b.Type != "CERTIFICATE" || err != nil || !c.IsCA {
				return nil, errors.New("the CA must be PEM certificates of certificate authorities")
			}
			v.cas = append(v.cas, c)
		}
		if len(v.cas) == 0 || len(v.cas) > 20 {
			return nil, errors.New("one to twenty CA certificates are needed")
		}
		if _, err := v.notation(); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unknown method")
	}
	return v, nil
}

// InScope reports whether the policy applies to an image, such as
// docker.io/library/nginx.
func (v *Verifier) InScope(image string) bool { return v.scope.MatchString(image) }

// Signature is one signature as found upstream.
type Signature struct {
	// Simple is a cosign simple-signing layer.
	Payload     []byte
	Annotations map[string]string
	// Bundle is a Sigstore bundle.
	Bundle []byte
	// Envelope is a Notation signature envelope, with its media type and the
	// manifest that carries it.
	Envelope     []byte
	EnvelopeType string
	Manifest     ocispec.Descriptor
}

// ErrUnsigned means there is no signature of the policy's kind at all.
var ErrUnsigned = errors.New("there is no signature")

// Verify succeeds if one of the signatures satisfies the policy for the subject.
func (v *Verifier) Verify(ctx context.Context, subject ocispec.Descriptor, sigs []Signature) error {
	last := ErrUnsigned
	for _, s := range sigs {
		err := ErrUnsigned
		switch {
		case v.Method == Notation && s.Envelope != nil:
			err = v.verifyNotation(ctx, subject, s)
		case v.Method != Notation && s.Bundle != nil:
			err = v.verifyBundle(subject, s.Bundle)
		case v.Method != Notation && s.Payload != nil:
			err = v.verifySimple(ctx, subject, s)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrUnsigned) {
			last = errors.New("no signature satisfies the policy")
		}
	}
	return last
}

func (v *Verifier) verifySimple(ctx context.Context, subject ocispec.Descriptor, s Signature) error {
	h, err := v1.NewHash(subject.Digest.String())
	if err != nil {
		return err
	}
	var opts []static.Option
	if c := s.Annotations["dev.sigstore.cosign/certificate"]; c != "" {
		opts = append(opts, static.WithCertChain([]byte(c), []byte(s.Annotations["dev.sigstore.cosign/chain"])))
	}
	if b := s.Annotations["dev.sigstore.cosign/bundle"]; b != "" {
		var rb cbundle.RekorBundle
		if json.Unmarshal([]byte(b), &rb) != nil {
			return errors.New("the transparency log entry is not readable")
		}
		opts = append(opts, static.WithBundle(&rb))
	}
	sig, err := static.NewSignature(s.Payload, s.Annotations["dev.cosignproject.cosign/signature"], opts...)
	if err != nil {
		return err
	}
	// Offline: what cannot be proven from the signature itself is not proven.
	co := &cosign.CheckOpts{ClaimVerifier: claims, Offline: true}
	if v.Method == CosignKey {
		// Trust comes from the key alone, so no transparency log is needed.
		co.SigVerifier, co.IgnoreTlog = v.key, true
	} else {
		co.TrustedMaterial = v.material
		co.Identities = []cosign.Identity{{Issuer: v.Issuer, SubjectRegExp: v.identity}}
	}
	_, err = cosign.VerifyImageSignature(ctx, sig, h, co)
	return err
}

// claims checks what was signed. The library compares the digest only; a payload
// of another type that happens to name the image is not a signature of it.
func claims(sig oci.Signature, dig v1.Hash, ann map[string]any) error {
	if err := cosign.SimpleClaimVerifier(sig, dig, ann); err != nil {
		return err
	}
	p, err := sig.Payload()
	if err != nil {
		return err
	}
	var ss sigpayload.SimpleContainerImage
	if err := json.Unmarshal(p, &ss); err != nil {
		return err
	}
	if ss.Critical.Type != sigpayload.CosignSignatureType {
		return errors.New("the signed payload is not an image signature")
	}
	return nil
}

func (v *Verifier) verifyBundle(subject ocispec.Descriptor, raw []byte) error {
	b := &bundle.Bundle{}
	if err := b.UnmarshalJSON(raw); err != nil {
		return err
	}
	dig, err := hex.DecodeString(subject.Digest.Encoded())
	if err != nil || subject.Digest.Algorithm() != "sha256" {
		return errors.New("unsupported digest")
	}
	var material root.TrustedMaterial = v.material
	opts := []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1), verify.WithSignedCertificateTimestamps(1)}
	var who verify.PolicyOption
	if v.Method == CosignKey {
		opts = []verify.VerifierOption{verify.WithNoObserverTimestamps()}
		ver := root.NewExpiringKey(v.key, time.Time{}, time.Time{})
		material, who = root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) { return ver, nil }), verify.WithKey()
	} else {
		id, err := verify.NewShortCertificateIdentity(v.Issuer, "", "", v.identity)
		if err != nil {
			return err
		}
		who = verify.WithCertificateIdentity(id)
	}
	ver, err := verify.NewVerifier(material, opts...)
	if err != nil {
		return err
	}
	res, err := ver.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha256", dig), who))
	if err != nil {
		return err
	}
	// An attestation about the image, such as an SBOM, is not a signature of it.
	if res.Statement == nil || res.Statement.GetPredicateType() != predicateSign {
		return errors.New("the bundle is an attestation, not an image signature")
	}
	return nil
}

// --- Notation

func (v *Verifier) notation() (notation.Verifier, error) {
	ids := v.Identities
	if len(ids) == 0 {
		ids = []string{"*"}
	}
	doc := &trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "upstream", RegistryScopes: []string{"*"},
		TrustStores: []string{"ca:upstream"}, TrustedIdentities: ids,
		SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict",
			// A revocation check would connect wherever the certificate says.
			Override: map[trustpolicy.ValidationType]trustpolicy.ValidationAction{trustpolicy.TypeRevocation: trustpolicy.ActionSkip}}}}}
	n, err := verifier.New(doc, store(v.cas), nil)
	if err != nil {
		return nil, fmt.Errorf("the trusted identities are not valid: %w", err)
	}
	return n, nil
}

type store []*x509.Certificate

func (s store) GetCertificates(_ context.Context, t truststore.Type, name string) ([]*x509.Certificate, error) {
	if t != truststore.TypeCA || name != "upstream" {
		return nil, errors.New("no such trust store")
	}
	return s, nil
}

// memory is a Notation repository that holds one signature.
type memory struct {
	subject ocispec.Descriptor
	sig     Signature
}

func (m memory) Resolve(context.Context, string) (ocispec.Descriptor, error) { return m.subject, nil }
func (m memory) ListSignatures(_ context.Context, _ ocispec.Descriptor, fn func([]ocispec.Descriptor) error) error {
	return fn([]ocispec.Descriptor{m.sig.Manifest})
}
func (m memory) FetchSignatureBlob(context.Context, ocispec.Descriptor) ([]byte, ocispec.Descriptor, error) {
	return m.sig.Envelope, ocispec.Descriptor{MediaType: m.sig.EnvelopeType, Size: int64(len(m.sig.Envelope))}, nil
}
func (m memory) PushSignature(context.Context, string, []byte, ocispec.Descriptor, map[string]string) (ocispec.Descriptor, ocispec.Descriptor, error) {
	return ocispec.Descriptor{}, ocispec.Descriptor{}, errors.New("read-only")
}

var _ nregistry.Repository = memory{}

func (v *Verifier) verifyNotation(ctx context.Context, subject ocispec.Descriptor, s Signature) error {
	n, err := v.notation()
	if err != nil {
		return err
	}
	_, _, err = notation.Verify(ctx, n, memory{subject, s}, notation.VerifyOptions{
		ArtifactReference: "upstream.invalid/image@" + subject.Digest.String(), MaxSignatureAttempts: 1})
	return err
}

// FromManifest extracts what a signature manifest carries. Unknown kinds give
// nothing.
func FromManifest(raw []byte, desc ocispec.Descriptor, blob func(ocispec.Descriptor) ([]byte, error)) ([]Signature, error) {
	var m struct {
		ArtifactType string               `json:"artifactType"`
		Config       ocispec.Descriptor   `json:"config"`
		Layers       []ocispec.Descriptor `json:"layers"`
		Subject      *ocispec.Descriptor  `json:"subject"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("a signature manifest is not readable")
	}
	kind := m.ArtifactType
	if kind == "" {
		kind = m.Config.MediaType
	}
	var out []Signature
	for _, l := range m.Layers[:min(len(m.Layers), maxLayers)] {
		switch {
		case l.MediaType == typeSimple, strings.HasPrefix(l.MediaType, TypeBundlePrefix), kind == TypeNotation:
		default:
			continue
		}
		b, err := blob(l)
		if err != nil {
			return nil, err
		}
		switch {
		case l.MediaType == typeSimple:
			out = append(out, Signature{Payload: b, Annotations: l.Annotations})
		case strings.HasPrefix(l.MediaType, TypeBundlePrefix):
			out = append(out, Signature{Bundle: b})
		default:
			out = append(out, Signature{Envelope: b, EnvelopeType: l.MediaType, Manifest: desc})
		}
	}
	return out, nil
}

const maxLayers = 20
