// SPDX-License-Identifier: Apache-2.0

// Package target writes to the internal registry, the only place images are
// stored. It never deletes anything there.
package target

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/notaryproject/notation-go"
	nregistry "github.com/notaryproject/notation-go/registry"
	"github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/errcode"
)

// Registry is the internal registry.
type Registry struct {
	Host, User, Password string
	Client               *http.Client
}

// Repo is one repository in it.
type Repo struct {
	r    *remote.Repository
	Name string // host/path
}

func (r *Registry) Repo(path string) (*Repo, error) {
	repo, err := remote.NewRepository(r.Host + "/" + path)
	if err != nil {
		return nil, err
	}
	c := &auth.Client{Client: r.Client, Cache: auth.NewCache()}
	c.SetUserAgent("oci-sync")
	if r.User != "" {
		c.Credential = auth.StaticCredential(repo.Reference.Registry, auth.Credential{Username: r.User, Password: r.Password})
	}
	repo.Client = c
	// The registry must support the Referrers API. Signatures in a fallback tag
	// are lost when two writers race.
	if err := repo.SetReferrersCapability(true); err != nil {
		return nil, err
	}
	return &Repo{repo, r.Host + "/" + path}, nil
}

// Digest is what a tag or digest resolves to; empty if it does not exist.
func (r *Repo) Digest(ctx context.Context, reference string) (string, error) {
	d, err := r.r.Manifests().Resolve(ctx, reference)
	if errors.Is(err, errdef.ErrNotFound) {
		return "", nil
	}
	return d.Digest.String(), explain(err)
}

// Open reads a blob to push.
type Open func() (io.ReadCloser, error)

// Blob uploads a blob, unless it is there already.
func (r *Repo) Blob(ctx context.Context, d ocispec.Descriptor, open Open) error {
	blobs := r.r.Blobs()
	if ok, err := blobs.Exists(ctx, d); err != nil || ok {
		return explain(err)
	}
	f, err := open()
	if err != nil {
		return err
	}
	defer f.Close()
	if err := blobs.Push(ctx, d, f); err != nil && !errors.Is(err, errdef.ErrAlreadyExists) {
		return explain(err)
	}
	return nil
}

// Manifest uploads a manifest by digest, byte for byte.
func (r *Repo) Manifest(ctx context.Context, mediaType string, raw []byte) (ocispec.Descriptor, error) {
	d := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
	if have, err := r.Digest(ctx, d.Digest.String()); err != nil || have == d.Digest.String() {
		return d, err
	}
	err := r.r.Manifests().Push(ctx, d, bytes.NewReader(raw))
	if errors.Is(err, errdef.ErrAlreadyExists) {
		err = nil
	}
	if refusedType(err) && strings.Contains(mediaType, "docker") {
		err = ErrDocker
	}
	return d, explain(err)
}

// ErrDocker means the registry is not set up to store Docker-format manifests.
// Converting one would change its digest, and with it every upstream signature.
var ErrDocker = errors.New("the internal registry refuses Docker-format manifests (with Zot, enable docker2s2 under http.compat)")

func refusedType(err error) bool {
	var r *errcode.ErrorResponse
	return errors.As(err, &r) && r.StatusCode == http.StatusUnsupportedMediaType
}

// explain keeps what helps from the registry's answer, without addresses.
func explain(err error) error {
	var r *errcode.ErrorResponse
	if !errors.As(err, &r) {
		return err
	}
	code := ""
	if len(r.Errors) > 0 && plainCode.MatchString(r.Errors[0].Code) {
		code = " " + r.Errors[0].Code
	}
	return fmt.Errorf("the internal registry answered %d%s", r.StatusCode, code)
}

var plainCode = regexp.MustCompile(`^[A-Z_]{1,40}$`)

// Tag points a tag at a manifest, and checks that it does.
func (r *Repo) Tag(ctx context.Context, d ocispec.Descriptor, raw []byte, tag string) error {
	if err := r.r.PushReference(ctx, d, bytes.NewReader(raw), tag); err != nil {
		return explain(err)
	}
	have, err := r.Digest(ctx, tag)
	if err == nil && have != d.Digest.String() {
		err = errors.New("the internal registry did not move the tag")
	}
	return err
}

var empty = []byte("{}")

// Attach stores a document as a referrer. The same document gives the same
// manifest, so attaching it again changes nothing.
func (r *Repo) Attach(ctx context.Context, subject ocispec.Descriptor, artifactType string, data []byte, annotations map[string]string) (ocispec.Descriptor, error) {
	config := ocispec.Descriptor{MediaType: ocispec.MediaTypeEmptyJSON, Digest: digest.FromBytes(empty), Size: int64(len(empty))}
	layer := ocispec.Descriptor{MediaType: artifactType, Digest: digest.FromBytes(data), Size: int64(len(data))}
	for _, b := range []struct {
		d   ocispec.Descriptor
		raw []byte
	}{{config, empty}, {layer, data}} {
		if err := r.Blob(ctx, b.d, func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b.raw)), nil }); err != nil {
			return ocispec.Descriptor{}, err
		}
	}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, ArtifactType: artifactType, Config: config, Layers: []ocispec.Descriptor{layer},
		Subject: &ocispec.Descriptor{MediaType: subject.MediaType, Digest: subject.Digest, Size: subject.Size}, Annotations: maps.Clone(annotations)}
	m.SchemaVersion = 2
	raw, err := json.Marshal(m)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	return r.Manifest(ctx, m.MediaType, raw)
}

const (
	typeNotation = "application/vnd.cncf.notary.signature"
	envelope     = "application/jose+json"
)

// Sign adds a Notation signature to a manifest that is already in the registry,
// then reads it back and verifies it as a cluster would. It returns the digest
// of the signature's manifest.
func (r *Repo) Sign(ctx context.Context, subject ocispec.Descriptor, s notation.Signer, chain []*x509.Certificate) (string, error) {
	repo := &recording{Repository: nregistry.NewRepository(r.r)}
	ref := r.Name + "@" + subject.Digest.String()
	if _, err := notation.Sign(ctx, s, repo, notation.SignOptions{SignerSignOptions: notation.SignerSignOptions{SignatureMediaType: envelope, SigningAgent: "oci-sync"}, ArtifactReference: ref}); err != nil {
		return "", explain(err)
	}
	if err := r.Verify(ctx, subject.Digest.String(), repo.pushed, chain); err != nil {
		return "", fmt.Errorf("the signature cannot be verified in the internal registry: %w", err)
	}
	return repo.pushed, nil
}

// recording remembers which signature manifest was pushed.
type recording struct {
	nregistry.Repository
	pushed string
}

func (r *recording) PushSignature(ctx context.Context, mediaType string, blob []byte, subject ocispec.Descriptor, ann map[string]string) (ocispec.Descriptor, ocispec.Descriptor, error) {
	b, m, err := r.Repository.PushSignature(ctx, mediaType, blob, subject, ann)
	r.pushed = m.Digest.String()
	return b, m, err
}

// only narrows a repository to one signature.
type only struct {
	nregistry.Repository
	digest string
}

func (o only) ListSignatures(ctx context.Context, d ocispec.Descriptor, fn func([]ocispec.Descriptor) error) error {
	return o.Repository.ListSignatures(ctx, d, func(list []ocispec.Descriptor) error {
		return fn(slices.DeleteFunc(slices.Clone(list), func(m ocispec.Descriptor) bool { return m.Digest.String() != o.digest }))
	})
}

// Verify proves that one signature can be found through the Referrers API and
// satisfies a trust policy with the chain's root and this exact signer.
func (r *Repo) Verify(ctx context.Context, dig, sig string, chain []*x509.Certificate) error {
	return r.verify(ctx, dig, sig, chain, nil)
}

// VerifyOld is Verify for a certificate that may have expired since it signed.
func (r *Repo) VerifyOld(ctx context.Context, dig, sig string, chain []*x509.Certificate) error {
	return r.verify(ctx, dig, sig, chain, map[trustpolicy.ValidationType]trustpolicy.ValidationAction{
		trustpolicy.TypeAuthenticTimestamp: trustpolicy.ActionLog, trustpolicy.TypeExpiry: trustpolicy.ActionLog})
}

func (r *Repo) verify(ctx context.Context, dig, sig string, chain []*x509.Certificate, relax map[trustpolicy.ValidationType]trustpolicy.ValidationAction) error {
	over := map[trustpolicy.ValidationType]trustpolicy.ValidationAction{trustpolicy.TypeRevocation: trustpolicy.ActionSkip}
	maps.Copy(over, relax)
	v, err := verifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{Name: "internal", RegistryScopes: []string{"*"},
		TrustStores: []string{"ca:internal"}, TrustedIdentities: []string{"*"}, SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: "strict",
			Override: over}}}}, roots{chain[len(chain)-1]}, nil)
	if err != nil {
		return err
	}
	_, out, err := notation.Verify(ctx, v, only{nregistry.NewRepository(r.r), sig}, notation.VerifyOptions{ArtifactReference: r.Name + "@" + dig, MaxSignatureAttempts: 10})
	if err != nil {
		return err
	}
	if len(out) != 1 || !out[0].EnvelopeContent.SignerInfo.CertificateChain[0].Equal(chain[0]) {
		return errors.New("another certificate signed it")
	}
	return nil
}

type roots []*x509.Certificate

func (s roots) GetCertificates(_ context.Context, t truststore.Type, name string) ([]*x509.Certificate, error) {
	if t != truststore.TypeCA || name != "internal" {
		return nil, errors.New("no such trust store")
	}
	return s, nil
}
