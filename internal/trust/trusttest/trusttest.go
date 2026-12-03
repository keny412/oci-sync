// SPDX-License-Identifier: Apache-2.0

// Package trusttest is a small Sigstore: a certificate authority that embeds
// proofs of certificate transparency, and a transparency log.
package trusttest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	SimpleType    = "cosign container image signature"
	SignPredicate = "https://sigstore.dev/cosign/sign/v1"
	BundleType    = "application/vnd.dev.sigstore.bundle.v0.3+json"
	SimpleLayer   = "application/vnd.dev.cosign.simplesigning.v1+json"
)

type Sigstore struct {
	TrustedRoot string
	NoSCT       bool // issue certificates that were never logged
	t           testing.TB
	log         *ca.VirtualSigstore
	root        *x509.Certificate
	key, ct     *ecdsa.PrivateKey
}

func key(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func New(t testing.TB) *Sigstore {
	t.Helper()
	v, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	s := &Sigstore{t: t, log: v, key: key(t), ct: key(t)}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "fulcio"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, s.key.Public(), s.key)
	if err != nil {
		t.Fatal(err)
	}
	s.root, _ = x509.ParseCertificate(der)
	from, until := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	id := s.ctID()
	logs := v.RekorLogs()
	for n, l := range logs { // the virtual log keeps its ID as hex text
		l.ID, _ = hex.DecodeString(n)
	}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01,
		[]root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: s.root, ValidityPeriodStart: from, ValidityPeriodEnd: until, URI: "https://fulcio.test"}},
		map[string]*root.TransparencyLog{hex.EncodeToString(id): {BaseURL: "https://ct.test", ID: id, ValidityPeriodStart: from, ValidityPeriodEnd: until, HashFunc: crypto.SHA256, PublicKey: s.ct.Public(), SignatureHashFunc: crypto.SHA256}},
		nil, logs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	s.TrustedRoot = string(raw)
	return s
}

func (s *Sigstore) ctID() []byte {
	der, _ := x509.MarshalPKIXPublicKey(s.ct.Public())
	h := sha256.Sum256(der)
	return h[:]
}

// leaf issues a certificate for an identity, logged in the CT log.
func (s *Sigstore) leaf(who, issuer string) (*x509.Certificate, *ecdsa.PrivateKey) {
	s.t.Helper()
	k := key(s.t)
	u, err := url.Parse(who)
	if err != nil {
		s.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute), URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, Value: []byte(issuer)}}}
	issue := func() *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, s.root, k.Public(), s.key)
		if err != nil {
			s.t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	pre := issue()
	if s.NoSCT {
		return pre, k
	}
	// RFC 6962, section 3.2: what the log signs is the certificate without the proof.
	ts := binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixMilli()))
	ih := sha256.Sum256(s.root.RawSubjectPublicKeyInfo)
	tbs := pre.RawTBSCertificate
	msg := append([]byte{0, 0}, ts...)
	msg = append(msg, 0, 1)
	msg = append(msg, ih[:]...)
	msg = append(msg, byte(len(tbs)>>16), byte(len(tbs)>>8), byte(len(tbs)))
	msg = append(append(msg, tbs...), 0, 0)
	h := sha256.Sum256(msg)
	sig, _ := ecdsa.SignASN1(rand.Reader, s.ct, h[:])
	sct := append([]byte{0}, s.ctID()...)
	sct = append(append(sct, ts...), 0, 0, 4, 3)
	sct = append(binary.BigEndian.AppendUint16(sct, uint16(len(sig))), sig...)
	list := append(binary.BigEndian.AppendUint16(nil, uint16(len(sct))), sct...)
	list = append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
	val, _ := asn1.Marshal(list)
	tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: val})
	return issue(), k
}

func (s *Sigstore) promise(body []byte, at, index int64, logID []byte) []byte {
	set, err := s.log.RekorSignPayload(tlog.RekorPayload{Body: base64.StdEncoding.EncodeToString(body), IntegratedTime: at, LogIndex: index, LogID: hex.EncodeToString(logID)})
	if err != nil {
		s.t.Fatal(err)
	}
	return set
}

type signer struct {
	k *ecdsa.PrivateKey
}

func (s signer) Sign(_ context.Context, data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return ecdsa.SignASN1(rand.Reader, s.k, h[:])
}
func (s signer) KeyID() (string, error) { return "", nil }

// Bundle signs an in-toto statement, the way cosign v3 does.
func (s *Sigstore) Bundle(who, issuer string, statement []byte) []byte {
	s.t.Helper()
	c, k := s.leaf(who, issuer)
	es, err := dsse.NewEnvelopeSigner(signer{k})
	if err != nil {
		s.t.Fatal(err)
	}
	env, err := es.SignPayload(context.Background(), "application/vnd.in-toto+json", statement)
	if err != nil {
		s.t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	e, err := s.log.GenerateTlogEntry(c, env, sig, time.Now().Unix(), true)
	if err != nil {
		s.t.Fatal(err)
	}
	l := e.TransparencyLogEntry()
	l.KindVersion = &protorekor.KindVersion{Kind: "dsse", Version: "0.0.1"}
	l.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: s.promise(l.CanonicalizedBody, l.IntegratedTime, l.LogIndex, l.LogId.KeyId)}
	raw, err := protojson.Marshal(&protobundle.Bundle{MediaType: BundleType,
		VerificationMaterial: &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: c.Raw}}, TlogEntries: []*protorekor.TransparencyLogEntry{l}},
		Content:              &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{Payload: statement, PayloadType: env.PayloadType, Signatures: []*protodsse.Signature{{Sig: sig}}}}})
	if err != nil {
		s.t.Fatal(err)
	}
	return raw
}

// Simple signs a payload the way cosign did before bundles, and returns the
// layer's annotations.
func (s *Sigstore) Simple(who, issuer string, payload []byte) map[string]string {
	s.t.Helper()
	c, k := s.leaf(who, issuer)
	h := sha256.Sum256(payload)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	body, _ := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
		"data":      map[string]any{"hash": map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(h[:])}},
		"signature": map[string]any{"content": sig, "publicKey": map[string]any{"content": cert}}}})
	var id []byte
	for n := range s.log.RekorLogs() {
		id, _ = hex.DecodeString(n)
	}
	at := time.Now().Unix()
	bundle, _ := json.Marshal(map[string]any{"SignedEntryTimestamp": s.promise(body, at, 7, id), "Payload": map[string]any{
		"body": base64.StdEncoding.EncodeToString(body), "integratedTime": at, "logIndex": 7, "logID": hex.EncodeToString(id)}})
	return map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig), "dev.sigstore.cosign/certificate": string(cert), "dev.sigstore.cosign/bundle": string(bundle)}
}

// Payload is a simple-signing payload for a digest such as sha256:….
func Payload(digest, kind string) []byte {
	b, _ := json.Marshal(map[string]any{"critical": map[string]any{"identity": map[string]string{"docker-reference": "x"}, "image": map[string]string{"docker-manifest-digest": digest}, "type": kind}, "optional": nil})
	return b
}

// Statement is an in-toto statement about a digest.
func Statement(digest, predicate string) []byte {
	b, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate, "predicate": map[string]any{},
		"subject": []map[string]any{{"name": "x", "digest": map[string]string{"sha256": digest[len("sha256:"):]}}}})
	return b
}

// Key makes a cosign key and returns its public half as PEM.
func Key(t testing.TB) (*ecdsa.PrivateKey, string) {
	k := key(t)
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// KeyAnnotations signs a payload with a cosign key.
func KeyAnnotations(k crypto.Signer, payload []byte) map[string]string {
	h := sha256.Sum256(payload)
	sig, err := k.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		panic(fmt.Sprint(err))
	}
	return map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)}
}

// KeyBundle signs an in-toto statement with a cosign key, the way cosign v3 does.
func KeyBundle(t testing.TB, k *ecdsa.PrivateKey, statement []byte) []byte {
	es, err := dsse.NewEnvelopeSigner(signer{k})
	if err != nil {
		t.Fatal(err)
	}
	env, err := es.SignPayload(context.Background(), "application/vnd.in-toto+json", statement)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	raw, err := protojson.Marshal(&protobundle.Bundle{MediaType: BundleType,
		VerificationMaterial: &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: "key"}}},
		Content:              &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{Payload: statement, PayloadType: env.PayloadType, Signatures: []*protodsse.Signature{{Sig: sig}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
