// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	vault "github.com/hashicorp/vault/api"
)

// raw converts an ASN.1 ECDSA signature to r||s.
func rawECDSA(der []byte, size int) ([]byte, error) {
	var s struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil || len(rest) > 0 || s.R.Sign() <= 0 || s.S.Sign() <= 0 || len(s.R.Bytes()) > size || len(s.S.Bytes()) > size {
		return nil, errors.New("the key service returned a malformed signature")
	}
	out := make([]byte, 2*size)
	s.R.FillBytes(out[:size])
	s.S.FillBytes(out[size:])
	return out, nil
}

var hashNames = map[crypto.Hash]string{crypto.SHA256: "sha2-256", crypto.SHA384: "sha2-384", crypto.SHA512: "sha2-512"}

// VaultBackend signs with Vault's or OpenBao's transit engine. Give the
// builder's token `update` on <mount>/sign/<key>/* only. Create keys without
// `exportable` and `allow_plaintext_backup`.
type VaultBackend struct {
	Client    *vault.Client
	TokenFile string // read on every call, so that an agent can rotate it
}

func (b *VaultBackend) SignDigest(ctx context.Context, ref string, a Algorithm, digest []byte) ([]byte, error) {
	tok, err := os.ReadFile(b.TokenFile)
	if err != nil {
		return nil, errors.New("the Vault token cannot be read")
	}
	c, err := b.Client.Clone()
	if err != nil {
		return nil, err
	}
	c.SetToken(strings.TrimSpace(string(tok)))
	path, version, pinned := strings.Cut(ref, "@")
	i := strings.LastIndex(path, "/")
	in := map[string]any{"input": base64.StdEncoding.EncodeToString(digest), "prehashed": true}
	if pinned {
		n, err := strconv.Atoi(version)
		if err != nil {
			return nil, err
		}
		in["key_version"] = n
	}
	if a.PSS {
		in["signature_algorithm"], in["salt_length"] = "pss", "hash"
	} else {
		in["marshaling_algorithm"] = "jws"
	}
	res, err := c.Logical().WriteWithContext(ctx, path[:i]+"/sign/"+path[i+1:]+"/"+hashNames[a.Hash], in)
	if err != nil {
		var re *vault.ResponseError
		if errors.As(err, &re) {
			return nil, fmt.Errorf("Vault refused to sign (status %d): %s", re.StatusCode, strings.Join(re.Errors, "; "))
		}
		return nil, errors.New("Vault cannot be reached")
	}
	if res == nil {
		return nil, errors.New("Vault returned no signature")
	}
	s, _ := res.Data["signature"].(string)
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return nil, errors.New("Vault returned a malformed signature")
	}
	enc := base64.StdEncoding
	if !a.PSS {
		enc = base64.RawURLEncoding
	}
	out, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("Vault returned a malformed signature")
	}
	return out, nil
}

// KMSBackend signs with AWS KMS, as the builder's own identity.
type KMSBackend struct {
	// Client returns a client for a region.
	Client func(region string) *kms.Client
}

func (b *KMSBackend) SignDigest(ctx context.Context, ref string, a Algorithm, digest []byte) ([]byte, error) {
	alg := map[crypto.Hash][2]types.SigningAlgorithmSpec{
		crypto.SHA256: {types.SigningAlgorithmSpecEcdsaSha256, types.SigningAlgorithmSpecRsassaPssSha256},
		crypto.SHA384: {types.SigningAlgorithmSpecEcdsaSha384, types.SigningAlgorithmSpecRsassaPssSha384},
		crypto.SHA512: {types.SigningAlgorithmSpecEcdsaSha512, types.SigningAlgorithmSpecRsassaPssSha512},
	}[a.Hash]
	spec := alg[0]
	if a.PSS {
		spec = alg[1]
	}
	out, err := b.Client(strings.Split(ref, ":")[3]).Sign(ctx, &kms.SignInput{KeyId: aws.String(ref), Message: digest, MessageType: types.MessageTypeDigest, SigningAlgorithm: spec})
	if err != nil {
		var ae smithy.APIError
		if errors.As(err, &ae) {
			return nil, fmt.Errorf("AWS KMS refused to sign: %s", ae.ErrorCode())
		}
		return nil, errors.New("AWS KMS cannot be reached")
	}
	if a.PSS {
		return out.Signature, nil
	}
	return rawECDSA(out.Signature, a.FieldBytes)
}

// AzureBackend signs with Azure Key Vault, as the builder's workload identity.
type AzureBackend struct {
	Credential azcore.TokenCredential
	Transport  policy.Transporter
	// vaultURL overrides the host in tests.
	vaultURL string
}

func (b *AzureBackend) SignDigest(ctx context.Context, ref string, a Algorithm, digest []byte) ([]byte, error) {
	host, key, _ := strings.Cut(strings.TrimPrefix(ref, "https://"), "/keys/")
	name, version, _ := strings.Cut(key, "/")
	u := "https://" + host
	opts := &azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: b.Transport}}
	if b.vaultURL != "" {
		u, opts.DisableChallengeResourceVerification = b.vaultURL, true
	}
	c, err := azkeys.NewClient(u, b.Credential, opts)
	if err != nil {
		return nil, err
	}
	alg := map[crypto.Hash][2]azkeys.SignatureAlgorithm{
		crypto.SHA256: {azkeys.SignatureAlgorithmES256, azkeys.SignatureAlgorithmPS256},
		crypto.SHA384: {azkeys.SignatureAlgorithmES384, azkeys.SignatureAlgorithmPS384},
		crypto.SHA512: {azkeys.SignatureAlgorithmES512, azkeys.SignatureAlgorithmPS512},
	}[a.Hash]
	use := alg[0]
	if a.PSS {
		use = alg[1]
	}
	res, err := c.Sign(ctx, name, version, azkeys.SignParameters{Algorithm: &use, Value: digest}, nil)
	if err != nil {
		return nil, errors.New("Azure Key Vault refused to sign")
	}
	return res.Result, nil
}

// SocketBackend asks the PKCS#11 sidecar. Loading an HSM vendor's library needs
// cgo, which a static binary cannot do.
type SocketBackend struct{ Path string }

// SocketRequest and SocketResponse are the sidecar's protocol.
type SocketRequest struct {
	Ref    string `json:"ref"`
	Hash   string `json:"hash"` // sha2-256, sha2-384 or sha2-512
	PSS    bool   `json:"pss"`
	Digest []byte `json:"digest"`
}

type SocketResponse struct {
	Signature []byte `json:"signature,omitempty"` // ECDSA: r||s
	Error     string `json:"error,omitempty"`
}

func (b *SocketBackend) SignDigest(ctx context.Context, ref string, a Algorithm, digest []byte) ([]byte, error) {
	in, err := json.Marshal(SocketRequest{ref, hashNames[a.Hash], a.PSS, digest})
	if err != nil {
		return nil, err
	}
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", b.Path)
		}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pkcs11/sign", bytes.NewReader(in))
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("the PKCS#11 sidecar cannot be reached")
	}
	defer resp.Body.Close()
	var out SocketResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, errors.New("the PKCS#11 sidecar sent an unreadable answer")
	}
	if out.Error != "" {
		return nil, fmt.Errorf("the HSM refused to sign: %s", out.Error)
	}
	return out.Signature, nil
}
