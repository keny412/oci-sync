// SPDX-License-Identifier: Apache-2.0

// Package secrets encrypts registry credentials. The API process holds only an
// Encrypter; only the builder can decrypt.
package secrets

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	vault "github.com/hashicorp/vault/api"
)

// MaxSize is the largest secret accepted. AWS KMS encrypts at most 4096 bytes.
const MaxSize = 4000

// id binds a ciphertext to its row, so rows cannot be swapped in the database.
type Encrypter interface {
	Encrypt(ctx context.Context, id string, plaintext []byte) ([]byte, error)
}

type Decrypter interface {
	Decrypt(ctx context.Context, id string, ciphertext []byte) ([]byte, error)
}

const label = "oci-sync/secret/v1/"

// --- HPKE: a public key for the API, a private key for the builder.

var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
)

type hpkePublic struct{ key hpke.PublicKey }
type hpkePrivate struct{ key hpke.PrivateKey }

// GenerateHPKE returns a new base64 key pair.
func GenerateHPKE() (public, private string, err error) {
	k, err := kem.GenerateKey()
	if err != nil {
		return "", "", err
	}
	raw, err := k.Bytes()
	if err != nil {
		return "", "", err
	}
	b := base64.StdEncoding
	return b.EncodeToString(k.PublicKey().Bytes()), b.EncodeToString(raw), nil
}

func NewHPKEEncrypter(public string) (Encrypter, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(public))
	if err != nil {
		return nil, errors.New("the HPKE public key is not valid base64")
	}
	k, err := kem.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("HPKE public key: %w", err)
	}
	return hpkePublic{k}, nil
}

func NewHPKEDecrypter(private string) (Decrypter, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(private))
	if err != nil {
		return nil, errors.New("the HPKE private key is not valid base64")
	}
	k, err := kem.NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("the HPKE private key is malformed")
	}
	return hpkePrivate{k}, nil
}

func (h hpkePublic) Encrypt(_ context.Context, id string, pt []byte) ([]byte, error) {
	return hpke.Seal(h.key, kdf, aead, []byte(label+id), pt)
}

func (h hpkePrivate) Decrypt(_ context.Context, id string, ct []byte) ([]byte, error) {
	return hpke.Open(h.key, kdf, aead, []byte(label+id), ct)
}

// --- Vault transit. Give the API's token `update` on encrypt only, the
// builder's on decrypt only. The token file is read on every call, so a Vault
// Agent can rotate it.

type VaultTransit struct {
	client     *vault.Client
	mount, key string
	tokenFile  string
}

func NewVaultTransit(addr, caFile, mount, key, tokenFile string) (*VaultTransit, error) {
	cfg := vault.DefaultConfig()
	if cfg.Error != nil {
		return nil, cfg.Error
	}
	cfg.Address = addr
	if caFile != "" {
		if err := cfg.ConfigureTLS(&vault.TLSConfig{CACert: caFile}); err != nil {
			return nil, err
		}
	}
	c, err := vault.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &VaultTransit{client: c, mount: mount, key: key, tokenFile: tokenFile}, nil
}

func (v *VaultTransit) call(ctx context.Context, op, id string, data map[string]any, field string) (string, error) {
	tok, err := os.ReadFile(v.tokenFile)
	if err != nil {
		return "", fmt.Errorf("vault token: %w", err)
	}
	c, err := v.client.Clone()
	if err != nil {
		return "", err
	}
	c.SetToken(strings.TrimSpace(string(tok)))
	data["associated_data"] = base64.StdEncoding.EncodeToString([]byte(label + id))
	res, err := c.Logical().WriteWithContext(ctx, v.mount+"/"+op+"/"+v.key, data)
	if err != nil {
		return "", fmt.Errorf("vault %s: %w", op, err)
	}
	if res == nil {
		return "", fmt.Errorf("vault %s: empty response", op)
	}
	s, ok := res.Data[field].(string)
	if !ok {
		return "", fmt.Errorf("vault %s: no %s in the response", op, field)
	}
	return s, nil
}

func (v *VaultTransit) Encrypt(ctx context.Context, id string, pt []byte) ([]byte, error) {
	s, err := v.call(ctx, "encrypt", id, map[string]any{"plaintext": base64.StdEncoding.EncodeToString(pt)}, "ciphertext")
	return []byte(s), err
}

func (v *VaultTransit) Decrypt(ctx context.Context, id string, ct []byte) ([]byte, error) {
	s, err := v.call(ctx, "decrypt", id, map[string]any{"ciphertext": string(ct)}, "plaintext")
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(s)
}

// --- AWS KMS. IAM decides which process may kms:Encrypt or kms:Decrypt.

type AWSKMS struct {
	Client *kms.Client
	KeyID  string
}

func (k AWSKMS) context(id string) map[string]string { return map[string]string{"oci-sync-secret": id} }

func (k AWSKMS) Encrypt(ctx context.Context, id string, pt []byte) ([]byte, error) {
	out, err := k.Client.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(k.KeyID), Plaintext: pt, EncryptionContext: k.context(id)})
	if err != nil {
		return nil, err
	}
	return out.CiphertextBlob, nil
}

func (k AWSKMS) Decrypt(ctx context.Context, id string, ct []byte) ([]byte, error) {
	out, err := k.Client.Decrypt(ctx, &kms.DecryptInput{KeyId: aws.String(k.KeyID), CiphertextBlob: ct, EncryptionContext: k.context(id)})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
