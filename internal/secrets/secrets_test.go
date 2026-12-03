// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHPKE(t *testing.T) {
	pub, priv, err := GenerateHPKE()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := NewHPKEEncrypter(pub + "\n")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := NewHPKEDecrypter(priv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	secret := []byte(strings.Repeat("s", MaxSize))
	ct, err := enc.Encrypt(ctx, "row-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := dec.Decrypt(ctx, "row-1", ct); err != nil || string(got) != string(secret) {
		t.Errorf("round trip: %v", err)
	}
	if _, err := dec.Decrypt(ctx, "row-2", ct); err == nil {
		t.Error("a ciphertext moved to another row was accepted")
	}
	ct[len(ct)-1] ^= 1
	if _, err := dec.Decrypt(ctx, "row-1", ct); err == nil {
		t.Error("a modified ciphertext was accepted")
	}
	_, otherPriv, _ := GenerateHPKE()
	other, _ := NewHPKEDecrypter(otherPriv)
	ct[len(ct)-1] ^= 1
	if _, err := other.Decrypt(ctx, "row-1", ct); err == nil {
		t.Error("another key decrypted it")
	}
	if _, err := NewHPKEDecrypter(pub); err == nil {
		t.Error("a public key was accepted as a private key")
	}
}

// The fake enforces what matters: path, token and associated data.
func TestVaultTransit(t *testing.T) {
	var aad, plain string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		out := map[string]string{}
		switch {
		case r.Header.Get("X-Vault-Token") != "tok-2":
			w.WriteHeader(403)
			return
		case strings.HasSuffix(r.URL.Path, "/v1/transit/encrypt/ocisync"):
			aad, plain = in["associated_data"], in["plaintext"]
			out["ciphertext"] = "vault:v1:abc"
		case strings.HasSuffix(r.URL.Path, "/v1/transit/decrypt/ocisync") && in["associated_data"] == aad && in["ciphertext"] == "vault:v1:abc":
			out["plaintext"] = plain
		default:
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	write := func(s string) {
		if err := os.WriteFile(tok, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("tok-1")
	v, err := NewVaultTransit(srv.URL, "", "transit", "ocisync", tok)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := v.Encrypt(ctx, "row-1", []byte("s")); err == nil {
		t.Error("a stale token was accepted")
	}
	write("tok-2\n") // rotated by the agent
	ct, err := v.Encrypt(ctx, "row-1", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	if want := base64.StdEncoding.EncodeToString([]byte("s3cret")); plain != want {
		t.Errorf("sent %q", plain)
	}
	if got, err := v.Decrypt(ctx, "row-1", ct); err != nil || string(got) != "s3cret" {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := v.Decrypt(ctx, "row-2", ct); err == nil {
		t.Error("a ciphertext moved to another row was accepted")
	}
}
