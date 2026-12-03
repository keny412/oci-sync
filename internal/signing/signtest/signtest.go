// SPDX-License-Identifier: Apache-2.0

// Package signtest makes certificates, and runs a real OpenBao, for tests.
package signtest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// CA issues code-signing certificates.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
	t    testing.TB
}

var serial = big.NewInt(1)

func NewCA(t testing.TB, name string) *CA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name, Organization: []string{"Test"}, Country: []string{"CH"}, Province: []string{"ZH"}},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{c, k, t}
}

func (c *CA) PEM() string { return encode(c.Cert.Raw) }

func encode(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Issue certifies a public key and returns the chain as PEM, leaf first.
func (c *CA) Issue(pub crypto.PublicKey, cn string, from, until time.Time, mod ...func(*x509.Certificate)) string {
	c.t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn, Organization: []string{"Test"}, Country: []string{"CH"}, Province: []string{"ZH"}},
		NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	for _, m := range mod {
		m(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, pub, c.key)
	if err != nil {
		c.t.Fatal(err)
	}
	return encode(der) + c.PEM()
}

// Year is a chain valid for a year.
func (c *CA) Year(pub crypto.PublicKey, cn string) string {
	return c.Issue(pub, cn, time.Now().Add(-24*time.Hour), time.Now().AddDate(1, 0, 0))
}

// Keys returns one key of every supported kind.
func Keys(t testing.TB) map[string]crypto.Signer {
	out := map[string]crypto.Signer{}
	for _, n := range []int{2048, 3072, 4096} {
		k, err := rsa.GenerateKey(rand.Reader, n)
		if err != nil {
			t.Fatal(err)
		}
		out[fmt.Sprint("rsa-", n)] = k
	}
	for n, c := range map[string]elliptic.Curve{"ecdsa-p256": elliptic.P256(), "ecdsa-p384": elliptic.P384(), "ecdsa-p521": elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		out[n] = k
	}
	return out
}

// Bao is a running OpenBao with a transit engine.
type Bao struct {
	Addr, TokenFile string
	root            string
	t               testing.TB
}

// StartBao runs OpenBao in memory. OCISYNC_TEST_BAO names the binary; the test
// is skipped without it.
func StartBao(t testing.TB) *Bao {
	t.Helper()
	bin := os.Getenv("OCISYNC_TEST_BAO")
	if bin == "" {
		t.Skip("OCISYNC_TEST_BAO is not set")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	cmd := exec.Command(bin, "server", "-dev", "-dev-no-store-token", "-dev-root-token-id=root-for-tests", "-dev-listen-address="+addr)
	cmd.Env = []string{"HOME=" + dir, "PATH=/nonexistent"}
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	b := &Bao{Addr: "http://" + addr, root: "root-for-tests", t: t, TokenFile: filepath.Join(dir, "token")}
	for i := 0; ; i++ {
		if resp, err := http.Get(b.Addr + "/v1/sys/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i > 200 {
			t.Fatal("OpenBao did not start: " + log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.Do("POST", "sys/mounts/transit", map[string]any{"type": "transit"})
	// What the builder really gets: it may sign, and nothing else.
	b.Do("POST", "sys/policies/acl/builder", map[string]any{"policy": `path "transit/sign/*" { capabilities = ["update"] }`})
	var tok struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(b.Do("POST", "auth/token/create", map[string]any{"policies": []string{"builder"}}), &tok); err != nil {
		t.Fatal(err)
	}
	b.SetToken(tok.Auth.ClientToken)
	return b
}

func (b *Bao) SetToken(s string) {
	if err := os.WriteFile(b.TokenFile, []byte(s+"\n"), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// Do calls the API as root.
func (b *Bao) Do(method, path string, body any) []byte {
	b.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, b.Addr+"/v1/"+path, bytes.NewReader(raw))
	req.Header.Set("X-Vault-Token", b.root)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode > 299 {
		b.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, out)
	}
	return out
}

// Key creates a transit key that cannot be exported, and returns its public key.
func (b *Bao) Key(name, kind string) crypto.PublicKey {
	b.t.Helper()
	b.Do("POST", "transit/keys/"+name, map[string]any{"type": kind, "exportable": false, "allow_plaintext_backup": false})
	return b.Public(name, 1)
}

func (b *Bao) Public(name string, version int) crypto.PublicKey {
	b.t.Helper()
	var k struct {
		Data struct {
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b.Do("GET", "transit/keys/"+name, nil), &k); err != nil {
		b.t.Fatal(err)
	}
	p, _ := pem.Decode([]byte(strings.TrimSpace(k.Data.Keys[fmt.Sprint(version)].PublicKey)))
	if p == nil {
		b.t.Fatal("no public key")
	}
	pub, err := x509.ParsePKIXPublicKey(p.Bytes)
	if err != nil {
		b.t.Fatal(err)
	}
	return pub
}
