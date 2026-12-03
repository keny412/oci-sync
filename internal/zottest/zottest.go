// SPDX-License-Identifier: Apache-2.0

// Package zottest starts a real Zot registry for tests.
package zottest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Start runs a real Zot with TLS and one user, u:p, and returns its host and CA.
// OCISYNC_TEST_ZOT names the binary; the test is skipped without it.
func Start(t *testing.T, compat ...string) (host, ca string) {
	bin := os.Getenv("OCISYNC_TEST_ZOT")
	if bin == "" {
		t.Skip("OCISYNC_TEST_ZOT is not set")
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zot"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	hash, _ := bcrypt.GenerateFromPassword([]byte("p"), bcrypt.MinCost)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	cfg, _ := json.Marshal(map[string]any{
		"storage": map[string]any{"rootDirectory": filepath.Join(dir, "data")},
		"log":     map[string]any{"level": "error"},
		"http": map[string]any{"compat": compat, "address": "127.0.0.1", "port": port,
			"tls":  map[string]string{"cert": write("c.pem", pemCA), "key": write("k.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))},
			"auth": map[string]any{"htpasswd": map[string]string{"path": write("htpasswd", fmt.Appendf(nil, "u:%s\n", hash))}}},
	})
	cmd := exec.Command(bin, "serve", write("config.json", cfg))
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(out.String())
		}
	})
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err == nil {
			c.Close()
			break
		}
		if i > 200 {
			t.Fatal("Zot did not start: " + out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return "127.0.0.1:" + port, string(pemCA)
}
