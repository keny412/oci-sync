// SPDX-License-Identifier: Apache-2.0

// Package ldaptest starts a real LDAP server, GLAuth, for tests.
package ldaptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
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
)

// Config is GLAuth's configuration: users whose password is "pw-" and their
// name, and a service account that may search.
func Config(listen, cert, key string, users ...string) string {
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	var b strings.Builder
	fmt.Fprintf(&b, "[ldap]\n  enabled = false\n[ldaps]\n  enabled = true\n  listen = %q\n  cert = %q\n  key = %q\n[behaviors]\n  LimitFailedBinds = false\n[backend]\n  datastore = \"config\"\n  baseDN = \"dc=corp,dc=test\"\n", listen, cert, key)
	fmt.Fprintf(&b, "[[users]]\n  name = \"svc\"\n  uidnumber = 5000\n  primarygroup = 5500\n  passsha256 = %q\n    [[users.capabilities]]\n    action = \"search\"\n    object = \"*\"\n", hash("svc-secret"))
	for i, u := range users {
		fmt.Fprintf(&b, "[[users]]\n  name = %q\n  givenname = %q\n  sn = \"Test\"\n  mail = \"%s@corp.test\"\n  uidnumber = %d\n  primarygroup = 5501\n  passsha256 = %q\n", u, strings.ToUpper(u[:1])+u[1:], u, 5001+i, hash("pw-"+u))
	}
	b.WriteString("[[groups]]\n  name = \"svc\"\n  gidnumber = 5500\n[[groups]]\n  name = \"people\"\n  gidnumber = 5501\n")
	return b.String()
}

// Start runs GLAuth on loopback and returns its URL and the file with its CA.
// OCISYNC_TEST_GLAUTH names the binary; the test is skipped without it.
func Start(t *testing.T, users ...string) (url, caFile string) {
	t.Helper()
	bin := os.Getenv("OCISYNC_TEST_GLAUTH")
	if bin == "" {
		t.Skip("OCISYNC_TEST_GLAUTH is not set")
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ldap"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	cert, key := write("c.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), write("k.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cmd := exec.Command(bin, "-c", write("glauth.cfg", []byte(Config(addr, cert, key, users...))))
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		if i > 200 {
			t.Fatal("GLAuth did not start: " + out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return "ldaps://" + addr, cert
}
