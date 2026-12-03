// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"ocisync/internal/ldaptest"
	"ocisync/internal/scan/scantest"
)

// place is where something is, for the test and for the platform.
type place struct{ outside, inside string }

// stack is everything the platform needs around it, and the platform.
type stack interface {
	// prepare starts PostgreSQL, the two registries, OpenBao and the directory.
	prepare(*files)
	upstream() place
	internal() place
	openbao() place
	// feeds is what the platform calls this test's web server.
	feeds() string
	// run runs a one-off command of the platform.
	run(env map[string]string, args ...string) string
	// breakglass sets the break-glass password.
	breakglass(user, password string)
	// start starts a role of the platform, and returns its log.
	start(role string, env map[string]string) (log func() string)
	api() string     // the API's URL
	metrics() string // the builder's metrics
	databaseURL(owner bool) string
	ldapURL() string
	dir() string // the shared directory, as the platform sees it
}

const (
	registryPassword = "registry-password-3f1b"
	dbPassword       = "database-password-77ac"
	adminPassword    = "breakglass-password-9d20"
)

// files is a directory that the services share: certificates and configuration.
type files struct {
	t   *testing.T
	dir string // as the test sees it
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
}

func (f *files) write(name string, body []byte) string {
	p := filepath.Join(f.dir, name)
	must(f.t, os.WriteFile(p, body, 0o644))
	return p
}

func newFiles(t *testing.T, names []string, ips []net.IP) *files {
	f := &files{t: t, dir: t.TempDir()}
	must(t, os.Chmod(f.dir, 0o755))
	f.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, f.key.Public(), f.key)
	must(t, err)
	f.ca, _ = x509.ParseCertificate(der)
	f.write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: names, IPAddresses: ips, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, f.ca, k.Public(), f.key)
	must(t, err)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	f.write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f.write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	return f
}

// config writes what the services read. dir is where they see the directory.
func (f *files) config(dir string, zotAddr, zotData [2]string, baoAddr, ldapAddr string) {
	hash, _ := bcrypt.GenerateFromPassword([]byte(registryPassword), bcrypt.MinCost)
	f.write("htpasswd", []byte("oci-sync:"+string(hash)+"\n"))
	for i, name := range []string{"upstream", "internal"} {
		host, port, _ := net.SplitHostPort(zotAddr[i])
		auth := ""
		if name == "internal" {
			auth = `,"auth":{"htpasswd":{"path":"` + dir + `/htpasswd"}}`
		}
		f.write(name+".json", fmt.Appendf(nil, `{"storage":{"rootDirectory":%q},"log":{"level":"error"},"http":{"address":%q,"port":%q,"compat":["docker2s2"],"tls":{"cert":"%[4]s/tls.pem","key":"%[4]s/tls.key"}%[5]s}}`, zotData[i], host, port, dir, auth))
	}
	seal := make([]byte, 32)
	_, _ = rand.Read(seal)
	f.write("seal.key", seal)
	f.write("bao.hcl", fmt.Appendf(nil, "storage \"inmem\" {}\nlistener \"tcp\" {\n  address = %q\n  tls_cert_file = \"%[2]s/tls.pem\"\n  tls_key_file = \"%[2]s/tls.key\"\n}\nseal \"static\" {\n  current_key_id = \"e2e\"\n  current_key = \"file://%[2]s/seal.key\"\n}\n", baoAddr, dir))
	f.write("glauth.cfg", []byte(ldaptest.Config(ldapAddr, dir+"/tls.pem", dir+"/tls.key", "olivia", "rene", "mallory")))
	f.write("ldap.pw", []byte("svc-secret\n"))
	f.write("registry.pw", []byte(registryPassword+"\n"))
}

func (f *files) client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(f.ca)
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// serveFeeds publishes OSV, NVD, KEV and EPSS data. Trivy's databases are in the
// upstream registry.
func (f *files) serveFeeds(ln net.Listener) {
	now := time.Now().UTC()
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	osv := func(eco string) []byte {
		return scantest.Zip(strings.Replace(scantest.OSVRecord("TEST-"+eco, eco, "unused", "2", ""), "2026-01-01T00:00:00Z", now.Add(-time.Hour).Format(time.RFC3339), 1))
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/osv/Alpine/all.zip":
			_, _ = w.Write(osv("Alpine"))
		case p == "/osv/npm/all.zip":
			_, _ = w.Write(osv("npm"))
		case strings.HasPrefix(p, "/nvd/"):
			cve := fmt.Sprintf(`{"cve":{"id":"CVE-%s-0001","metrics":{}}}`, p[len(p)-len("2026.json.gz"):len(p)-len(".json.gz")])
			_, _ = w.Write(gz(fmt.Sprintf(`{"timestamp":%q,"vulnerabilities":[%s]}`, now.Format("2006-01-02T15:04:05.000"), cve)))
		case p == "/kev.json":
			fmt.Fprintf(w, `{"dateReleased":%q,"count":1,"vulnerabilities":[{"cveID":"CVE-2020-0001"}]}`, now.Format(time.RFC3339))
		case p == "/epss.csv.gz":
			_, _ = w.Write(gz(fmt.Sprintf("#model_version:v1,score_date:%s\ncve,epss,percentile\nCVE-2026-1001,0.42,0.97\n", now.Format("2006-01-02T15:04:05-0700"))))
		default:
			w.WriteHeader(404)
		}
	})}
	go func() { _ = srv.ServeTLS(ln, filepath.Join(f.dir, "tls.pem"), filepath.Join(f.dir, "tls.key")) }()
	f.t.Cleanup(func() { _ = srv.Close() })
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// eventually waits for something that happens in the background.
func eventually(t *testing.T, what string, f func() (bool, string)) {
	t.Helper()
	last := ""
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		var ok bool
		if ok, last = f(); ok {
			return
		}
	}
	t.Fatalf("%s: %s", what, last)
}
