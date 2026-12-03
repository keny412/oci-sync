// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jimlambrt/gldap"

	"ocisync/internal/config"
)

// startLDAP runs an in-process LDAPS server with one user, alice, and records
// the search filters it receives.
func startLDAP(t *testing.T) (config.LDAP, *[]string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	ln.Close()

	var filters []string
	srv, err := gldap.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	mux, _ := gldap.NewMux()
	_ = mux.Bind(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewBindResponse(gldap.WithResponseCode(gldap.ResultInvalidCredentials))
		defer func() { _ = w.Write(resp) }()
		m, err := r.GetSimpleBindMessage()
		if err != nil {
			return
		}
		ok := map[string]string{"cn=svc": "svcpass", "uid=alice,dc=x": "wonderland"}
		// Like real servers, accept an empty password as an anonymous bind.
		if m.Password == "" || ok[m.UserName] == string(m.Password) {
			resp.SetResultCode(gldap.ResultSuccess)
		}
	})
	_ = mux.Search(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultSuccess))
		defer func() { _ = w.Write(resp) }()
		m, err := r.GetSearchMessage()
		if err != nil {
			return
		}
		filters = append(filters, m.Filter)
		group := func(dn, cn string) {
			_ = w.Write(r.NewSearchResponseEntry(dn, gldap.WithAttributes(map[string][]string{"cn": {cn}})))
		}
		switch base, f := strings.ToLower(m.BaseDN), strings.ToLower(m.Filter); {
		case base == "ou=fail,dc=x":
			resp.SetResultCode(gldap.ResultUnwillingToPerform)
		case base == "ou=g,dc=x" && f == "(member=uid=alice,dc=x)":
			group("CN=Devs,ou=g,dc=x", "Devs")
			group("cn=ops,ou=g,dc=x", "ops")
		case base == "ou=g,dc=x" && f == "(cn=devs)":
			group("CN=Devs,ou=g,dc=x", "Devs")
		case base == "ou=g,dc=x" && f == "(cn=twins)":
			group("cn=twins,ou=a,ou=g,dc=x", "twins")
			group("cn=twins,ou=b,ou=g,dc=x", "twins")
		}
		if strings.EqualFold(m.Filter, "(uid=alice)") {
			_ = w.Write(r.NewSearchResponseEntry("uid=alice,dc=x", gldap.WithAttributes(map[string][]string{
				"uid": {"Alice"}, "cn": {"Alice A."}, "mail": {"alice@example.test"}})))
		}
	})
	_ = srv.Router(mux)
	go func() {
		_ = srv.Run(addr.String(), gldap.WithTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}))
	}()
	t.Cleanup(func() { _ = srv.Stop() })
	for i := 0; !srv.Ready(); i++ {
		if i > 200 {
			t.Fatal("LDAP server did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return config.LDAP{URL: fmt.Sprintf("ldaps://localhost:%d", addr.Port), CAFile: ca, BindDN: "cn=svc",
		BindPassword: "svcpass", BaseDN: "dc=x", UserFilter: "(uid=%s)", UsernameAttr: "uid",
		DisplayNameAttr: "cn", EmailAttr: "mail", Timeout: 3 * time.Second}, &filters
}

func TestLDAP(t *testing.T) {
	cfg, filters := startLDAP(t)
	l, err := NewLDAP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	id, err := l.Authenticate(ctx, "ALICE", "wonderland")
	if err != nil || id.Username != "alice" || id.DisplayName != "Alice A." || id.Email != "alice@example.test" || id.Groups == nil || len(id.Groups) != 0 {
		t.Fatalf("got %+v, %v", id, err)
	}
	if _, err := l.Group(ctx, "devs"); !errors.Is(err, ErrGroupsOff) {
		t.Errorf("groups without a base DN: %v", err)
	}
	for name, c := range map[string][2]string{
		"wrong password": {"alice", "nope"},
		"unknown user":   {"mallory", "wonderland"},
		"empty password": {"alice", ""}, // the server would accept this bind
	} {
		if _, err := l.Authenticate(ctx, c[0], c[1]); !errors.Is(err, ErrBadCredentials) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := l.Lookup(ctx, "*)(uid=alice"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("filter injection: got %v", err)
	}
	if last := (*filters)[len(*filters)-1]; strings.Contains(last, ")(uid=alice") {
		t.Errorf("filter was not escaped: %s", last)
	}
	if _, err := l.Lookup(ctx, "mallory"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("lookup of an unknown user: got %v", err)
	}

	cfg.CAFile = ""
	untrusted, err := NewLDAP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Authenticate(ctx, "alice", "wonderland"); err == nil || errors.Is(err, ErrBadCredentials) {
		t.Errorf("untrusted certificate: got %v", err)
	}
}

func TestLDAPGroups(t *testing.T) {
	cfg, filters := startLDAP(t)
	cfg.GroupBaseDN, cfg.GroupFilter, cfg.MemberFilter, cfg.GroupNameAttr = "ou=g,dc=x", "(cn=%s)", "(member=%s)", "cn"
	l, err := NewLDAP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Groups are matched on their DN, whatever case the server uses.
	for _, get := range []func() (Identity, error){
		func() (Identity, error) { return l.Authenticate(ctx, "alice", "wonderland") },
		func() (Identity, error) { return l.Lookup(ctx, "alice") },
	} {
		if id, err := get(); err != nil || strings.Join(id.Groups, ";") != "cn=devs,ou=g,dc=x;cn=ops,ou=g,dc=x" {
			t.Errorf("%+v %v", id, err)
		}
	}
	if g, err := l.Group(ctx, " Devs "); err != nil || g != (Group{DN: "cn=devs,ou=g,dc=x", Name: "Devs"}) {
		t.Errorf("%+v %v", g, err)
	}
	for name, want := range map[string]error{"nobody": ErrUnknownGroup, "twins": ErrAmbiguousGroup, "*": ErrUnknownGroup, "devs)(cn=*": ErrUnknownGroup} {
		if _, err := l.Group(ctx, name); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, f := range *filters {
		if strings.Contains(f, "(cn=*") {
			t.Errorf("filter was not escaped: %s", f)
		}
	}
	// Without its groups, nobody is let in: a partial list would take away access unnoticed.
	cfg.GroupBaseDN = "ou=fail,dc=x"
	broken, err := NewLDAP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Authenticate(ctx, "alice", "wonderland"); err == nil || errors.Is(err, ErrBadCredentials) {
		t.Errorf("failed group search: %v", err)
	}
}

func TestPassword(t *testing.T) {
	if _, err := HashPassword("too short"); err == nil {
		t.Error("short password accepted")
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	for pw, want := range map[string]bool{"correct horse battery": true, "correct horse batterY": false, "": false} {
		if got, err := verifyPassword(h, pw); err != nil || got != want {
			t.Errorf("%q: got %v, %v", pw, got, err)
		}
	}
	if _, err := verifyPassword("plaintext", "plaintext"); err == nil {
		t.Error("malformed hash accepted")
	}
}
