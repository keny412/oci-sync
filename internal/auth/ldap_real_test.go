// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"ocisync/internal/config"
	"ocisync/internal/ldaptest"
)

// Against a real server: what fakes cannot show is what it answers.
func TestRealLDAP(t *testing.T) {
	url, ca := ldaptest.Start(t, "olivia", "dave")
	cfg := config.LDAP{URL: url, CAFile: ca, BindDN: "cn=svc,ou=svc,dc=corp,dc=test", BindPassword: "svc-secret", BaseDN: "dc=corp,dc=test", UserFilter: "(&(objectClass=posixAccount)(uid=%s))",
		UsernameAttr: "uid", DisplayNameAttr: "cn", EmailAttr: "mail", Timeout: 5 * time.Second}
	open := func(mod func(*config.LDAP)) *LDAP {
		c := cfg
		mod(&c)
		l, err := NewLDAP(c)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l, ctx := open(func(*config.LDAP) {}), context.Background()
	id, err := l.Authenticate(ctx, "olivia", "pw-olivia")
	if err != nil || id.Username != "olivia" || id.Email != "olivia@corp.test" || id.DisplayName == "" {
		t.Fatalf("%+v %v", id, err)
	}
	if id, err := l.Lookup(ctx, "dave"); err != nil || id.Username != "dave" {
		t.Errorf("%+v %v", id, err)
	}
	for name, c := range map[string][2]string{"wrong password": {"olivia", "nope"}, "another's password": {"olivia", "pw-dave"}, "no password": {"olivia", ""}, "unknown": {"ghost", "pw-ghost"}, "wildcard": {"*", "pw-olivia"}, "injection": {"olivia)(uid=*", "pw-olivia"}, "filter break": {"*)(objectClass=*", "x"}, "empty": {"", "x"}} {
		if id, err := l.Authenticate(ctx, c[0], c[1]); !errors.Is(err, ErrBadCredentials) {
			t.Errorf("%s: %+v %v", name, id, err)
		}
	}
	if _, err := l.Lookup(ctx, "ghost"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("%v", err)
	}
	for name, mod := range map[string]func(*config.LDAP){"service password": func(c *config.LDAP) { c.BindPassword = "x" }, "no CA": func(c *config.LDAP) { c.CAFile = "" }, "ambiguous filter": func(c *config.LDAP) { c.UserFilter = "(|(uid=dave)(uid=olivia)(uid=%s))" }} {
		if _, err := open(mod).Authenticate(ctx, "olivia", "pw-olivia"); err == nil || errors.Is(err, ErrBadCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlausible(t *testing.T) {
	for _, u := range []string{"olivia", "o.livia-2_x", "olivia@corp.test", "CORP olivia", "zoë", "ольга", "o'hara", "a+b"} {
		if !plausible(u) {
			t.Errorf("%q is refused", u)
		}
	}
	for _, u := range []string{"", "  ", "*", "a*", "a)(uid=b", "a\\2a", "a\x00", "a\nb", "a|b", "a&b", "a=b", "!a", "a>b", "\xff"} {
		if plausible(u) {
			t.Errorf("%q is let through", u)
		}
	}
}
