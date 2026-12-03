// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ocisync/internal/config"
)

// Identity is a person as the directory describes them. Groups are the DNs
// of the groups they are in, in lower case.
type Identity struct {
	Username, DisplayName, Email string
	Groups                       []string
}

// Group is a directory group. The DN is in lower case.
type Group struct{ DN, Name string }

var (
	ErrUnknownUser     = errors.New("no such user in the directory")
	ErrBadCredentials  = errors.New("wrong username or password")
	ErrUnknownGroup    = errors.New("no such group in the directory")
	ErrGroupsOff       = errors.New("directory groups are not configured")
	errNoDirectory     = errors.New("no directory is configured")
	errAmbiguousFilter = errors.New("the LDAP filter matches more than one entry")
	ErrAmbiguousGroup  = errors.New("more than one directory group has this name")
)

// Directory is the identity source. LDAP implements it.
type Directory interface {
	Lookup(ctx context.Context, username string) (Identity, error)
	Authenticate(ctx context.Context, username, password string) (Identity, error)
	// Group finds a group by its name.
	Group(ctx context.Context, name string) (Group, error)
}

type noDirectory struct{}

func (noDirectory) Lookup(context.Context, string) (Identity, error) {
	return Identity{}, errNoDirectory
}
func (noDirectory) Authenticate(context.Context, string, string) (Identity, error) {
	return Identity{}, ErrBadCredentials
}
func (noDirectory) Group(context.Context, string) (Group, error) { return Group{}, ErrGroupsOff }

type LDAP struct {
	cfg  config.LDAP
	tls  *tls.Config
	host string
}

func NewLDAP(cfg config.LDAP) (*LDAP, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid LDAP URL %q", cfg.URL)
	}
	t := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", cfg.CAFile)
		}
	}
	return &LDAP{cfg: cfg, tls: t, host: u.Scheme}, nil
}

// connect always ends up on TLS: ldaps://, or ldap:// upgraded with StartTLS.
func (l *LDAP) connect() (*ldap.Conn, error) {
	c, err := ldap.DialURL(l.cfg.URL, ldap.DialWithTLSConfig(l.tls),
		ldap.DialWithDialer(&net.Dialer{Timeout: l.cfg.Timeout}))
	if err != nil {
		return nil, err
	}
	c.SetTimeout(l.cfg.Timeout)
	if l.host == "ldap" {
		if err := c.StartTLS(l.tls); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

// find binds as the service account and returns the one matching entry.
func (l *LDAP) find(username string) (*ldap.Conn, string, Identity, error) {
	// The value is escaped below. Some servers undo that: GLAuth 2.4 turns the
	// request back into text and parses it again. No account has such a name.
	if !plausible(username) {
		return nil, "", Identity{}, ErrUnknownUser
	}
	c, err := l.connect()
	if err != nil {
		return nil, "", Identity{}, err
	}
	fail := func(err error) (*ldap.Conn, string, Identity, error) {
		c.Close()
		return nil, "", Identity{}, err
	}
	if err := c.Bind(l.cfg.BindDN, l.cfg.BindPassword); err != nil {
		return fail(fmt.Errorf("LDAP service bind: %w", err))
	}
	res, err := c.Search(ldap.NewSearchRequest(l.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(l.cfg.Timeout.Seconds()), false, fmt.Sprintf(l.cfg.UserFilter, ldap.EscapeFilter(username)),
		[]string{l.cfg.UsernameAttr, l.cfg.DisplayNameAttr, l.cfg.EmailAttr}, nil))
	if err != nil {
		return fail(fmt.Errorf("LDAP search: %w", err))
	}
	switch len(res.Entries) {
	case 0:
		return fail(ErrUnknownUser)
	case 1:
	default:
		return fail(errAmbiguousFilter)
	}
	e := res.Entries[0]
	// The directory's spelling is canonical, not what the person typed.
	id := Identity{
		Username:    strings.ToLower(strings.TrimSpace(e.GetAttributeValue(l.cfg.UsernameAttr))),
		DisplayName: e.GetAttributeValue(l.cfg.DisplayNameAttr),
		Email:       e.GetAttributeValue(l.cfg.EmailAttr),
	}
	if id.Username == "" {
		return fail(fmt.Errorf("LDAP entry %s has no %s", e.DN, l.cfg.UsernameAttr))
	}
	if id.Groups, err = l.groupsOf(c, e.DN); err != nil {
		return fail(err)
	}
	return c, e.DN, id, nil
}

// groupsOf lists the groups a user is in. Without groups configured, none.
func (l *LDAP) groupsOf(c *ldap.Conn, dn string) ([]string, error) {
	groups := []string{}
	if l.cfg.GroupBaseDN == "" {
		return groups, nil
	}
	res, err := c.Search(ldap.NewSearchRequest(l.cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, int(l.cfg.Timeout.Seconds()), false, fmt.Sprintf(l.cfg.MemberFilter, ldap.EscapeFilter(dn)), []string{"1.1"}, nil))
	if err != nil {
		// A partial list would take away access without saying why.
		return nil, fmt.Errorf("LDAP group search: %w", err)
	}
	for _, e := range res.Entries {
		groups = append(groups, strings.ToLower(e.DN))
	}
	return groups, nil
}

func (l *LDAP) Group(_ context.Context, name string) (Group, error) {
	if l.cfg.GroupBaseDN == "" {
		return Group{}, ErrGroupsOff
	}
	if !plausible(name) {
		return Group{}, ErrUnknownGroup
	}
	c, err := l.connect()
	if err != nil {
		return Group{}, err
	}
	defer c.Close()
	if err := c.Bind(l.cfg.BindDN, l.cfg.BindPassword); err != nil {
		return Group{}, fmt.Errorf("LDAP service bind: %w", err)
	}
	res, err := c.Search(ldap.NewSearchRequest(l.cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(l.cfg.Timeout.Seconds()), false, fmt.Sprintf(l.cfg.GroupFilter, ldap.EscapeFilter(strings.TrimSpace(name))),
		[]string{l.cfg.GroupNameAttr}, nil))
	if err != nil {
		return Group{}, fmt.Errorf("LDAP group search: %w", err)
	}
	switch len(res.Entries) {
	case 0:
		return Group{}, ErrUnknownGroup
	case 1:
	default:
		return Group{}, ErrAmbiguousGroup
	}
	e := res.Entries[0]
	g := Group{DN: strings.ToLower(e.DN), Name: e.GetAttributeValue(l.cfg.GroupNameAttr)}
	if g.Name == "" {
		g.Name = strings.TrimSpace(name)
	}
	return g, nil
}

func plausible(username string) bool {
	return strings.TrimSpace(username) != "" && !strings.ContainsAny(username, "*()\\&|!=<>~") &&
		!strings.ContainsFunc(username, func(r rune) bool { return r < ' ' || r == 0x7f || r == utf8.RuneError })
}

func (l *LDAP) Lookup(_ context.Context, username string) (Identity, error) {
	c, _, id, err := l.find(username)
	if err != nil {
		return Identity{}, err
	}
	c.Close()
	return id, nil
}

func (l *LDAP) Authenticate(_ context.Context, username, password string) (Identity, error) {
	// An empty password is an unauthenticated bind, which servers accept.
	if password == "" {
		return Identity{}, ErrBadCredentials
	}
	c, dn, id, err := l.find(username)
	if errors.Is(err, ErrUnknownUser) {
		return Identity{}, ErrBadCredentials
	} else if err != nil {
		return Identity{}, err
	}
	defer c.Close()
	if err := c.Bind(dn, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return Identity{}, ErrBadCredentials
		}
		return Identity{}, err
	}
	return id, nil
}
