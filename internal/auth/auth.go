// SPDX-License-Identifier: Apache-2.0

// Package auth answers "who is calling": sessions, API tokens, LDAP and the
// single local break-glass account.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/audit"
	"ocisync/internal/authz"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
)

const (
	SessionMax  = 12 * time.Hour
	sessionIdle = time.Hour

	maxFailuresPerIP   = 5
	maxFailuresPerUser = 50 // protects directory accounts from lockout

	recheckAfter = time.Hour      // re-verify directory users this often
	recheckGrace = 24 * time.Hour // tolerate a directory outage this long
	recheckRetry = time.Minute

	tokenPrefix = "ocs_"
)

var (
	ErrUnauthenticated = errors.New("not signed in")
	ErrTooManyAttempts = errors.New("too many failed sign-ins, try again in 15 minutes")
	ErrLocalAccount    = errors.New("the break-glass account cannot hold other roles")
	ErrDisabledUser    = errors.New("this user is disabled")
)

type Service struct {
	store *db.Store
	dir   Directory
	now   func() time.Time

	mu    sync.Mutex
	retry map[uuid.UUID]time.Time // directory outage back-off
}

func New(store *db.Store, dir Directory) *Service {
	if dir == nil {
		dir = noDirectory{}
	}
	return &Service{store: store, dir: dir, now: time.Now, retry: map[uuid.UUID]time.Time{}}
}

func normalize(username string) string { return strings.ToLower(strings.TrimSpace(username)) }

// Login verifies credentials and opens a session.
func (s *Service) Login(ctx context.Context, username, password, ip string) (string, *authz.Principal, error) {
	username = normalize(username)
	if username == "" || password == "" {
		return "", nil, ErrBadCredentials
	}
	known, err := s.store.UserByUsername(ctx, username)
	if err != nil && !db.IsNotFound(err) {
		return "", nil, err
	}
	local := err == nil && known.Source == "local"

	// Count this attempt before checking it, so parallel guesses cannot race
	// past the limit. Success clears it again.
	if err := s.store.RecordLoginFailure(ctx, gen.RecordLoginFailureParams{Username: username, RemoteIp: ip}); err != nil {
		return "", nil, err
	}
	n, err := s.store.CountLoginFailures(ctx, gen.CountLoginFailuresParams{Username: username, RemoteIp: ip})
	if err != nil {
		return "", nil, err
	}
	// The per-user cap skips break-glass: nobody may lock out emergency access.
	if n.FromIp > maxFailuresPerIP || (!local && n.Total > maxFailuresPerUser) {
		return "", nil, ErrTooManyAttempts
	}

	user := known
	if local {
		ok, err := verifyPassword(*known.PasswordHash, password)
		if err != nil {
			return "", nil, err
		}
		if !ok || known.Disabled {
			slog.WarnContext(ctx, "break-glass sign-in failed", "remote_ip", ip)
			return "", nil, ErrBadCredentials
		}
	} else {
		id, err := s.dir.Authenticate(ctx, username, password)
		if err != nil {
			return "", nil, err
		}
		if user, err = s.provision(ctx, id); err != nil {
			return "", nil, err
		}
	}

	secret, hash := newSecret("")
	open := func(q *gen.Queries) error {
		if err := q.DeleteExpiredSessions(ctx); err != nil {
			return err
		}
		return q.CreateSession(ctx, gen.CreateSessionParams{TokenHash: hash, UserID: user.ID, ExpiresAt: s.now().Add(SessionMax)})
	}
	if local {
		slog.WarnContext(ctx, "break-glass sign-in", "remote_ip", ip)
		m := audit.MetaFrom(ctx)
		m.ActorID, m.Actor, m.AuthMethod = &user.ID, user.Username, "break-glass"
		err = audit.Change(audit.WithMeta(ctx, m), s.store, func(q *gen.Queries) (*audit.Entry, error) {
			return &audit.Entry{Action: "breakglass.login", Target: user.Username}, open(q)
		})
	} else {
		err = s.store.InTx(ctx, open)
	}
	if err != nil {
		return "", nil, err
	}
	if err := s.store.ClearLoginFailures(ctx, gen.ClearLoginFailuresParams{Username: username, RemoteIp: ip}); err != nil {
		return "", nil, err
	}
	p, err := s.principal(ctx, user, "session")
	return secret, p, err
}

func (s *Service) Logout(ctx context.Context, session string) error {
	return s.store.DeleteSession(ctx, hashSecret(session))
}

// Session resolves a session cookie.
func (s *Service) Session(ctx context.Context, secret string) (*authz.Principal, error) {
	id, err := s.store.TouchSession(ctx, gen.TouchSessionParams{TokenHash: hashSecret(secret), IdleCutoff: s.now().Add(-sessionIdle)})
	return s.resolve(ctx, id, err, "session")
}

// Token resolves an API token.
func (s *Service) Token(ctx context.Context, secret string) (*authz.Principal, error) {
	if !strings.HasPrefix(secret, tokenPrefix) {
		return nil, ErrUnauthenticated
	}
	id, err := s.store.UseToken(ctx, hashSecret(secret))
	return s.resolve(ctx, id, err, "token")
}

func (s *Service) resolve(ctx context.Context, id uuid.UUID, err error, method string) (*authz.Principal, error) {
	if db.IsNotFound(err) {
		return nil, ErrUnauthenticated
	} else if err != nil {
		return nil, err
	}
	u, err := s.store.UserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, ErrUnauthenticated
	}
	if u.Source == "ldap" {
		if err := s.recheck(ctx, u); err != nil {
			return nil, err
		}
	}
	return s.principal(ctx, u, method)
}

// recheck makes sessions and tokens die with the directory account.
func (s *Service) recheck(ctx context.Context, u gen.User) error {
	age := recheckGrace + 1
	if u.DirectoryCheckedAt != nil {
		age = s.now().Sub(*u.DirectoryCheckedAt)
	}
	if age < recheckAfter {
		return nil
	}
	outage := func() error {
		if age > recheckGrace {
			return ErrUnauthenticated
		}
		return nil
	}
	s.mu.Lock()
	wait := s.now().Before(s.retry[u.ID])
	s.mu.Unlock()
	if wait {
		return outage()
	}

	id, err := s.dir.Lookup(ctx, u.Username)
	switch {
	case err == nil && id.Username == u.Username:
		s.mu.Lock()
		delete(s.retry, u.ID)
		s.mu.Unlock()
		_, err = s.store.UpsertLDAPUser(ctx, upsert(id))
		return err
	case err == nil || errors.Is(err, ErrUnknownUser):
		err := audit.Change(audit.System(ctx), s.store, func(q *gen.Queries) (*audit.Entry, error) {
			if err := q.DisableUser(ctx, u.ID); err != nil {
				return nil, err
			}
			return &audit.Entry{Action: "user.disabled", Target: u.Username,
				Before: audit.State{"disabled": false}, After: audit.State{"disabled": true}}, q.DeleteUserSessions(ctx, u.ID)
		})
		return errors.Join(ErrUnauthenticated, err)
	default:
		slog.ErrorContext(ctx, "directory check failed", "user", u.Username, "error", err)
		s.mu.Lock()
		s.retry[u.ID] = s.now().Add(recheckRetry)
		s.mu.Unlock()
		return outage()
	}
}

func (s *Service) principal(ctx context.Context, u gen.User, method string) (*authz.Principal, error) {
	p := &authz.Principal{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Method: method, Local: u.Source == "local",
		Roles: map[uuid.UUID]authz.Role{}, RiskManager: map[uuid.UUID]bool{}, OwnersOnly: map[uuid.UUID]bool{}}
	if u.Source == "local" && method == "session" {
		p.Method = "break-glass"
	}
	roles, err := s.store.PlatformRolesOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		p.Admin = p.Admin || r == "platform_admin"
		p.Auditor = p.Auditor || r == "auditor"
	}
	members, err := s.store.MembershipsOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, m := range members {
		p.Roles[m.ProjectID] = authz.Role(m.Role)
		p.OwnersOnly[m.ProjectID] = m.OwnersOnlyRules
	}
	managed, err := s.store.RiskManagedBy(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, id := range managed {
		p.RiskManager[id] = true
	}
	return p, nil
}

// upsert is the local record of a directory user, groups included.
func upsert(id Identity) gen.UpsertLDAPUserParams {
	groups := id.Groups
	if groups == nil {
		groups = []string{}
	}
	return gen.UpsertLDAPUserParams{Username: id.Username, DisplayName: id.DisplayName, Email: id.Email, GroupDns: groups}
}

// FindGroup returns a directory group that may be given a role, as recorded here.
func (s *Service) FindGroup(ctx context.Context, name string) (gen.DirectoryGroup, error) {
	g, err := s.dir.Group(ctx, name)
	if err != nil {
		return gen.DirectoryGroup{}, err
	}
	return s.store.UpsertDirectoryGroup(ctx, gen.UpsertDirectoryGroupParams{Dn: g.DN, Name: g.Name})
}

// provision creates or refreshes the local record of a directory user.
func (s *Service) provision(ctx context.Context, id Identity) (gen.User, error) {
	up := upsert(id)
	if _, err := s.store.UserByUsername(ctx, id.Username); err == nil {
		u, err := s.store.UpsertLDAPUser(ctx, up)
		if db.IsNotFound(err) { // the name belongs to the local account
			return gen.User{}, ErrBadCredentials
		}
		return u, err
	} else if !db.IsNotFound(err) {
		return gen.User{}, err
	}
	var u gen.User
	err := audit.Change(audit.System(ctx), s.store, func(q *gen.Queries) (*audit.Entry, error) {
		var err error
		if u, err = q.UpsertLDAPUser(ctx, up); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "user.provisioned", Target: u.Username,
			After: audit.State{"username": u.Username, "source": "ldap"}}, nil
	})
	return u, err
}

// FindAssignable returns a user who may be given a role, provisioning them
// from the directory when they have never signed in.
func (s *Service) FindAssignable(ctx context.Context, username string) (gen.User, error) {
	username = normalize(username)
	u, err := s.store.UserByUsername(ctx, username)
	switch {
	case err == nil && u.Source == "local":
		return u, ErrLocalAccount
	case err == nil && u.Disabled:
		return u, ErrDisabledUser
	case err == nil || !db.IsNotFound(err):
		return u, err
	}
	id, err := s.dir.Lookup(ctx, username)
	if err != nil {
		return gen.User{}, err
	}
	return s.provision(ctx, id)
}

// FindExisting returns a user already known here, for removing roles.
func (s *Service) FindExisting(ctx context.Context, username string) (gen.User, error) {
	u, err := s.store.UserByUsername(ctx, normalize(username))
	if db.IsNotFound(err) {
		return u, ErrUnknownUser
	}
	if err == nil && u.Source == "local" {
		return u, ErrLocalAccount
	}
	return u, err
}

// CreateToken issues an API token. The secret is returned once and not stored.
func (s *Service) CreateToken(ctx context.Context, user uuid.UUID, name string, days int) (string, gen.ApiToken, error) {
	secret, hash := newSecret(tokenPrefix)
	var t gen.ApiToken
	err := audit.Change(ctx, s.store, func(q *gen.Queries) (*audit.Entry, error) {
		var err error
		t, err = q.CreateToken(ctx, gen.CreateTokenParams{UserID: user, Name: name, TokenHash: hash, ExpiresAt: s.now().AddDate(0, 0, days)})
		return &audit.Entry{Action: "token.created", Target: t.ID.String(),
			After: audit.State{"name": t.Name, "expiresAt": t.ExpiresAt}}, err
	})
	return secret, t, err
}

func (s *Service) RevokeToken(ctx context.Context, user, id uuid.UUID) error {
	return audit.Change(ctx, s.store, func(q *gen.Queries) (*audit.Entry, error) {
		t, err := q.RevokeToken(ctx, gen.RevokeTokenParams{ID: id, UserID: user})
		return &audit.Entry{Action: "token.revoked", Target: id.String(), Before: audit.State{"name": t.Name}}, err
	})
}

// SetBreakGlass creates the local account or changes its password. It ends the
// account's sessions and grants platform admin.
func SetBreakGlass(ctx context.Context, store *db.Store, username, password string) error {
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	username = normalize(username)
	ctx = audit.WithMeta(ctx, audit.Meta{Actor: "cli", AuthMethod: "cli"})
	return audit.Change(ctx, store, func(q *gen.Queries) (*audit.Entry, error) {
		u, err := q.UpsertBreakGlass(ctx, gen.UpsertBreakGlassParams{Username: username, PasswordHash: &hash})
		if db.IsNotFound(err) {
			return nil, fmt.Errorf("%q is a directory user; choose another name", username)
		} else if db.IsConflict(err) {
			return nil, errors.New("a break-glass account with another name already exists")
		} else if err != nil {
			return nil, err
		}
		if _, err := q.GrantPlatformRole(ctx, gen.GrantPlatformRoleParams{UserID: u.ID, Role: "platform_admin"}); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "breakglass.password_set", Target: u.Username}, q.DeleteUserSessions(ctx, u.ID)
	})
}
