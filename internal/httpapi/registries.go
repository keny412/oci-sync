// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/registry"
	"ocisync/internal/secrets"
)

// retryAfter is the shortest time between two fetches of the same tag list.
const retryAfter = time.Minute

func unprocessable(code, msg string) error {
	return apiError{http.StatusUnprocessableEntity, code, msg}
}

var (
	errNeedsTest  = apiError{http.StatusConflict, "test_required", "run a successful connection test first; a test can be used once, within an hour, by the person who ran it"}
	errNotAllowed = apiError{http.StatusNotFound, "registry_not_allowed", "this project does not allow this registry"}
)

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func fromConnection(c oas.RegistryConnection) registry.Connection {
	return registry.Connection{Type: string(c.Type), URL: c.Url, Auth: string(c.Auth), Username: str(c.Username),
		RoleARN: str(c.RoleArn), ExternalID: str(c.ExternalId), Direct: c.Direct,
		AllowPrivate: c.AllowPrivate != nil && *c.AllowPrivate, CA: str(c.Ca)}
}

func toConnection(c registry.Connection) oas.RegistryConnection {
	out := oas.RegistryConnection{Type: oas.RegistryType(c.Type), Url: c.URL, Auth: oas.RegistryAuth(c.Auth),
		Username: opt(c.Username), RoleArn: opt(c.RoleARN), ExternalId: opt(c.ExternalID), Direct: c.Direct, Ca: opt(c.CA)}
	if c.AllowPrivate {
		out.AllowPrivate = &c.AllowPrivate
	}
	return out
}

// --- connection tests

func (s *server) StartRegistryTest(ctx context.Context, r oas.StartRegistryTestRequestObject) (oas.StartRegistryTestResponseObject, error) {
	conn := fromConnection(r.Body.Connection)
	if err := conn.Normalize(s.RegistryHost); err != nil {
		return nil, unprocessable("invalid_connection", err.Error())
	}
	sample := str(r.Body.SampleRepository)
	if sample != "" {
		if err := registry.ValidRepository(conn.Type, conn.URL, sample); err != nil {
			return nil, unprocessable("invalid_connection", "sample repository: "+err.Error())
		}
	}
	secret := str(r.Body.Secret)
	switch {
	case secret != "" && !conn.NeedsSecret():
		return nil, unprocessable("invalid_connection", "this authentication method has no credential")
	case len(secret) > secrets.MaxSize:
		return nil, unprocessable("invalid_connection", "the credential is too long")
	case conn.Auth != registry.AuthGCP && strings.ContainsFunc(secret, func(c rune) bool { return c < ' ' || c == 0x7f }):
		return nil, unprocessable("invalid_connection", "the credential contains control characters")
	}

	var secretID *uuid.UUID
	var reused *uuid.UUID
	if r.Body.RegistryId != nil {
		old, err := s.Store.RegistryByID(ctx, *r.Body.RegistryId)
		if err != nil {
			return nil, err
		}
		oldConn, err := registry.Decode(old.Connection)
		if err != nil {
			return nil, err
		}
		if conn.Type != oldConn.Type {
			return nil, unprocessable("invalid_connection", "the type of a registry cannot change")
		}
		if conn.SameCredentials(oldConn) {
			reused = old.SecretID
		}
	}
	var ciphertext []byte
	if conn.NeedsSecret() {
		switch {
		case secret != "":
			id := uuid.New()
			ct, err := s.Secrets.Encrypt(ctx, id.String(), []byte(secret))
			if err != nil {
				return nil, err
			}
			secretID, ciphertext = &id, ct
		case reused != nil:
			secretID = reused
		default:
			return nil, unprocessable("credential_required", "enter the credential; a stored one is never sent to a different URL or user")
		}
	}

	raw, err := json.Marshal(conn)
	if err != nil {
		return nil, err
	}
	var t gen.RegistryTest
	err = s.Store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) error {
		if ciphertext != nil {
			if err := q.CreateSecret(ctx, gen.CreateSecretParams{ID: *secretID, Ciphertext: ciphertext}); err != nil {
				return err
			}
		}
		if t, err = q.CreateRegistryTest(ctx, gen.CreateRegistryTestParams{RequestedBy: principal(ctx).UserID,
			RegistryID: r.Body.RegistryId, Connection: raw, SecretID: secretID, SampleRepo: sample}); err != nil {
			return err
		}
		_, err = s.Jobs.InsertTx(ctx, tx, jobs.RegistryTest{TestID: t.ID}, nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	out, err := toTest(t)
	return oas.StartRegistryTest202JSONResponse(out), err
}

func toTest(t gen.RegistryTest) (oas.RegistryTest, error) {
	out := oas.RegistryTest{Id: t.ID, Status: oas.RegistryTestStatus(t.Status), Hosts: t.Hosts}
	if err := json.Unmarshal(t.Steps, &out.Steps); err != nil {
		return out, err
	}
	if t.Status == "pending" && time.Since(t.CreatedAt) > jobs.TestDeadline {
		out.Status = "failed"
		out.Steps = append(out.Steps, oas.RegistryTestStep{Name: "builder", Status: "failed", Detail: "the builder did not answer"})
	}
	return out, nil
}

func (s *server) GetRegistryTest(ctx context.Context, r oas.GetRegistryTestRequestObject) (oas.GetRegistryTestResponseObject, error) {
	t, err := s.Store.RegistryTestByID(ctx, r.TestId)
	if err != nil {
		return nil, err
	}
	if t.RequestedBy != principal(ctx).UserID {
		return nil, errNotFound
	}
	out, err := toTest(t)
	return oas.GetRegistryTest200JSONResponse(out), err
}

// --- registries

func (s *server) toRegistry(ctx context.Context, r gen.Registry) (oas.Registry, error) {
	conn, err := registry.Decode(r.Connection)
	if err != nil {
		return oas.Registry{}, err
	}
	hosts, err := s.Store.RegistryHosts(ctx, r.ID)
	return oas.Registry{Id: r.ID, Alias: r.Alias, Name: r.Name, Connection: toConnection(conn), HasSecret: r.SecretID != nil,
		RateLimitPerHour: r.RateLimitPerHour, MaxParallelPulls: r.MaxParallelPulls, Enabled: r.Enabled, Hosts: hosts, TestedAt: r.TestedAt}, err
}

// auditRegistry describes a registry without its credential. credentialRef
// changes when the credential does, which is all the log may say about it.
func auditRegistry(r gen.Registry) audit.State {
	st := audit.State{"alias": r.Alias, "name": r.Name, "connection": json.RawMessage(r.Connection),
		"rateLimitPerHour": r.RateLimitPerHour, "maxParallelPulls": r.MaxParallelPulls, "enabled": r.Enabled}
	if r.SecretID != nil {
		st["credentialRef"] = r.SecretID.String()
	}
	return st
}

func (s *server) ListRegistries(ctx context.Context, _ oas.ListRegistriesRequestObject) (oas.ListRegistriesResponseObject, error) {
	rows, err := s.Store.ListRegistries(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListRegistries200JSONResponse{}
	for _, r := range rows {
		v, err := s.toRegistry(ctx, r)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// claim consumes a passed test. registryID is nil for a new registry.
func claim(ctx context.Context, q *gen.Queries, test uuid.UUID, registryID *uuid.UUID) (gen.RegistryTest, registry.Connection, error) {
	t, err := q.ClaimRegistryTest(ctx, gen.ClaimRegistryTestParams{ID: test, RequestedBy: principal(ctx).UserID, RegistryID: registryID})
	if db.IsNotFound(err) {
		err = errNeedsTest
	}
	if err != nil {
		return t, registry.Connection{}, err
	}
	conn, err := registry.Decode(t.Connection)
	return t, conn, err
}

var errDuplicate = apiError{http.StatusConflict, "exists", "a registry with this URL, name or alias already exists"}

func (s *server) CreateRegistry(ctx context.Context, r oas.CreateRegistryRequestObject) (oas.CreateRegistryResponseObject, error) {
	var reg gen.Registry
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		t, conn, err := claim(ctx, q, r.Body.TestId, nil)
		if err != nil {
			return nil, err
		}
		reg, err = q.CreateRegistry(ctx, gen.CreateRegistryParams{Alias: r.Body.Alias, Name: r.Body.Name, Type: conn.Type, Url: conn.URL,
			Connection: t.Connection, SecretID: t.SecretID, RateLimitPerHour: r.Body.RateLimitPerHour,
			MaxParallelPulls: r.Body.MaxParallelPulls, TestedAt: *t.FinishedAt})
		if err != nil {
			return nil, err
		}
		if err := q.AddRegistryHosts(ctx, gen.AddRegistryHostsParams{RegistryID: reg.ID, Hosts: t.Hosts}); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "registry.created", Target: reg.Alias, After: auditRegistry(reg)}, nil
	})
	if db.IsConflict(err) {
		err = errDuplicate
	}
	if err != nil {
		return nil, err
	}
	out, err := s.toRegistry(ctx, reg)
	return oas.CreateRegistry201JSONResponse(out), err
}

func (s *server) UpdateRegistry(ctx context.Context, r oas.UpdateRegistryRequestObject) (oas.UpdateRegistryResponseObject, error) {
	var after gen.Registry
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		before, err := q.LockRegistry(ctx, r.RegistryId)
		if err != nil {
			return nil, err
		}
		p := gen.UpdateRegistryParams{ID: before.ID, Name: r.Body.Name, RateLimitPerHour: r.Body.RateLimitPerHour,
			MaxParallelPulls: r.Body.MaxParallelPulls, Enabled: r.Body.Enabled,
			Url: before.Url, Connection: before.Connection, SecretID: before.SecretID, TestedAt: before.TestedAt}
		if r.Body.TestId != nil {
			t, conn, err := claim(ctx, q, *r.Body.TestId, &before.ID)
			if err != nil {
				return nil, err
			}
			p.Url, p.Connection, p.SecretID, p.TestedAt = conn.URL, t.Connection, t.SecretID, *t.FinishedAt
			// What was cached or seen belongs to the old connection.
			if err := q.ClearTags(ctx, before.ID); err != nil {
				return nil, err
			}
			if err := q.ClearRegistryHosts(ctx, before.ID); err != nil {
				return nil, err
			}
			if err := q.AddRegistryHosts(ctx, gen.AddRegistryHostsParams{RegistryID: before.ID, Hosts: t.Hosts}); err != nil {
				return nil, err
			}
		}
		if after, err = q.UpdateRegistry(ctx, p); err != nil {
			return nil, err
		}
		b, a := auditRegistry(before), auditRegistry(after)
		if reflect.DeepEqual(b, a) {
			return nil, nil
		}
		return &audit.Entry{Action: "registry.updated", Target: before.Alias, Before: b, After: a}, nil
	})
	if db.IsConflict(err) {
		err = errDuplicate
	}
	if err != nil {
		return nil, err
	}
	out, err := s.toRegistry(ctx, after)
	return oas.UpdateRegistry200JSONResponse(out), err
}

func (s *server) DeleteRegistry(ctx context.Context, r oas.DeleteRegistryRequestObject) (oas.DeleteRegistryResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		before, err := q.LockRegistry(ctx, r.RegistryId)
		if err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "registry.deleted", Target: before.Alias, Before: auditRegistry(before)}, q.DeleteRegistry(ctx, r.RegistryId)
	})
	if db.IsInUse(err) {
		err = apiError{http.StatusConflict, "in_use", "sync rules still use this registry"}
	}
	if err != nil {
		return nil, err
	}
	return oas.DeleteRegistry204Response{}, nil
}

// --- per project

func toChoice(r gen.ProjectRegistriesRow) oas.RegistryChoice {
	return oas.RegistryChoice{Id: r.ID, Alias: r.Alias, Name: r.Name, Type: oas.RegistryType(r.Type), Enabled: r.Enabled, Allowed: r.Allowed}
}

func (s *server) ListProjectRegistries(ctx context.Context, r oas.ListProjectRegistriesRequestObject) (oas.ListProjectRegistriesResponseObject, error) {
	rows, err := s.Store.ProjectRegistries(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out := oas.ListProjectRegistries200JSONResponse{}
	for _, row := range rows {
		if row.Allowed && row.Enabled {
			out = append(out, toChoice(row))
		}
	}
	return out, nil
}

func (s *server) ListRegistryChoices(ctx context.Context, r oas.ListRegistryChoicesRequestObject) (oas.ListRegistryChoicesResponseObject, error) {
	rows, err := s.Store.ProjectRegistries(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out := oas.ListRegistryChoices200JSONResponse{}
	for _, row := range rows {
		out = append(out, toChoice(row))
	}
	return out, nil
}

func (s *server) setAllowed(ctx context.Context, project, id uuid.UUID, allowed bool) error {
	reg, err := s.Store.RegistryByID(ctx, id)
	if err != nil {
		return err
	}
	e := audit.Entry{Project: &project, Action: "project.registry_allowed", Target: reg.Alias}
	if !allowed {
		e.Action = "project.registry_disallowed"
	}
	return s.grantChange(ctx, e, func(q *gen.Queries) (int64, error) {
		if _, err := lockActive(ctx, q, project); err != nil {
			return 0, err
		}
		if allowed {
			return q.AllowRegistry(ctx, gen.AllowRegistryParams{ProjectID: project, RegistryID: id})
		}
		return q.DisallowRegistry(ctx, gen.DisallowRegistryParams{ProjectID: project, RegistryID: id})
	})
}

func (s *server) AllowRegistry(ctx context.Context, r oas.AllowRegistryRequestObject) (oas.AllowRegistryResponseObject, error) {
	if err := s.setAllowed(ctx, r.ProjectId, r.RegistryId, true); err != nil {
		return nil, err
	}
	return oas.AllowRegistry204Response{}, nil
}

func (s *server) DisallowRegistry(ctx context.Context, r oas.DisallowRegistryRequestObject) (oas.DisallowRegistryResponseObject, error) {
	if err := s.setAllowed(ctx, r.ProjectId, r.RegistryId, false); err != nil {
		return nil, err
	}
	return oas.DisallowRegistry204Response{}, nil
}

func (s *server) GetRegistryTags(ctx context.Context, r oas.GetRegistryTagsRequestObject) (oas.GetRegistryTagsResponseObject, error) {
	reg, err := s.Store.UsableRegistry(ctx, gen.UsableRegistryParams{ProjectID: r.ProjectId, ID: r.RegistryId})
	if db.IsNotFound(err) {
		return nil, errNotAllowed
	} else if err != nil {
		return nil, err
	}
	repository := strings.TrimSpace(r.Params.Repository)
	if err := registry.ValidRepository(reg.Type, reg.Url, repository); err != nil {
		return nil, unprocessable("invalid_repository", err.Error())
	}

	c, err := s.tags(ctx, reg.ID, repository, r.Params.Refresh != nil && *r.Params.Refresh)
	if err != nil {
		return nil, err
	}
	out := oas.GetRegistryTags200JSONResponse{Status: "pending", Tags: []string{}, Refreshing: c.refreshing}
	if c.row != nil {
		out.Status, out.Message, out.FetchedAt, out.Tags = oas.TagListStatus(c.row.Status), c.row.Message, c.row.FetchedAt, c.row.Tags
	}
	return out, nil
}

type cachedTags struct {
	row        *gen.TagCache // nil: never fetched
	refreshing bool
}

// tags reads the cache and queues a refresh when it is missing or stale. An
// empty repository is the registry's repository list.
func (s *server) tags(ctx context.Context, id uuid.UUID, repository string, forced bool) (cachedTags, error) {
	out := cachedTags{refreshing: true}
	row, err := s.Store.CachedTags(ctx, gen.CachedTagsParams{RegistryID: id, Repository: repository})
	if err == nil {
		out.row = &row
		age := time.Since(row.CheckedAt)
		ttl := s.TagTTL
		if row.Status != "ok" {
			ttl = retryAfter
		}
		out.refreshing = age > ttl || (forced && age > retryAfter)
	} else if !db.IsNotFound(err) {
		return out, err
	}
	if out.refreshing {
		if _, err := s.Jobs.Insert(ctx, jobs.FetchTags{RegistryID: id, Repository: repository}, nil); err != nil {
			return out, err
		}
	}
	return out, nil
}
