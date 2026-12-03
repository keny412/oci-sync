// SPDX-License-Identifier: Apache-2.0

// Package audit records who changed what. Change is the only way handlers
// write, so a change and its audit row commit or roll back together.
package audit

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
)

// Meta describes the request behind a change.
type Meta struct {
	ActorID                                *uuid.UUID
	Actor, AuthMethod, RemoteIP, RequestID string
}

type metaKey struct{}

func WithMeta(ctx context.Context, m Meta) context.Context {
	return context.WithValue(ctx, metaKey{}, m)
}

func MetaFrom(ctx context.Context) Meta {
	m, _ := ctx.Value(metaKey{}).(Meta)
	return m
}

// System is the actor for changes no person asked for.
func System(ctx context.Context) context.Context {
	m := MetaFrom(ctx)
	m.ActorID, m.Actor, m.AuthMethod = nil, "system", "system"
	return WithMeta(ctx, m)
}

// Entry is one audit row. Before and After must never hold secrets: build them
// from explicit fields, not from database rows.
type Entry struct {
	Project       *uuid.UUID // nil means platform scope
	Action        string
	Target        string
	Before, After any
}

// State is the usual shape of Before and After.
type State map[string]any

// Change runs fn in a transaction and writes the entry it returns. A nil entry
// means nothing changed.
func Change(ctx context.Context, s *db.Store, fn func(*gen.Queries) (*Entry, error)) error {
	return ChangeTx(ctx, s, func(_ pgx.Tx, q *gen.Queries) (*Entry, error) { return fn(q) })
}

// ChangeTx is Change for callers that also insert jobs.
func ChangeTx(ctx context.Context, s *db.Store, fn func(pgx.Tx, *gen.Queries) (*Entry, error)) error {
	m := MetaFrom(ctx)
	if m.Actor == "" {
		return errors.New("audit: change without an actor")
	}
	return s.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) error {
		e, err := fn(tx, q)
		if err != nil || e == nil {
			return err
		}
		p := gen.InsertAuditParams{
			ActorID: m.ActorID, Actor: m.Actor, AuthMethod: m.AuthMethod,
			RemoteIp: m.RemoteIP, RequestID: m.RequestID,
			Scope: "platform", ProjectID: e.Project, Action: e.Action, Target: e.Target,
		}
		if e.Project != nil {
			p.Scope = "project"
		}
		if p.BeforeState, err = encode(e.Before); err != nil {
			return err
		}
		if p.AfterState, err = encode(e.After); err != nil {
			return err
		}
		return q.InsertAudit(ctx, p)
	})
}

func encode(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	return json.Marshal(v)
}
