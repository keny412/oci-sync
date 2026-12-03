// SPDX-License-Identifier: Apache-2.0

package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/pipeline"
	"ocisync/internal/registry"
	"ocisync/internal/signing"
	"ocisync/internal/trust"
)

// SigningTest proves that a key signs and matches its certificate.
type SigningTest struct {
	TestID uuid.UUID `json:"testId"`
}

func (SigningTest) Kind() string { return "signing_test" }
func (SigningTest) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, Priority: 1}
}

// TrustTest tries a trust policy on synced images.
type TrustTest struct {
	TestID uuid.UUID `json:"testId"`
}

func (TrustTest) Kind() string { return "trust_test" }
func (TrustTest) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, Priority: 1}
}

// Resign adds the active key's signature to what older keys signed.
type Resign struct{}

func (Resign) Kind() string { return "resign" }
func (Resign) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueFeeds, MaxAttempts: 3, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

// Reconcile finds what is no longer in the internal registry, and warns about
// keys that expire soon.
type Reconcile struct{}

func (Reconcile) Kind() string { return "reconcile" }
func (Reconcile) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueFeeds, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

type signingTestWorker struct {
	river.WorkerDefaults[SigningTest]
	store *db.Store
	p     *pipeline.Pipeline
}

func (w *signingTestWorker) Timeout(*river.Job[SigningTest]) time.Duration { return 2 * time.Minute }

func (w *signingTestWorker) Work(ctx context.Context, job *river.Job[SigningTest]) error {
	t, err := w.store.SigningTestByID(ctx, job.Args.TestID)
	if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	status, message := "passed", ""
	chain, err := signing.ParseChain(t.Chain, time.Now())
	if err == nil {
		err = w.p.Signers.Test(tctx, signing.Key{Source: t.Source, Ref: t.Ref, Chain: chain})
	}
	if err != nil {
		status, message = "failed", registry.Reason(err)
	}
	return w.store.FinishSigningTest(ctx, gen.FinishSigningTestParams{ID: t.ID, Status: status, Message: message})
}

type trustTestWorker struct {
	river.WorkerDefaults[TrustTest]
	store *db.Store
	p     *pipeline.Pipeline
}

func (w *trustTestWorker) Timeout(*river.Job[TrustTest]) time.Duration { return 2 * time.Minute }

func (w *trustTestWorker) Work(ctx context.Context, job *river.Job[TrustTest]) error {
	t, err := w.store.TrustTestByID(ctx, job.Args.TestID)
	if err != nil {
		return err
	}
	var spec trust.Policy
	if err := json.Unmarshal(t.Spec, &spec); err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	samples, ok, message, err := w.p.VerifySample(tctx, spec)
	if err != nil {
		ok, message = false, registry.Reason(err)
	}
	status := "failed"
	if ok {
		status = "passed"
	}
	if samples == nil {
		samples = []pipeline.Sample{}
	}
	raw, err := json.Marshal(samples)
	if err != nil {
		return err
	}
	return w.store.FinishTrustTest(ctx, gen.FinishTrustTestParams{ID: t.ID, Status: status, Message: message, Samples: raw})
}

type resignWorker struct {
	river.WorkerDefaults[Resign]
	p *pipeline.Pipeline
}

func (w *resignWorker) Timeout(*river.Job[Resign]) time.Duration { return 4 * time.Hour }

func (w *resignWorker) Work(ctx context.Context, _ *river.Job[Resign]) error {
	if err := w.p.Resign(ctx); err != nil {
		return errors.New(registry.Reason(err))
	}
	return nil
}

type reconcileWorker struct {
	river.WorkerDefaults[Reconcile]
	store *db.Store
	p     *pipeline.Pipeline
}

func (w *reconcileWorker) Timeout(*river.Job[Reconcile]) time.Duration { return 4 * time.Hour }

func (w *reconcileWorker) Work(ctx context.Context, _ *river.Job[Reconcile]) error {
	keys, err := w.store.KeysToWarn(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		slog.WarnContext(ctx, "a signing key expires soon", "key", k.Name, "expires", k.NotAfter, "state", k.State)
	}
	if err := w.p.Reconcile(ctx); err != nil {
		return errors.New(registry.Reason(err))
	}
	return w.p.Resign(ctx)
}

// record writes the push history, in the transaction that finishes the item.
// What did not change is not repeated at every scheduled run.
func record(ctx context.Context, q *gen.Queries, a ProcessItem, out pipeline.Outcome) error {
	item, err := q.RunItem(ctx, gen.RunItemParams{RunID: a.RunID, Repository: a.Repository, Tag: a.Tag})
	if err != nil {
		return err
	}
	r, err := q.RunRule(ctx, a.RunID)
	if err != nil {
		return err
	}
	reg, err := q.RegistryByID(ctx, r.RegistryID)
	if err != nil {
		return err
	}
	p := gen.AddPushParams{ProjectID: r.ProjectID, RegistryID: reg.ID, Registry: reg.Alias, Repository: a.Repository, Tag: a.Tag, Source: item.Digest, RunID: a.RunID}
	if out.Push != nil {
		if !out.Push.Changed {
			return nil
		}
		p.Result, p.Destination, p.Digest, p.KeyName, p.Signature = "pushed", out.Push.Destination, out.Push.Digest, out.Push.Key, out.Push.Signature
		p.Upstream, p.Repackaged = out.Push.Upstream, out.Push.Repackaged
		return q.AddPush(ctx, p)
	}
	p.Result, p.Reason = "not_pushed", out.Status+": "+out.Message
	last, err := q.LastPush(ctx, gen.LastPushParams{ProjectID: p.ProjectID, RegistryID: p.RegistryID, Repository: p.Repository, Tag: p.Tag})
	if err != nil && !db.IsNotFound(err) {
		return err
	}
	if err == nil && last.Result == p.Result && last.Reason == p.Reason && last.Source == p.Source {
		return nil
	}
	return q.AddPush(ctx, p)
}
