// SPDX-License-Identifier: Apache-2.0

package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/registry"
	"ocisync/internal/rules"
	"ocisync/internal/schedule"
)

const (
	queueSync     = "sync"
	dispatchEvery = 30 * time.Second
	dispatchBatch = 100
	syncAttempts  = 3
)

// SyncRule runs one rule. Only the rule makes it unique, so a rule never has two
// runs at once.
type SyncRule struct {
	RuleID uuid.UUID `json:"ruleId" river:"unique"`
	RunID  uuid.UUID `json:"runId"`
}

func (SyncRule) Kind() string { return "sync_rule" }
func (SyncRule) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueSync, MaxAttempts: syncAttempts, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

// ErrAlreadyRunning means the rule has a run in progress.
var ErrAlreadyRunning = errors.New("this rule is already running")

// Enqueue queues one run in the caller's transaction.
func Enqueue(ctx context.Context, c *Client, tx pgx.Tx, q *gen.Queries, r gen.Rule, trigger, by string) (uuid.UUID, error) {
	id := uuid.New()
	res, err := c.InsertTx(ctx, tx, SyncRule{RuleID: r.ID, RunID: id}, nil)
	if err != nil {
		return id, err
	}
	if res.UniqueSkippedAsDuplicate {
		return id, ErrAlreadyRunning
	}
	return id, q.CreateRun(ctx, gen.CreateRunParams{ID: id, RuleID: r.ID, RuleVersion: r.Version, Trigger: trigger, RequestedBy: by})
}

// Dispatch looks for due rules. River's elected leader enqueues it; row locks
// keep two dispatchers from claiming the same rule all the same.
type Dispatch struct{}

func (Dispatch) Kind() string { return "dispatch" }
func (Dispatch) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, Priority: 1, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

type dispatchWorker struct {
	river.WorkerDefaults[Dispatch]
	store *db.Store
	now   func() time.Time
}

func (w *dispatchWorker) Work(ctx context.Context, _ *river.Job[Dispatch]) error {
	client := river.ClientFromContext[pgx.Tx](ctx)
	for {
		n, err := DispatchDue(ctx, w.store, client, w.now())
		if err != nil || n < dispatchBatch {
			return err
		}
	}
}

// DispatchDue queues every due rule once and schedules its next run from now.
// However many runs were missed, they are caught up by this single one.
func DispatchDue(ctx context.Context, store *db.Store, client *Client, now time.Time) (int, error) {
	n := 0
	err := store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) error {
		due, err := q.DueRules(ctx, gen.DueRulesParams{Now: now, MaxRows: dispatchBatch})
		if err != nil {
			return err
		}
		n = len(due)
		for _, r := range due {
			s, err := schedule.Parse(r.Cron)
			if err != nil {
				// One bad row must not stop every other rule.
				slog.ErrorContext(ctx, "rule has an invalid schedule", "rule", r.ID, "error", err)
				later := now.Add(time.Hour)
				if err := q.SetNextRun(ctx, gen.SetNextRunParams{ID: r.ID, NextRunAt: &later}); err != nil {
					return err
				}
				continue
			}
			if _, err := Enqueue(ctx, client, tx, q, r, "schedule", ""); errors.Is(err, ErrAlreadyRunning) {
				slog.WarnContext(ctx, "run skipped: the previous one is still going", "rule", r.ID)
			} else if err != nil {
				return err
			}
			next := s.Next(now)
			if err := q.SetNextRun(ctx, gen.SetNextRunParams{ID: r.ID, NextRunAt: &next}); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

type syncWorker struct {
	river.WorkerDefaults[SyncRule]
	store *db.Store
	conn  *registry.Connector
	now   func() time.Time
	// process turns on what follows: pulling, scanning and the gate.
	process bool
}

func (w *syncWorker) Timeout(*river.Job[SyncRule]) time.Duration { return 30 * time.Minute }

// waitError asks to continue later, when the pull limit allows.
type waitError struct{ d time.Duration }

func (e waitError) Error() string { return "waiting for the registry's pull limit" }

func (w *syncWorker) Work(ctx context.Context, job *river.Job[SyncRule]) error {
	n, err := w.store.StartRun(ctx, job.Args.RunID)
	if err != nil || n == 0 {
		return err // n == 0: the run is finished or its rule was deleted
	}
	items, seen, err := w.resolve(ctx, job.Args.RuleID)
	var wait waitError
	var fail *registry.Failure
	switch {
	case err == nil:
		return w.finish(ctx, job.Args.RunID, items, seen)
	case errors.As(err, &wait):
		if err := w.store.WaitRun(ctx, gen.WaitRunParams{ID: job.Args.RunID, Message: wait.Error()}); err != nil {
			return err
		}
		return river.JobSnooze(wait.d)
	case ctx.Err() != nil:
		return errors.New("interrupted") // shutdown or timeout: River retries
	case errors.As(err, &fail) && fail.Status != "error", job.Attempt >= job.MaxAttempts:
		slog.WarnContext(ctx, "rule failed", "rule", job.Args.RuleID, "reason", registry.Reason(err))
		_, err := w.store.FinishRun(ctx, gen.FinishRunParams{ID: job.Args.RunID, Status: "failed", Message: registry.Reason(err), TagsSeen: int32(seen)})
		return err
	}
	// River stores this text, so it must be safe to keep.
	return errors.New(registry.Reason(err))
}

// finish stores what was selected and queues the next stage, all or nothing.
func (w *syncWorker) finish(ctx context.Context, run uuid.UUID, items []gen.SyncItem, seen int) error {
	return w.store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) error {
		var n int64
		var err error
		if w.process && len(items) > 0 {
			n, err = q.StartProcessing(ctx, gen.StartProcessingParams{ID: run, TagsSeen: int32(seen)})
		} else {
			status := "resolved"
			if w.process {
				status = "done"
			}
			n, err = q.FinishRun(ctx, gen.FinishRunParams{ID: run, Status: status, TagsSeen: int32(seen)})
		}
		if err != nil || n == 0 {
			return err
		}
		p := gen.AddItemsParams{RunID: run}
		for _, i := range items {
			p.Repositories, p.Tags, p.Digests = append(p.Repositories, i.Repository), append(p.Tags, i.Tag), append(p.Digests, i.Digest)
		}
		if err := q.AddItems(ctx, p); err != nil || !w.process {
			return err
		}
		return enqueueItems(ctx, tx, run, items)
	})
}

func (w *syncWorker) resolve(ctx context.Context, ruleID uuid.UUID) (items []gen.SyncItem, seen int, err error) {
	r, err := w.store.RuleByID(ctx, ruleID)
	if err != nil {
		return nil, 0, err
	}
	// Checked at run time too: it may have been withdrawn since the rule was saved.
	reg, err := w.store.UsableRegistry(ctx, gen.UsableRegistryParams{ProjectID: r.ProjectID, ID: r.RegistryID})
	if db.IsNotFound(err) {
		return nil, 0, &registry.Failure{Status: "denied", Message: "the registry is disabled, or this project no longer allows it"}
	} else if err != nil {
		return nil, 0, err
	}
	filter, err := rules.Decode(r.Filter)
	if err != nil {
		return nil, 0, err
	}
	compiled, err := filter.Compile()
	if err != nil {
		return nil, 0, &registry.Failure{Status: "denied", Message: err.Error()}
	}
	res, err := w.conn.Resolve(ctx, reg)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if hosts := res.Hosts(); len(hosts) > 0 {
			if e := w.store.AddRegistryHosts(context.WithoutCancel(ctx), gen.AddRegistryHostsParams{RegistryID: reg.ID, Hosts: hosts}); e != nil {
				slog.ErrorContext(ctx, "recording hosts failed", "error", e)
			}
		}
	}()

	repositories := []string{r.Repository}
	if r.RepositoryRegex {
		all, err := res.Repositories(ctx)
		if err != nil {
			return nil, 0, err
		}
		if repositories, err = rules.MatchRepositories(r.Repository, all); err != nil {
			return nil, 0, &registry.Failure{Status: "denied", Message: err.Error()}
		}
	}
	for _, name := range repositories {
		tags, err := res.Tags(ctx, name)
		if err != nil {
			// The editor should learn what the run found out.
			var f *registry.Failure
			if errors.As(err, &f) {
				if e := w.store.SaveTagFailure(ctx, gen.SaveTagFailureParams{RegistryID: reg.ID, Repository: name, Status: f.Status, Message: f.Message}); e != nil {
					return nil, seen, e
				}
			}
			return nil, seen, err
		}
		seen += len(tags)
		if err := w.store.SaveTags(ctx, gen.SaveTagsParams{RegistryID: reg.ID, Repository: name, Tags: tags}); err != nil {
			return nil, seen, err
		}
		digests := map[string]string{}
		digest := func(tag string) (string, error) {
			if d := digests[tag]; d != "" {
				return d, nil
			}
			d, err := res.Digest(ctx, name, tag)
			digests[tag] = d
			return d, err
		}
		age := func(tag string) (time.Time, error) {
			d, err := digest(tag)
			if err != nil {
				return time.Time{}, err
			}
			return w.created(ctx, res, reg, name, tag, d)
		}
		out, err := compiled.Evaluate(tags, w.now(), age)
		if err != nil {
			return nil, seen, err
		}
		if len(items)+len(out.Matched) > rules.MaxMatched {
			return nil, seen, &registry.Failure{Status: "denied", Message: fmt.Sprintf("the rule selects more than %d tags; narrow it", rules.MaxMatched)}
		}
		for _, m := range out.Matched {
			if m.Digest == "" {
				if m.Digest, err = digest(m.Tag); err != nil {
					return nil, seen, err
				}
			}
			items = append(items, gen.SyncItem{Repository: name, Tag: m.Tag, Digest: m.Digest})
		}
	}
	return items, seen, nil
}

// created caches build dates by digest, because looking one up costs a pull.
func (w *syncWorker) created(ctx context.Context, res *registry.Resolver, reg gen.Registry, name, tag, digest string) (time.Time, error) {
	at, err := w.store.ImageCreated(ctx, gen.ImageCreatedParams{RegistryID: reg.ID, Repository: name, Digest: digest})
	if err == nil || !db.IsNotFound(err) {
		return at, err
	}
	if reg.Type == registry.OCI {
		wait, err := registry.TakePull(ctx, w.store, reg.ID, reg.RateLimitPerHour)
		if err != nil {
			return at, err
		}
		if wait > 0 {
			return at, waitError{wait}
		}
	}
	if at, err = res.Created(ctx, name, tag, digest); err != nil {
		return at, err
	}
	return at, w.store.SaveImageCreated(ctx, gen.SaveImageCreatedParams{RegistryID: reg.ID, Repository: name, Digest: digest, Created: at})
}
