// SPDX-License-Identifier: Apache-2.0

package jobs

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"ocisync/internal/cache"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/notify"
	"ocisync/internal/pipeline"
	"ocisync/internal/registry"
	"ocisync/internal/vulndb"
)

const (
	queueItems = "items" // pulls and scans
	queueFeeds = "feeds" // long, one at a time
)

// ProcessItem pulls, scans, gates, signs and pushes one tag of a run.
type ProcessItem struct {
	RunID      uuid.UUID `json:"runId"`
	Repository string    `json:"repository"`
	Tag        string    `json:"tag"`
}

func (ProcessItem) Kind() string { return "process_item" }
func (ProcessItem) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueItems, MaxAttempts: 3, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

// MirrorFeeds updates the vulnerability databases, then rescans.
type MirrorFeeds struct {
	// IfDue skips the work when every feed was checked lately.
	IfDue bool `json:"ifDue,omitempty"`
}

func (MirrorFeeds) Kind() string { return "mirror_feeds" }
func (MirrorFeeds) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueFeeds, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

// CleanCache applies retention and quota, or purges.
type CleanCache struct {
	Purge bool `json:"purge"`
}

func (CleanCache) Kind() string { return "clean_cache" }
func (CleanCache) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

// Work is what the builder needs beyond the registry: nil turns processing off.
type Work struct {
	Pipeline *pipeline.Pipeline
	Feeds    *vulndb.Mirror
	Cache    *cache.Cache
	Notify   *notify.Sender
	// Endpoints records the hosts contacted, for the firewall allowlist.
	Endpoints func(context.Context) error
}

// enqueueItems queues the next stage of a run, in the transaction that stored
// its items.
func enqueueItems(ctx context.Context, tx pgx.Tx, run uuid.UUID, items []gen.SyncItem) error {
	client := river.ClientFromContext[pgx.Tx](ctx)
	params := make([]river.InsertManyParams, 0, len(items))
	for _, i := range items {
		params = append(params, river.InsertManyParams{Args: ProcessItem{RunID: run, Repository: i.Repository, Tag: i.Tag}})
	}
	if len(params) == 0 {
		return nil
	}
	_, err := client.InsertManyTx(ctx, tx, params)
	return err
}

type itemWorker struct {
	river.WorkerDefaults[ProcessItem]
	store *db.Store
	p     *pipeline.Pipeline
}

func (w *itemWorker) Timeout(*river.Job[ProcessItem]) time.Duration { return 2 * time.Hour }

func (w *itemWorker) Work(ctx context.Context, job *river.Job[ProcessItem]) error {
	a := job.Args
	item, err := w.store.RunItem(ctx, gen.RunItemParams{RunID: a.RunID, Repository: a.Repository, Tag: a.Tag})
	if db.IsNotFound(err) || (err == nil && item.Status != "pending") {
		return nil // the rule was deleted, or this is done
	} else if err != nil {
		return err
	}
	out, err := w.p.Process(ctx, a.RunID, a.Repository, a.Tag)
	var wait pipeline.Wait
	switch {
	case errors.As(err, &wait):
		if err := w.store.NoteItem(ctx, gen.NoteItemParams{RunID: a.RunID, Repository: a.Repository, Tag: a.Tag, Message: wait.Reason}); err != nil {
			return err
		}
		return river.JobSnooze(wait.For)
	case err != nil && ctx.Err() != nil:
		return errors.New("interrupted")
	case err != nil && job.Attempt < job.MaxAttempts:
		slog.WarnContext(ctx, "item failed, will retry", "repository", a.Repository, "tag", a.Tag, "reason", registry.Reason(err))
		return errors.New(registry.Reason(err))
	case err != nil:
		out = pipeline.Outcome{Status: "failed", Message: registry.Reason(err)}
	}
	return w.store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) error {
		if out.Status == "blocked" {
			if err := postBlocked(ctx, tx, q, a, out.Blocking); err != nil {
				return err
			}
		}
		if _, err := q.FinishItem(ctx, gen.FinishItemParams{RunID: a.RunID, Repository: a.Repository, Tag: a.Tag,
			Status: out.Status, Message: out.Message, Blocking: out.Blocking}); err != nil {
			return err
		}
		if err := record(ctx, q, a, out); err != nil {
			return err
		}
		// Two items finishing together must not each see the other as pending.
		if err := q.LockRun(ctx, a.RunID); err != nil {
			return err
		}
		_, err := q.FinishProcessing(ctx, a.RunID)
		return err
	})
}

type feedsWorker struct {
	river.WorkerDefaults[MirrorFeeds]
	w Work
}

func (w *feedsWorker) Timeout(*river.Job[MirrorFeeds]) time.Duration { return 4 * time.Hour }

// feedsDue says whether a feed was never checked, or missed its turn because the
// builder was not running.
func feedsDue(feeds []gen.VulnFeed, now time.Time) bool {
	return slices.ContainsFunc(feeds, func(f gen.VulnFeed) bool {
		return f.Enabled && (f.CheckedAt == nil || now.Sub(*f.CheckedAt) > feedsEvery+30*time.Minute)
	})
}

const feedsEvery = 6 * time.Hour

func (w *feedsWorker) Work(ctx context.Context, job *river.Job[MirrorFeeds]) error {
	if job.Args.IfDue {
		feeds, err := w.w.Feeds.Store.ListFeeds(ctx)
		if err != nil || !feedsDue(feeds, time.Now()) {
			return err
		}
	}
	err := w.w.Feeds.Run(ctx)
	if w.w.Endpoints != nil {
		if err := w.w.Endpoints(ctx); err != nil {
			return err
		}
	}
	if err != nil {
		return errors.New(registry.Reason(err))
	}
	if err := w.w.Pipeline.RescanAll(ctx); err != nil {
		return errors.New(registry.Reason(err))
	}
	return nil
}

type cacheWorker struct {
	river.WorkerDefaults[CleanCache]
	cache *cache.Cache
}

func (w *cacheWorker) Work(ctx context.Context, job *river.Job[CleanCache]) error {
	if job.Args.Purge {
		return w.cache.Purge(ctx)
	}
	return w.cache.Cleanup(ctx)
}
