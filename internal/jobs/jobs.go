// SPDX-License-Identifier: Apache-2.0

// Package jobs defines the background work. The API only inserts jobs; the
// builder runs them, because only it may reach upstream and decrypt secrets.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/registry"
	"ocisync/internal/schedule"
)

const (
	queueControl = "control" // short, interactive work

	// TestDeadline is when a connection test that never reported has failed.
	TestDeadline = 3 * time.Minute
)

// Job arguments are stored in clear text, so they hold only identifiers.

type RegistryTest struct {
	TestID uuid.UUID `json:"testId"`
}

func (RegistryTest) Kind() string { return "registry_test" }
func (RegistryTest) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, Priority: 1}
}

type FetchTags struct {
	RegistryID uuid.UUID `json:"registryId"`
	Repository string    `json:"repository"`
}

func (FetchTags) Kind() string { return "fetch_tags" }

// InsertOpts makes concurrent requests for the same list share one job.
func (FetchTags) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, Priority: 2, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

var activeStates = []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning,
	rivertype.JobStateRetryable, rivertype.JobStateScheduled}

type Cleanup struct{}

func (Cleanup) Kind() string { return "cleanup" }
func (Cleanup) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 1, Priority: 4}
}

type Client = river.Client[pgx.Tx]

// NewInserter is the API's client: it can insert jobs but runs none.
func NewInserter(pool *pgxpool.Pool) (*Client, error) {
	return river.NewClient(riverpgxv5.New(pool), &river.Config{Logger: quiet()})
}

// NewBuilder is the builder's client. Start it to run jobs.
func NewBuilder(store *db.Store, conn *registry.Connector, work *Work) (*Client, error) {
	w := river.NewWorkers()
	river.AddWorker(w, &testWorker{store: store, conn: conn})
	river.AddWorker(w, &tagsWorker{store: store, conn: conn})
	river.AddWorker(w, &cleanupWorker{store: store})
	river.AddWorker(w, &dispatchWorker{store: store, now: time.Now})
	river.AddWorker(w, &syncWorker{store: store, conn: conn, now: time.Now, process: work != nil})
	queues := map[string]river.QueueConfig{queueControl: {MaxWorkers: 8}, queueSync: {MaxWorkers: 4}}
	periodic := []*river.PeriodicJob{
		river.NewPeriodicJob(river.PeriodicInterval(dispatchEvery),
			func() (river.JobArgs, *river.InsertOpts) { return Dispatch{}, nil }, &river.PeriodicJobOpts{RunOnStart: true}),
		river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
			func() (river.JobArgs, *river.InsertOpts) { return Cleanup{}, nil }, &river.PeriodicJobOpts{RunOnStart: true}),
	}
	if work != nil {
		river.AddWorker(w, &itemWorker{store: store, p: work.Pipeline})
		river.AddWorker(w, &feedsWorker{w: *work})
		river.AddWorker(w, &cacheWorker{cache: work.Cache})
		river.AddWorker(w, &notifyWorker{store: store, sender: work.Notify})
		river.AddWorker(w, &remindWorker{store: store, now: time.Now})
		river.AddWorker(w, &signingTestWorker{store: store, p: work.Pipeline})
		river.AddWorker(w, &trustTestWorker{store: store, p: work.Pipeline})
		river.AddWorker(w, &resignWorker{p: work.Pipeline})
		river.AddWorker(w, &reconcileWorker{store: store, p: work.Pipeline})
		queues[queueItems], queues[queueFeeds] = river.QueueConfig{MaxWorkers: 4}, river.QueueConfig{MaxWorkers: 1}
		periodic = append(periodic,
			river.NewPeriodicJob(every("0 */6 * * *"), func() (river.JobArgs, *river.InsertOpts) { return MirrorFeeds{}, nil }, nil),
			// The first time, and after the builder was down.
			river.NewPeriodicJob(river.PeriodicInterval(time.Hour), func() (river.JobArgs, *river.InsertOpts) { return MirrorFeeds{IfDue: true}, nil }, &river.PeriodicJobOpts{RunOnStart: true}),
			river.NewPeriodicJob(every("30 5 * * *"), func() (river.JobArgs, *river.InsertOpts) { return Reconcile{}, nil }, nil),
			river.NewPeriodicJob(every("0 8 * * *"), func() (river.JobArgs, *river.InsertOpts) { return Remind{}, nil }, nil),
			river.NewPeriodicJob(every("0 7 * * *"), func() (river.JobArgs, *river.InsertOpts) { return CleanCache{}, nil }, nil))
	}
	return river.NewClient(riverpgxv5.New(store.Pool), &river.Config{
		Logger:       quiet(),
		Workers:      w,
		Queues:       queues,
		PeriodicJobs: periodic,
		// A scan may run for long. River must not think the job was lost.
		RescueStuckJobsAfter: 5 * time.Hour,
	})
}

// every turns a fixed cron expression into a River schedule, in UTC.
func every(expr string) river.PeriodicSchedule {
	s, err := schedule.Parse(expr)
	if err != nil {
		panic(err) // the expressions are constants above
	}
	return s
}

func quiet() *slog.Logger {
	return slog.New(levelFloor{slog.Default().Handler()})
}

// levelFloor drops River's informational chatter.
type levelFloor struct{ slog.Handler }

func (h levelFloor) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelWarn && h.Handler.Enabled(ctx, l)
}

type testWorker struct {
	river.WorkerDefaults[RegistryTest]
	store *db.Store
	conn  *registry.Connector
}

func (w *testWorker) Timeout(*river.Job[RegistryTest]) time.Duration { return 2 * time.Minute }

func (w *testWorker) Work(ctx context.Context, job *river.Job[RegistryTest]) error {
	t, err := w.store.RegistryTestByID(ctx, job.Args.TestID)
	if err != nil {
		return err
	}
	conn, err := registry.Decode(t.Connection)
	if err != nil {
		return err
	}
	// Leave time to record the result even when the test itself times out.
	tctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	steps, hosts, ok := w.conn.Test(tctx, conn, t.SecretID, t.SampleRepo)
	raw, err := json.Marshal(steps)
	if err != nil {
		return err
	}
	status := "failed"
	if ok {
		status = "passed"
	}
	if hosts == nil {
		hosts = []string{}
	}
	return w.store.FinishRegistryTest(ctx, gen.FinishRegistryTestParams{ID: t.ID, Status: status, Steps: raw, Hosts: hosts})
}

type tagsWorker struct {
	river.WorkerDefaults[FetchTags]
	store *db.Store
	conn  *registry.Connector
}

func (w *tagsWorker) Timeout(*river.Job[FetchTags]) time.Duration { return 3 * time.Minute }

func (w *tagsWorker) Work(ctx context.Context, job *river.Job[FetchTags]) error {
	id, repository := job.Args.RegistryID, job.Args.Repository
	r, err := w.store.RegistryByID(ctx, id)
	if db.IsNotFound(err) || (err == nil && !r.Enabled) {
		return nil // deleted or disabled since
	} else if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	tags, hosts, err := w.conn.Tags(tctx, r, repository)
	if len(hosts) > 0 {
		if err := w.store.AddRegistryHosts(ctx, gen.AddRegistryHostsParams{RegistryID: id, Hosts: hosts}); err != nil {
			return err
		}
	}
	if err == nil {
		return w.store.SaveTags(ctx, gen.SaveTagsParams{RegistryID: id, Repository: repository, Tags: tags})
	}
	status, message := "error", registry.Reason(err)
	var f *registry.Failure
	if errors.As(err, &f) {
		status = f.Status
	}
	slog.WarnContext(ctx, "tag listing failed", "registry", r.Alias, "repository", repository, "status", status, "reason", message)
	return w.store.SaveTagFailure(ctx, gen.SaveTagFailureParams{RegistryID: id, Repository: repository, Status: status, Message: message})
}

type cleanupWorker struct {
	river.WorkerDefaults[Cleanup]
	store *db.Store
}

func (w *cleanupWorker) Work(ctx context.Context, _ *river.Job[Cleanup]) error {
	// Tests first: they hold references to secrets.
	for _, step := range []func(context.Context) (int64, error){w.store.DeleteOldRegistryTests, w.store.DeleteUnusedSecrets,
		w.store.DeleteOldPulls, w.store.DeleteOldTags, w.store.FailLostRuns, w.store.FailLostItems,
		w.store.FinishAllProcessed, w.store.DeleteOldRuns, w.store.DeleteOldScans, w.store.DeleteOldManifests,
		w.store.DeleteOldNotifications, w.store.DeleteOldSigningTests, w.store.DeleteOldTrustTests} {
		if _, err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}
