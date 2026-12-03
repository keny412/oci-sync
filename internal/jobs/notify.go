// SPDX-License-Identifier: Apache-2.0

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/notify"
	"ocisync/internal/risk"
)

// Notify sends one notification from the outbox.
type Notify struct {
	ID uuid.UUID `json:"id"`
}

func (Notify) Kind() string { return "notify" }
func (Notify) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 5, Priority: 3}
}

// Post puts a notification in the outbox, in the transaction of its event. It
// does nothing when the project did not subscribe to it.
func Post(ctx context.Context, c *Client, tx pgx.Tx, q *gen.Queries, project gen.Project, event, title, text string) error {
	raw, err := json.Marshal(notify.Body{Project: project.DisplayName, Title: title, Text: text})
	if err != nil {
		return err
	}
	id, err := q.AddNotification(ctx, gen.AddNotificationParams{ProjectID: project.ID, Event: event, Body: raw})
	if db.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	_, err = c.InsertTx(ctx, tx, Notify{ID: id}, nil)
	return err
}

type notifyWorker struct {
	river.WorkerDefaults[Notify]
	store  *db.Store
	sender *notify.Sender
}

func (w *notifyWorker) Timeout(*river.Job[Notify]) time.Duration { return time.Minute }

func (w *notifyWorker) Work(ctx context.Context, job *river.Job[Notify]) error {
	n, err := w.store.Notification(ctx, job.Args.ID)
	if db.IsNotFound(err) || err == nil && n.SentAt != nil {
		return nil
	} else if err != nil {
		return err
	}
	if err := w.sender.Send(ctx, n); err != nil {
		slog.WarnContext(ctx, "notification failed", "event", n.Event, "reason", err.Error())
		if e := w.store.FailNotification(ctx, gen.FailNotificationParams{ID: n.ID, Message: err.Error()}); e != nil {
			return e
		}
		return err
	}
	return w.store.FinishNotification(ctx, gen.FinishNotificationParams{ID: n.ID})
}

// Remind warns about acceptances that expire soon.
type Remind struct{}

func (Remind) Kind() string { return "remind" }
func (Remind) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueControl, MaxAttempts: 3, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: activeStates}}
}

type remindWorker struct {
	river.WorkerDefaults[Remind]
	store *db.Store
	now   func() time.Time
}

func (w *remindWorker) Work(ctx context.Context, _ *river.Job[Remind]) error {
	return SendReminders(ctx, w.store, river.ClientFromContext[pgx.Tx](ctx), w.now())
}

// SendReminders posts one message per project, 30 and 7 days ahead. The nearer
// reminder goes first and makes the earlier one pointless.
func SendReminders(ctx context.Context, store *db.Store, c *Client, now time.Time) error {
	today := risk.Day(now)
	for _, days := range []int32{7, 30} {
		rows, err := store.ExpiringRisks(ctx, gen.ExpiringRisksParams{Today: today, Days: days})
		if err != nil {
			return err
		}
		by := map[uuid.UUID][]gen.RiskEntry{}
		for _, r := range rows {
			by[r.ProjectID] = append(by[r.ProjectID], r)
		}
		for id, list := range by {
			err := store.InTxRaw(ctx, func(tx pgx.Tx, q *gen.Queries) error {
				p, err := q.ProjectByID(ctx, id)
				if err != nil {
					return err
				}
				var lines []string
				for _, e := range list {
					n, err := q.AddReminder(ctx, gen.AddReminderParams{EntryID: e.ID, Days: days})
					if err != nil {
						return err
					}
					if n == 1 {
						lines = append(lines, fmt.Sprintf("%s  %s  %s/%s  %s %s", e.ExpiresOn.Format(time.DateOnly), e.Vuln, e.Registry, e.Repository, e.Package, e.Version))
					}
				}
				if len(lines) == 0 {
					return nil
				}
				return Post(ctx, c, tx, q, p, notify.RiskExpiring, fmt.Sprintf("%d accepted risk(s) expire within %d days", len(lines), days),
					"Renew them, or the images they cover will no longer be pushed.\n\n"+strings.Join(lines, "\n"))
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// postBlocked tells a project that a tag is newly blocked. Repeating it at
// every scheduled run would only teach people to ignore it.
func postBlocked(ctx context.Context, tx pgx.Tx, q *gen.Queries, a ProcessItem, blocking int32) error {
	r, err := q.RunRule(ctx, a.RunID)
	if err != nil {
		return err
	}
	prev, err := q.PreviousItem(ctx, gen.PreviousItemParams{RuleID: r.ID, RunID: a.RunID, Repository: a.Repository, Tag: a.Tag})
	if err != nil && !db.IsNotFound(err) {
		return err
	}
	if err == nil && prev.Status == "blocked" && prev.Blocking >= blocking {
		return nil
	}
	p, err := q.ProjectByID(ctx, r.ProjectID)
	if err != nil {
		return err
	}
	return Post(ctx, river.ClientFromContext[pgx.Tx](ctx), tx, q, p, notify.ImageBlocked, a.Repository+":"+a.Tag+" is blocked",
		fmt.Sprintf("%d Critical or High finding(s) need an accepted risk before %s:%s can be pushed.", blocking, a.Repository, a.Tag))
}
