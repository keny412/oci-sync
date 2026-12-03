// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"ocisync/internal/db"
	"ocisync/internal/db/gen"
)

// SlotLease is how long a pull slot survives without being renewed, so a
// crashed builder cannot hold one forever.
const SlotLease = 2 * time.Minute

// TakePull counts one pull against the registry's hourly limit. When the limit
// is reached it returns how long to wait. It counts over a sliding hour, so a
// burst at a boundary cannot double the rate.
func TakePull(ctx context.Context, s *db.Store, registry uuid.UUID, perHour int32) (wait time.Duration, err error) {
	if perHour <= 0 {
		return 0, nil
	}
	err = s.InTx(ctx, func(q *gen.Queries) error {
		if err := q.LockLimits(ctx, registry); err != nil {
			return err
		}
		w, err := q.PullWindow(ctx, registry)
		if err != nil {
			return err
		}
		if w.Used >= int64(perHour) {
			wait = max(time.Until(w.FreesAt), time.Second)
			return nil
		}
		return q.LogPull(ctx, registry)
	})
	return wait, err
}

func lease() pgtype.Interval {
	return pgtype.Interval{Microseconds: SlotLease.Microseconds(), Valid: true}
}

// TakeSlot claims one of the registry's parallel pulls. ok is false when all
// are busy.
func TakeSlot(ctx context.Context, s *db.Store, registry uuid.UUID, maxParallel int32) (slot uuid.UUID, ok bool, err error) {
	err = s.InTx(ctx, func(q *gen.Queries) error {
		if err := q.LockLimits(ctx, registry); err != nil {
			return err
		}
		n, err := q.CountSlots(ctx, registry)
		if err != nil || n >= int64(maxParallel) {
			return err
		}
		slot, err = q.TakeSlot(ctx, gen.TakeSlotParams{RegistryID: registry, Lease: lease()})
		ok = err == nil
		return err
	})
	return slot, ok, err
}

// RenewSlot extends a slot. It returns false when the lease was already lost,
// in which case the caller must stop pulling.
func RenewSlot(ctx context.Context, s *db.Store, slot uuid.UUID) (bool, error) {
	n, err := s.RenewSlot(ctx, gen.RenewSlotParams{ID: slot, Lease: lease()})
	return n == 1, err
}
