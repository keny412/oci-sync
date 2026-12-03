// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"net/mail"
	"slices"
	"strings"

	"github.com/google/uuid"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/notify"
	"ocisync/internal/pipeline"
	"ocisync/internal/policy"
)

func fromPolicy(p oas.Policy) policy.Policy {
	return policy.Policy{MediumFrom: p.MediumFrom, HighFrom: p.HighFrom, CriticalFrom: p.CriticalFrom, MaxMonthsLow: p.MaxMonthsLow, MaxMonthsMedium: p.MaxMonthsMedium,
		MaxMonthsHigh: p.MaxMonthsHigh, SecondForKEV: p.SecondForKev, SecondForCritical: p.SecondForCritical, BlockUnscannable: p.BlockUnscannable}
}

func toPolicy(p policy.Policy) oas.Policy {
	return oas.Policy{MediumFrom: p.MediumFrom, HighFrom: p.HighFrom, CriticalFrom: p.CriticalFrom, MaxMonthsLow: p.MaxMonthsLow, MaxMonthsMedium: p.MaxMonthsMedium,
		MaxMonthsHigh: p.MaxMonthsHigh, SecondForKev: p.SecondForKEV, SecondForCritical: p.SecondForCritical, BlockUnscannable: p.BlockUnscannable}
}

func (s *server) GetPlatformPolicy(ctx context.Context, _ oas.GetPlatformPolicyRequestObject) (oas.GetPlatformPolicyResponseObject, error) {
	set, err := s.Store.PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	p, err := pipeline.PlatformPolicy(set)
	return oas.GetPlatformPolicy200JSONResponse{Policy: toPolicy(p), Rating: oas.Rating{IgnoreCopiedScores: set.IgnoreCopiedScores, UnratedMedium: set.UnratedMedium}}, err
}

func (s *server) SetPlatformPolicy(ctx context.Context, r oas.SetPlatformPolicyRequestObject) (oas.SetPlatformPolicyResponseObject, error) {
	next := fromPolicy(r.Body.Policy)
	if err := next.ValidatePlatform(); err != nil {
		return nil, unprocessable("invalid_policy", err.Error())
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	err = audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		set, err := q.LockPlatformSettings(ctx)
		if err != nil {
			return nil, err
		}
		old, err := pipeline.PlatformPolicy(set)
		if err != nil {
			return nil, err
		}
		was := oas.Rating{IgnoreCopiedScores: set.IgnoreCopiedScores, UnratedMedium: set.UnratedMedium}
		if old == next && was == r.Body.Rating {
			return nil, nil
		}
		if err := q.SetPlatformPolicy(ctx, raw); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "policy.platform_set", Target: "platform", Before: audit.State{"policy": old, "rating": was}, After: audit.State{"policy": next, "rating": r.Body.Rating}},
			q.SetRating(ctx, gen.SetRatingParams{IgnoreCopiedScores: r.Body.Rating.IgnoreCopiedScores, UnratedMedium: r.Body.Rating.UnratedMedium})
	})
	if err != nil {
		return nil, err
	}
	return oas.SetPlatformPolicy204Response{}, nil
}

func (s *server) GetProjectPolicy(ctx context.Context, r oas.GetProjectPolicyRequestObject) (oas.GetProjectPolicyResponseObject, error) {
	set, err := s.Store.PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	platform, err := pipeline.PlatformPolicy(set)
	if err != nil {
		return nil, err
	}
	pr, err := s.Store.ProjectByID(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	own, err := policy.Decode(pr.Policy)
	if err != nil {
		return nil, err
	}
	out := oas.GetProjectPolicy200JSONResponse{Platform: toPolicy(platform), Effective: toPolicy(policy.Effective(platform, own))}
	if own != nil {
		v := toPolicy(*own)
		out.Project = &v
	}
	return out, nil
}

func (s *server) setProjectPolicy(ctx context.Context, project uuid.UUID, next *policy.Policy) error {
	return audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		pr, err := lockActive(ctx, q, project)
		if err != nil {
			return nil, err
		}
		set, err := q.LockPlatformSettings(ctx)
		if err != nil {
			return nil, err
		}
		platform, err := pipeline.PlatformPolicy(set)
		if err != nil {
			return nil, err
		}
		old, err := policy.Decode(pr.Policy)
		if err != nil {
			return nil, err
		}
		e := &audit.Entry{Project: &project, Action: "policy.project_set", Target: pr.Slug}
		if old != nil {
			e.Before = *old
		}
		var raw []byte
		if next != nil {
			if err := next.Validate(); err != nil {
				return nil, unprocessable("invalid_policy", err.Error())
			}
			if err := next.Stricter(platform); err != nil {
				return nil, unprocessable("not_stricter", err.Error())
			}
			e.After = *next
			if raw, err = json.Marshal(next); err != nil {
				return nil, err
			}
		}
		if old == nil && next == nil || old != nil && next != nil && *old == *next {
			return nil, nil
		}
		return e, q.SetProjectPolicy(ctx, gen.SetProjectPolicyParams{ID: project, Policy: raw})
	})
}

func (s *server) SetProjectPolicy(ctx context.Context, r oas.SetProjectPolicyRequestObject) (oas.SetProjectPolicyResponseObject, error) {
	p := fromPolicy(*r.Body)
	if err := s.setProjectPolicy(ctx, r.ProjectId, &p); err != nil {
		return nil, err
	}
	return oas.SetProjectPolicy204Response{}, nil
}

func (s *server) ClearProjectPolicy(ctx context.Context, r oas.ClearProjectPolicyRequestObject) (oas.ClearProjectPolicyResponseObject, error) {
	if err := s.setProjectPolicy(ctx, r.ProjectId, nil); err != nil {
		return nil, err
	}
	return oas.ClearProjectPolicy204Response{}, nil
}

// --- notifications

func (s *server) GetNotifications(ctx context.Context, r oas.GetNotificationsRequestObject) (oas.GetNotificationsResponseObject, error) {
	out := oas.GetNotifications200JSONResponse{Emails: []string{}, Events: []oas.NotificationEvent{}}
	n, err := s.Store.NotificationSettings(ctx, r.ProjectId)
	if db.IsNotFound(err) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	out.Emails, out.HasWebhook = n.Emails, n.WebhookID != nil
	for _, e := range n.Events {
		out.Events = append(out.Events, oas.NotificationEvent(e))
	}
	return out, nil
}

func (s *server) SetNotifications(ctx context.Context, r oas.SetNotificationsRequestObject) (oas.SetNotificationsResponseObject, error) {
	p := gen.SaveNotificationSettingsParams{ProjectID: r.ProjectId, Emails: []string{}, Events: []string{}}
	for _, e := range r.Body.Emails {
		a, err := mail.ParseAddress(strings.TrimSpace(e))
		if err != nil || a.Name != "" || strings.ContainsAny(e, "\r\n,<>") {
			return nil, unprocessable("invalid_email", "one of the email addresses is not valid")
		}
		if !slices.Contains(p.Emails, a.Address) {
			p.Emails = append(p.Emails, a.Address)
		}
	}
	for _, e := range r.Body.Events {
		if !slices.Contains(notify.Events, string(e)) {
			return nil, unprocessable("invalid_event", "unknown event")
		}
		if !slices.Contains(p.Events, string(e)) {
			p.Events = append(p.Events, string(e))
		}
	}
	// The URL is write-only, like any credential: it is replaced, kept or removed.
	var ciphertext []byte
	var fresh uuid.UUID
	if w := r.Body.Webhook; w != nil && *w != "" {
		if err := notify.CheckWebhook(*w); err != nil {
			return nil, unprocessable("invalid_webhook", err.Error())
		}
		fresh = uuid.New()
		var err error
		if ciphertext, err = s.Secrets.Encrypt(ctx, fresh.String(), []byte(*w)); err != nil {
			return nil, err
		}
	}
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		pr, err := lockActive(ctx, q, r.ProjectId)
		if err != nil {
			return nil, err
		}
		old, err := q.NotificationSettings(ctx, r.ProjectId)
		if err != nil && !db.IsNotFound(err) {
			return nil, err
		}
		switch {
		case ciphertext != nil:
			if err := q.CreateSecret(ctx, gen.CreateSecretParams{ID: fresh, Ciphertext: ciphertext}); err != nil {
				return nil, err
			}
			p.WebhookID = &fresh
		case r.Body.Webhook == nil:
			p.WebhookID = old.WebhookID
		}
		state := func(emails, events []string, hook *uuid.UUID) audit.State {
			st := audit.State{"emails": emails, "events": events}
			if hook != nil {
				st["webhookRef"] = hook.String()
			}
			return st
		}
		return &audit.Entry{Project: &r.ProjectId, Action: "notifications.set", Target: pr.Slug, Before: state(old.Emails, old.Events, old.WebhookID),
			After: state(p.Emails, p.Events, p.WebhookID)}, q.SaveNotificationSettings(ctx, p)
	})
	if err != nil {
		return nil, err
	}
	return oas.SetNotifications204Response{}, nil
}
