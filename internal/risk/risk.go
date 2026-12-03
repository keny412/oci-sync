// SPDX-License-Identifier: Apache-2.0

// Package risk holds the rules of risk acceptance: what may be requested, who
// may decide, and what an entry covers. It is pure.
package risk

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/policy"
	"ocisync/internal/scan"
)

// Assessment is the requester's or a risk manager's view of one risk.
type Assessment struct {
	Exposure      string
	Likelihood    int
	Impact        int
	Mitigations   string
	Treatment     string
	Justification string
	Expires       time.Time // the last day it is valid, in UTC
}

const (
	Accept        = "accept"
	Mitigate      = "mitigate"
	UntilFix      = "until_fix"
	Pending       = "pending"
	PendingSecond = "pending_second"
	Validated     = "validated"
	Rejected      = "rejected"
	Superseded    = "superseded"
	Withdrawn     = "withdrawn"
	Expired       = "expired" // never stored: computed from the date
	minText       = 10
	maxText       = 4000
)

// Score is the residual risk.
func (a Assessment) Score() int { return a.Likelihood * a.Impact }

// Day truncates to a UTC day.
func Day(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

func text(what, s string) error {
	if n := len(strings.TrimSpace(s)); n < minText || len(s) > maxText {
		return fmt.Errorf("%s needs %d to %d characters", what, minText, maxText)
	}
	return nil
}

// Check validates an assessment against a policy, from today's point of view.
func (a Assessment) Check(p policy.Policy, today time.Time) error {
	switch a.Exposure {
	case "internet", "internal", "isolated":
	default:
		return errors.New("choose an exposure")
	}
	switch a.Treatment {
	case Accept, UntilFix:
	case Mitigate:
		if err := text("\"Mitigate and accept\": the mitigations", a.Mitigations); err != nil {
			return err
		}
	default:
		return errors.New("choose a treatment")
	}
	if len(a.Mitigations) > maxText {
		return fmt.Errorf("the mitigations have at most %d characters", maxText)
	}
	if a.Likelihood < 1 || a.Likelihood > 5 || a.Impact < 1 || a.Impact > 5 {
		return errors.New("likelihood and impact go from 1 to 5")
	}
	if err := text("the justification", a.Justification); err != nil {
		return err
	}
	return a.CheckLimits(p, today)
}

// CheckLimits applies what depends on the residual risk. It is checked again
// when a risk manager adjusts the assessment, and when they validate it.
func (a Assessment) CheckLimits(p policy.Policy, today time.Time) error {
	level := p.Level(a.Score())
	months := p.MaxMonths(level)
	if months == 0 {
		return fmt.Errorf("a residual risk of %d is Critical, which cannot be accepted: mitigate it first", a.Score())
	}
	if !a.Expires.After(Day(today)) {
		return errors.New("the expiration date must be in the future")
	}
	if last := AddMonths(Day(today), months); a.Expires.After(last) {
		return fmt.Errorf("a %s residual risk can be accepted until %s at most (%d months)", level, last.Format(time.DateOnly), months)
	}
	return nil
}

// AddMonths stays inside the target month: 31 August plus six months is the end
// of February, not a day in March that would exceed the limit.
func AddMonths(t time.Time, n int) time.Time {
	first := time.Date(t.Year(), t.Month()+time.Month(n), 1, 0, 0, 0, 0, time.UTC)
	last := first.AddDate(0, 1, -1).Day()
	return first.AddDate(0, 0, min(t.Day(), last)-1)
}

// Entry is what a decision depends on.
type Entry struct {
	ID        uuid.UUID
	State     string
	Requester uuid.UUID
	Expires   time.Time
	Severity  scan.Severity // when it was assessed
	// Validators who validated the current assessment.
	Validators []uuid.UUID
}

// Status is the state as people see it.
func (e Entry) Status(today time.Time) string {
	if (e.State == Validated || e.State == Pending || e.State == PendingSecond) && e.Expires.Before(Day(today)) {
		return Expired
	}
	return e.State
}

// NeedsSecond reports whether two risk managers must agree.
func NeedsSecond(p policy.Policy, kev bool, s scan.Severity) bool {
	return kev && p.SecondForKEV || s == scan.Critical && p.SecondForCritical
}

// Covers reports whether an entry lets a finding through the gate, today. The
// finding is as it is now: a CVE that became known exploited, or more severe,
// since the entry was validated needs more than the entry has.
func (e Entry) Covers(f scan.Finding, p policy.Policy, today time.Time) bool {
	if e.Status(today) != Validated || len(e.Validators) == 0 || f.Severity > e.Severity {
		return false
	}
	return !NeedsSecond(p, f.KEV, f.Severity) || len(e.Validators) >= 2
}

var (
	ErrOwn      = errors.New("you cannot decide on your own request")
	ErrTwice    = errors.New("the second validation must come from another risk manager")
	ErrDecided  = errors.New("this entry is not waiting for a decision")
	ErrExpired  = errors.New("the requested expiration date has passed: ask for a new assessment")
	ErrNoChange = errors.New("the second risk manager validates or rejects, and cannot adjust the assessment the first one validated")
)

// Validate decides what a validation does. adjusted is set when the risk
// manager changed likelihood or impact.
func (e Entry) Validate(by uuid.UUID, adjusted, needsSecond bool, today time.Time) (next string, err error) {
	if by == e.Requester {
		return "", ErrOwn
	}
	if e.Status(today) == Expired {
		return "", ErrExpired
	}
	has := false
	for _, v := range e.Validators {
		has = has || v == by
	}
	switch e.State {
	case Pending:
		if needsSecond {
			return PendingSecond, nil
		}
		return Validated, nil
	case PendingSecond:
	case Validated:
		// Became known exploited after it was validated once.
		if !needsSecond || len(e.Validators) >= 2 {
			return "", ErrDecided
		}
	default:
		return "", ErrDecided
	}
	if has {
		return "", ErrTwice
	}
	if adjusted {
		return "", ErrNoChange
	}
	return Validated, nil
}

// Reject decides whether an entry can be rejected. A validated one can: that
// revokes it.
func (e Entry) Reject(by uuid.UUID) error {
	if by == e.Requester {
		return ErrOwn
	}
	switch e.State {
	case Pending, PendingSecond, Validated:
		return nil
	}
	return ErrDecided
}

// Suggest is the form's starting point for a new finding.
func Suggest(f scan.Finding) Assessment {
	a := Assessment{Exposure: "internal", Likelihood: 3, Impact: 3, Treatment: UntilFix}
	if f.Severity == scan.Critical {
		a.Impact = 4
	}
	if f.KEV {
		a.Likelihood = 4
	}
	if f.Fixed == "" {
		a.Treatment = Mitigate
	}
	return a
}
