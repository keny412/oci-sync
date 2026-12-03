// SPDX-License-Identifier: Apache-2.0

// Package policy holds the limits of risk acceptance. The platform sets them,
// and a project may only make them stricter. It is pure.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Level is a residual risk.
type Level string

const (
	Low      Level = "low"
	Medium   Level = "medium"
	High     Level = "high"
	Critical Level = "critical" // never acceptable
)

// Policy is a complete set of limits. Zero values are not meaningful: start
// from Default.
type Policy struct {
	// Residual scores from 1 to 25 at which a level starts.
	MediumFrom   int `json:"mediumFrom"`
	HighFrom     int `json:"highFrom"`
	CriticalFrom int `json:"criticalFrom"`
	// Longest acceptance, in months.
	MaxMonthsLow    int `json:"maxMonthsLow"`
	MaxMonthsMedium int `json:"maxMonthsMedium"`
	MaxMonthsHigh   int `json:"maxMonthsHigh"`
	// SecondForKEV asks a second risk manager for known exploited CVEs.
	SecondForKEV bool `json:"secondForKev"`
	// SecondForCritical asks one for every Critical finding.
	SecondForCritical bool `json:"secondForCritical"`
	// BlockUnscannable makes content no source can judge block the push.
	BlockUnscannable bool `json:"blockUnscannable"`
}

// Default is what a new installation starts with.
func Default() Policy {
	return Policy{MediumFrom: 5, HighFrom: 10, CriticalFrom: 20, MaxMonthsLow: 12, MaxMonthsMedium: 12, MaxMonthsHigh: 8, SecondForKEV: true}
}

// Validate checks a policy on its own.
func (p Policy) Validate() error {
	switch {
	case p.MediumFrom < 2 || p.MediumFrom >= p.HighFrom || p.HighFrom >= p.CriticalFrom || p.CriticalFrom > 25:
		return errors.New("thresholds must rise from Medium to High to Critical, between 2 and 25")
	case p.MaxMonthsHigh < 1 || p.MaxMonthsHigh > p.MaxMonthsMedium || p.MaxMonthsMedium > p.MaxMonthsLow || p.MaxMonthsLow > 24:
		return errors.New("a higher risk cannot be accepted for longer than a lower one, nor any for more than 24 months")
	}
	return nil
}

// ValidatePlatform also holds the platform to what cannot be given up.
func (p Policy) ValidatePlatform() error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.MaxMonthsHigh > 8 {
		return errors.New("a High residual risk can be accepted for at most 8 months")
	}
	if !p.SecondForKEV {
		return errors.New("known exploited CVEs always need a second risk manager")
	}
	return nil
}

// Stricter reports the first way in which p is looser than the platform. A
// lower threshold is stricter: the same score counts as a higher risk.
func (p Policy) Stricter(platform Policy) error {
	for _, c := range []struct {
		loose bool
		what  string
	}{
		{p.MediumFrom > platform.MediumFrom, "the Medium threshold"},
		{p.HighFrom > platform.HighFrom, "the High threshold"},
		{p.CriticalFrom > platform.CriticalFrom, "the Critical threshold"},
		{p.MaxMonthsLow > platform.MaxMonthsLow, "the maximum for Low"},
		{p.MaxMonthsMedium > platform.MaxMonthsMedium, "the maximum for Medium"},
		{p.MaxMonthsHigh > platform.MaxMonthsHigh, "the maximum for High"},
		{!p.SecondForKEV && platform.SecondForKEV, "the second validation for KEV"},
		{!p.SecondForCritical && platform.SecondForCritical, "the second validation for Critical"},
		{!p.BlockUnscannable && platform.BlockUnscannable, "blocking unscannable content"},
	} {
		if c.loose {
			return fmt.Errorf("%s is looser than the platform's: a project may only be stricter", c.what)
		}
	}
	return nil
}

// Effective is the stricter of both in every respect. The platform may have
// been tightened after the project's choice was saved.
func Effective(platform Policy, project *Policy) Policy {
	if project == nil {
		return platform
	}
	return Policy{
		MediumFrom: min(platform.MediumFrom, project.MediumFrom), HighFrom: min(platform.HighFrom, project.HighFrom),
		CriticalFrom: min(platform.CriticalFrom, project.CriticalFrom), MaxMonthsLow: min(platform.MaxMonthsLow, project.MaxMonthsLow),
		MaxMonthsMedium: min(platform.MaxMonthsMedium, project.MaxMonthsMedium), MaxMonthsHigh: min(platform.MaxMonthsHigh, project.MaxMonthsHigh),
		SecondForKEV: platform.SecondForKEV || project.SecondForKEV, SecondForCritical: platform.SecondForCritical || project.SecondForCritical,
		BlockUnscannable: platform.BlockUnscannable || project.BlockUnscannable,
	}
}

// Level places a residual score.
func (p Policy) Level(score int) Level {
	switch {
	case score >= p.CriticalFrom:
		return Critical
	case score >= p.HighFrom:
		return High
	case score >= p.MediumFrom:
		return Medium
	}
	return Low
}

// MaxMonths is how long a level can be accepted. Zero: not at all.
func (p Policy) MaxMonths(l Level) int {
	switch l {
	case Low:
		return p.MaxMonthsLow
	case Medium:
		return p.MaxMonthsMedium
	case High:
		return p.MaxMonthsHigh
	}
	return 0
}

// Decode reads a stored policy. Nil means none was set.
func Decode(raw []byte) (*Policy, error) {
	if raw == nil {
		return nil, nil
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
