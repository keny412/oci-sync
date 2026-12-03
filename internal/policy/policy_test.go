// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"math/rand/v2"
	"testing"
)

func with(fn func(*Policy)) Policy { p := Default(); fn(&p); return p }

// The thresholds of the specification: 1-4 Low, 5-9 Medium, 10-16 High, 20-25 Critical.
func TestLevels(t *testing.T) {
	p := Default()
	for score, want := range map[int]Level{1: Low, 4: Low, 5: Medium, 9: Medium, 10: High, 12: High, 16: High, 20: Critical, 25: Critical} {
		if got := p.Level(score); got != want {
			t.Errorf("%d: %s", score, got)
		}
	}
	for l, want := range map[Level]int{Low: 12, Medium: 12, High: 8, Critical: 0, "nonsense": 0} {
		if got := p.MaxMonths(l); got != want {
			t.Errorf("%s: %d", l, got)
		}
	}
}

func TestValidate(t *testing.T) {
	if err := Default().ValidatePlatform(); err != nil {
		t.Error(err)
	}
	for name, p := range map[string]Policy{
		"zero": {}, "medium from 1": with(func(p *Policy) { p.MediumFrom = 1 }), "equal thresholds": with(func(p *Policy) { p.HighFrom = 5 }),
		"critical above 25": with(func(p *Policy) { p.CriticalFrom = 26 }), "high longer than medium": with(func(p *Policy) { p.MaxMonthsMedium = 7 }),
		"medium longer than low": with(func(p *Policy) { p.MaxMonthsLow = 11 }), "no time for high": with(func(p *Policy) { p.MaxMonthsHigh = 0 }),
		"three years": with(func(p *Policy) { p.MaxMonthsLow = 36 }), "inverted": with(func(p *Policy) { p.HighFrom, p.CriticalFrom = 20, 10 }),
	} {
		if p.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// What the specification fixes, the platform cannot give up.
	for name, p := range map[string]Policy{"nine months": with(func(p *Policy) { p.MaxMonthsHigh = 9 }), "KEV alone": with(func(p *Policy) { p.SecondForKEV = false })} {
		if p.Validate() != nil || p.ValidatePlatform() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestStricter(t *testing.T) {
	platform := Default()
	for name, p := range map[string]Policy{
		"same": Default(), "lower threshold": with(func(p *Policy) { p.HighFrom = 8 }), "shorter": with(func(p *Policy) { p.MaxMonthsHigh = 1 }),
		"more checks": with(func(p *Policy) { p.SecondForCritical, p.BlockUnscannable = true, true }),
	} {
		if err := p.Stricter(platform); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	strict := with(func(p *Policy) { p.SecondForCritical, p.BlockUnscannable = true, true })
	for name, p := range map[string]Policy{
		"medium": with(func(p *Policy) { p.MediumFrom = 6 }), "high": with(func(p *Policy) { p.HighFrom = 11 }), "critical": with(func(p *Policy) { p.CriticalFrom = 21 }),
		"low months": with(func(p *Policy) { p.MaxMonthsLow = 13 }), "medium months": with(func(p *Policy) { p.MaxMonthsMedium = 13 }), "high months": with(func(p *Policy) { p.MaxMonthsHigh = 9 }),
		"KEV": with(func(p *Policy) { p.SecondForKEV = false }),
	} {
		if p.Stricter(platform) == nil {
			t.Errorf("%s: looser than the platform, but accepted", name)
		}
	}
	for name, p := range map[string]Policy{"critical": with(func(p *Policy) { p.BlockUnscannable = true }), "unscannable": with(func(p *Policy) { p.SecondForCritical = true })} {
		if p.Stricter(strict) == nil {
			t.Errorf("%s: looser, but accepted", name)
		}
	}
}

// Whatever was saved and whenever, the effective policy is never looser than
// either, and is itself valid.
func TestEffective(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	random := func() Policy {
		for {
			p := Policy{MediumFrom: 2 + rng.IntN(10), HighFrom: 4 + rng.IntN(15), CriticalFrom: 6 + rng.IntN(20), MaxMonthsLow: 1 + rng.IntN(24), MaxMonthsMedium: 1 + rng.IntN(24),
				MaxMonthsHigh: 1 + rng.IntN(12), SecondForKEV: rng.IntN(2) == 0, SecondForCritical: rng.IntN(2) == 0, BlockUnscannable: rng.IntN(2) == 0}
			if p.Validate() == nil {
				return p
			}
		}
	}
	for range 5000 {
		a, b := random(), random()
		e := Effective(a, &b)
		if e.Stricter(a) != nil || e.Stricter(b) != nil || e.Validate() != nil || Effective(a, nil) != a {
			t.Fatalf("%+v and %+v gave %+v", a, b, e)
		}
		for score := 1; score <= 25; score++ {
			if m := e.MaxMonths(e.Level(score)); m > a.MaxMonths(a.Level(score)) || m > b.MaxMonths(b.Level(score)) {
				t.Fatalf("score %d is accepted for longer under %+v", score, e)
			}
		}
	}
}
