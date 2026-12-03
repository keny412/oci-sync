// SPDX-License-Identifier: Apache-2.0

// Package schedule validates cron expressions and proposes spread-out ones. All
// times are UTC. It is pure.
package schedule

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// MinInterval is the shortest allowed time between two runs of one rule.
const MinInterval = 15 * time.Minute

var parser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

// Schedule is a validated cron expression.
type Schedule struct {
	Expr string
	s    cron.Schedule
}

// Parse accepts five plain cron fields.
func Parse(expr string) (Schedule, error) {
	// The library also takes a time zone prefix and "@" descriptors. Schedules
	// here are always UTC and explicit.
	if len(expr) > 200 || strings.ContainsAny(expr, "=@") {
		return Schedule{}, errors.New("use five cron fields: minute hour day month weekday, in UTC")
	}
	expr = strings.Join(strings.Fields(expr), " ")
	s, err := parser.Parse(expr)
	if err != nil {
		return Schedule{}, fmt.Errorf("not a valid cron expression: %w", err)
	}
	out := Schedule{expr, s}
	if out.Next(time.Date(2023, 12, 31, 23, 59, 0, 0, time.UTC)).IsZero() { // before a leap year
		return Schedule{}, errors.New("this schedule never runs")
	}
	if minGap(s) < int(MinInterval.Minutes()) {
		return Schedule{}, fmt.Errorf("runs must be at least %d minutes apart", int(MinInterval.Minutes()))
	}
	return out, nil
}

// minGap is the shortest distance in minutes between two run times, taking
// every day as a run day. It is computed from the fields, because simulating
// runs of a rare schedule is slow enough to be abused.
func minGap(s cron.Schedule) int {
	spec, ok := s.(*cron.SpecSchedule)
	if !ok {
		return 0
	}
	first, prev, gap := -1, -1, day
	for t := range day {
		if spec.Hour&(1<<(t/60)) == 0 || spec.Minute&(1<<(t%60)) == 0 {
			continue
		}
		if first < 0 {
			first = t
		} else {
			gap = min(gap, t-prev)
		}
		prev = t
	}
	return min(gap, first+day-prev) // across midnight
}

// Next is the first run after t.
func (s Schedule) Next(t time.Time) time.Time { return s.s.Next(t.UTC()) }

// NextN lists the next n runs.
func (s Schedule) NextN(t time.Time, n int) []time.Time {
	out := []time.Time{}
	for range n {
		if t = s.Next(t); t.IsZero() {
			break
		}
		out = append(out, t)
	}
	return out
}

// Describe puts the common shapes into words. Others get the expression.
func (s Schedule) Describe() string {
	f := strings.Fields(s.Expr)
	m, err := strconv.Atoi(f[0])
	if err != nil || f[2] != "*" || f[3] != "*" {
		return "Custom schedule " + s.Expr + " (UTC)"
	}
	if h, err := strconv.Atoi(f[1]); err == nil {
		if f[4] == "*" {
			return fmt.Sprintf("Every day at %02d:%02d UTC", h, m)
		}
		if d, err := strconv.Atoi(f[4]); err == nil {
			return fmt.Sprintf("Every %s at %02d:%02d UTC", time.Weekday(d), h, m)
		}
	}
	var times []string
	for _, p := range strings.Split(f[1], ",") {
		h, err := strconv.Atoi(p)
		if err != nil {
			times = nil
			break
		}
		times = append(times, fmt.Sprintf("%02d:%02d", h, m))
	}
	if len(times) > 1 && f[4] == "*" {
		return "Every day at " + strings.Join(times, ", ") + " UTC"
	}
	return "Custom schedule " + s.Expr + " (UTC)"
}

// Window is a span of minutes of the day, both ends included. It may wrap past
// midnight.
type Window struct{ Start, End int }

// DefaultWindow is 00:00 to 05:59.
var DefaultWindow = Window{0, 5*60 + 59}

const day = 24 * 60

// ParseWindow reads "HH:MM" bounds.
func ParseWindow(start, end string) (Window, error) {
	s, err1 := time.Parse("15:04", start)
	e, err2 := time.Parse("15:04", end)
	if err := errors.Join(err1, err2); err != nil {
		return Window{}, errors.New("a pull window needs two times as HH:MM")
	}
	return Window{s.Hour()*60 + s.Minute(), e.Hour()*60 + e.Minute()}, nil
}

func clock(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// Bounds is the inverse of ParseWindow.
func (w Window) Bounds() (start, end string) { return clock(w.Start), clock(w.End) }

// Len is how many minutes the window has.
func (w Window) Len() int { return (w.End-w.Start+day)%day + 1 }

// Contains reports whether a minute of the day is inside.
func (w Window) Contains(minute int) bool { return (minute-w.Start+day)%day < w.Len() }

// Within reports whether every minute of w is inside o. Projects may only
// narrow the platform's window.
func (w Window) Within(o Window) bool {
	for i := range w.Len() {
		if !o.Contains((w.Start + i) % day) {
			return false
		}
	}
	return true
}

// Effective is the project's window while it lies inside the platform's, which
// may have been narrowed since.
func Effective(platform Window, project *Window) Window {
	if project != nil && project.Within(platform) {
		return *project
	}
	return platform
}

// Presets for Propose.
const (
	Daily  = "daily"
	Every6 = "every6h"
	Weekly = "weekly"
)

// Propose picks a time inside the window from a hash of the registry and image,
// so it is stable and spreads load. roll changes the pick.
func Propose(preset, registry, image string, roll int, w Window) (Schedule, error) {
	h := sha256.Sum256(fmt.Appendf(nil, "%q %q %d", registry, image, roll))
	minute := (w.Start + int(binary.BigEndian.Uint64(h[0:8])%uint64(w.Len()))) % day
	hh, mm := minute/60, minute%60
	switch preset {
	case Daily:
		return Parse(fmt.Sprintf("%d %d * * *", mm, hh))
	case Weekly:
		return Parse(fmt.Sprintf("%d %d * * %d", mm, hh, binary.BigEndian.Uint64(h[8:16])%7))
	case Every6:
		hours := []int{hh, (hh + 6) % 24, (hh + 12) % 24, (hh + 18) % 24}
		slices.Sort(hours)
		return Parse(fmt.Sprintf("%d %d,%d,%d,%d * * *", mm, hours[0], hours[1], hours[2], hours[3]))
	}
	return Schedule{}, errors.New("unknown preset")
}
