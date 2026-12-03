// SPDX-License-Identifier: Apache-2.0

package risk

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/policy"
	"ocisync/internal/scan"
)

var (
	today = time.Date(2026, 11, 29, 15, 30, 0, 0, time.UTC)
	pol   = policy.Default()
)

func day(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

func good() Assessment {
	return Assessment{Exposure: "internal", Likelihood: 2, Impact: 3, Mitigations: "", Treatment: Accept, Justification: "not reachable from outside", Expires: day("2027-03-01")}
}

func TestCheck(t *testing.T) {
	ok := map[string]func(*Assessment){
		"plain": func(*Assessment) {}, "tomorrow": func(a *Assessment) { a.Expires = day("2026-11-30") },
		"low for a year":    func(a *Assessment) { a.Likelihood, a.Impact, a.Expires = 1, 4, day("2027-11-29") },
		"medium for a year": func(a *Assessment) { a.Likelihood, a.Impact, a.Expires = 3, 3, day("2027-11-29") },
		"high for 8 months": func(a *Assessment) { a.Likelihood, a.Impact, a.Expires = 4, 4, day("2027-07-29") },
		"mitigated":         func(a *Assessment) { a.Treatment, a.Mitigations = Mitigate, "blocked by the firewall" },
		"until fix":         func(a *Assessment) { a.Treatment = UntilFix },
	}
	for name, fn := range ok {
		a := good()
		if fn(&a); a.Check(pol, today) != nil {
			t.Errorf("%s: %v", name, a.Check(pol, today))
		}
	}
	for name, fn := range map[string]func(*Assessment){
		"critical":               func(a *Assessment) { a.Likelihood, a.Impact = 4, 5 },
		"critical 25":            func(a *Assessment) { a.Likelihood, a.Impact = 5, 5 },
		"today":                  func(a *Assessment) { a.Expires = day("2026-11-29") },
		"yesterday":              func(a *Assessment) { a.Expires = day("2026-11-28") },
		"no date":                func(a *Assessment) { a.Expires = time.Time{} },
		"high, a day too long":   func(a *Assessment) { a.Likelihood, a.Impact, a.Expires = 2, 5, day("2027-07-30") },
		"medium, a day too long": func(a *Assessment) { a.Expires = day("2027-11-30") },
		"low, a day too long":    func(a *Assessment) { a.Likelihood, a.Impact, a.Expires = 1, 1, day("2027-11-30") },
		"likelihood 0":           func(a *Assessment) { a.Likelihood = 0 }, "likelihood 6": func(a *Assessment) { a.Likelihood = 6 },
		"impact 0": func(a *Assessment) { a.Impact = 0 }, "impact 6": func(a *Assessment) { a.Impact = 6 }, "negative": func(a *Assessment) { a.Likelihood, a.Impact = -2, -2 },
		"exposure": func(a *Assessment) { a.Exposure = "moon" }, "treatment": func(a *Assessment) { a.Treatment = "ignore" },
		"no justification": func(a *Assessment) { a.Justification = "" }, "blank justification": func(a *Assessment) { a.Justification = strings.Repeat(" ", 50) },
		"long justification": func(a *Assessment) { a.Justification = strings.Repeat("x", 4001) }, "long mitigations": func(a *Assessment) { a.Mitigations = strings.Repeat("x", 4001) },
		"mitigate without mitigations": func(a *Assessment) { a.Treatment = Mitigate },
	} {
		a := good()
		if fn(&a); a.Check(pol, today) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestAddMonths(t *testing.T) {
	for _, c := range [][3]string{{"2026-08-31", "6", "2027-02-28"}, {"2027-08-31", "6", "2028-02-29"}, {"2026-11-29", "8", "2027-07-29"}, {"2026-12-31", "2", "2027-02-28"}, {"2026-01-15", "12", "2027-01-15"}} {
		n := map[string]int{"6": 6, "8": 8, "2": 2, "12": 12}[c[1]]
		if got := AddMonths(day(c[0]), n).Format(time.DateOnly); got != c[2] {
			t.Errorf("%s + %d: %s", c[0], n, got)
		}
	}
}

func TestCovers(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	e := Entry{State: Validated, Requester: uuid.New(), Expires: day("2026-12-31"), Severity: scan.High, Validators: []uuid.UUID{a}}
	high := scan.Finding{Severity: scan.High}
	kev := scan.Finding{Severity: scan.High, KEV: true}
	crit := scan.Finding{Severity: scan.Critical}
	edit := func(fn func(*Entry)) Entry { x := e; fn(&x); return x }
	both := edit(func(x *Entry) { x.Validators = []uuid.UUID{a, b} })
	strict := pol
	strict.SecondForCritical = true
	for name, c := range map[string]struct {
		e    Entry
		f    scan.Finding
		p    policy.Policy
		at   time.Time
		want bool
	}{
		"valid":                         {e, high, pol, today, true},
		"on its last day":               {e, high, pol, day("2026-12-31").Add(23*time.Hour + 59*time.Minute), true},
		"the day after":                 {e, high, pol, day("2027-01-01"), false},
		"pending":                       {edit(func(x *Entry) { x.State = Pending }), high, pol, today, false},
		"pending second":                {edit(func(x *Entry) { x.State = PendingSecond }), high, pol, today, false},
		"rejected":                      {edit(func(x *Entry) { x.State = Rejected }), high, pol, today, false},
		"superseded":                    {edit(func(x *Entry) { x.State = Superseded }), high, pol, today, false},
		"withdrawn":                     {edit(func(x *Entry) { x.State = Withdrawn }), high, pol, today, false},
		"nobody validated":              {edit(func(x *Entry) { x.Validators = nil }), high, pol, today, false},
		"became known exploited":        {e, kev, pol, today, false},
		"known exploited, two managers": {both, kev, pol, today, true},
		"became Critical":               {both, crit, pol, today, false},
		"assessed as Critical":          {edit(func(x *Entry) { x.Severity = scan.Critical }), crit, pol, today, true},
		"Critical needs two here":       {edit(func(x *Entry) { x.Severity = scan.Critical }), crit, strict, today, false},
		"lower than assessed":           {edit(func(x *Entry) { x.Severity = scan.Critical }), high, pol, today, true},
	} {
		if got := c.e.Covers(c.f, c.p, c.at); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestDecisions(t *testing.T) {
	req, a, b := uuid.New(), uuid.New(), uuid.New()
	e := func(state string, v ...uuid.UUID) Entry {
		return Entry{State: state, Requester: req, Expires: day("2027-01-01"), Validators: v}
	}
	for name, c := range map[string]struct {
		e        Entry
		by       uuid.UUID
		adjusted bool
		second   bool
		next     string
		err      error
	}{
		"one is enough":             {e(Pending), a, false, false, Validated, nil},
		"one, adjusted":             {e(Pending), a, true, false, Validated, nil},
		"first of two":              {e(Pending), a, false, true, PendingSecond, nil},
		"first of two, adjusted":    {e(Pending), a, true, true, PendingSecond, nil},
		"second of two":             {e(PendingSecond, a), b, false, true, Validated, nil},
		"twice the same":            {e(PendingSecond, a), a, false, true, "", ErrTwice},
		"the second adjusts":        {e(PendingSecond, a), b, true, true, "", ErrNoChange},
		"own request":               {e(Pending), req, false, false, "", ErrOwn},
		"own request as second":     {e(PendingSecond, a), req, false, true, "", ErrOwn},
		"KEV since":                 {e(Validated, a), b, false, true, Validated, nil},
		"KEV since, same person":    {e(Validated, a), a, false, true, "", ErrTwice},
		"KEV since, own request":    {e(Validated, a), req, false, true, "", ErrOwn},
		"KEV since, both there":     {e(Validated, a, b), uuid.New(), false, true, "", ErrDecided},
		"already validated":         {e(Validated, a), b, false, false, "", ErrDecided},
		"rejected":                  {e(Rejected), a, false, false, "", ErrDecided},
		"superseded":                {e(Superseded), a, false, false, "", ErrDecided},
		"withdrawn":                 {e(Withdrawn), a, false, false, "", ErrDecided},
		"no longer needs a second":  {e(PendingSecond, a), b, false, false, Validated, nil},
		"nor lets the first repeat": {e(PendingSecond, a), a, false, false, "", ErrTwice},
	} {
		next, err := c.e.Validate(c.by, c.adjusted, c.second, today)
		if next != c.next || !errors.Is(err, c.err) {
			t.Errorf("%s: %q %v", name, next, err)
		}
	}
	old := e(Pending)
	old.Expires = day("2026-11-28")
	if _, err := old.Validate(a, false, false, today); !errors.Is(err, ErrExpired) {
		t.Errorf("%v", err)
	}
	for state, want := range map[string]error{Pending: nil, PendingSecond: nil, Validated: nil, Rejected: ErrDecided, Superseded: ErrDecided, Withdrawn: ErrDecided} {
		if err := e(state).Reject(a); !errors.Is(err, want) {
			t.Errorf("reject %s: %v", state, err)
		}
		if err := e(state).Reject(req); !errors.Is(err, ErrOwn) {
			t.Errorf("reject own %s: %v", state, err)
		}
	}
}

func TestSuggest(t *testing.T) {
	if a := Suggest(scan.Finding{Severity: scan.High, KEV: true, Fixed: "2"}); a.Likelihood != 4 || a.Treatment != UntilFix {
		t.Errorf("%+v", a)
	}
	if a := Suggest(scan.Finding{Severity: scan.High}); a.Likelihood != 3 || a.Treatment != Mitigate {
		t.Errorf("%+v", a)
	}
}

func TestUnblocked(t *testing.T) {
	k1, k2 := Key{Vuln: "CVE-1"}, Key{Vuln: "CVE-2"}
	f := scan.Finding{Severity: scan.High}
	valid := Standing{Entry: Entry{State: Validated, Expires: day("2027-01-01"), Severity: scan.High, Validators: []uuid.UUID{uuid.New()}}}
	pending := Standing{Entry: Entry{State: Pending, Expires: day("2027-01-01"), Severity: scan.High}}
	tag := func(status string) *Tag { return &Tag{Status: status, Keys: map[Key]scan.Finding{k1: f, k2: f}} }
	for name, c := range map[string]struct {
		tag  *Tag
		st   map[Key]Standing
		want bool
	}{
		"all covered": {tag("blocked"), map[Key]Standing{k1: valid, k2: valid}, true},
		"one pending": {tag("blocked"), map[Key]Standing{k1: valid, k2: pending}, false},
		"one unknown": {tag("blocked"), map[Key]Standing{k1: valid}, false},
		"not blocked": {tag("passed"), map[Key]Standing{k1: valid, k2: valid}, false},
		"incomplete":  {tag("incomplete"), map[Key]Standing{k1: valid, k2: valid}, false},
	} {
		if got := Unblocked(c.tag, c.st, pol, today); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
