// SPDX-License-Identifier: Apache-2.0

// Package rules decides which tags a sync rule selects. It is pure: the same
// input always gives the same answer, so the preview shows what a run will do.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
)

const (
	maxPatterns   = 20
	maxPatternLen = 512
	maxPins       = 200
	maxLatest     = 1000
	maxAgeDays    = 3650

	// MaxMatched bounds one rule, so a loose pattern cannot queue a whole
	// registry.
	MaxMatched = 500
	// MaxRepositories bounds a repository regex.
	MaxRepositories = 100
)

// Pin fixes a tag to one digest. A pinned tag is always selected, at that
// digest, whatever upstream does with the tag.
type Pin struct {
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
}

// Filter is a rule's tag selection. Regexes are RE2 and match anywhere in the
// tag unless anchored. An empty filter selects every tag.
type Filter struct {
	Include       []string `json:"include,omitempty"`
	Exclude       []string `json:"exclude,omitempty"`
	Semver        string   `json:"semver,omitempty"`
	LatestN       int      `json:"latestN,omitempty"`
	MaxAgeDays    int      `json:"maxAgeDays,omitempty"`
	Architectures []string `json:"architectures,omitempty"`
	Pins          []Pin    `json:"pins,omitempty"`
}

var (
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$`) // "+" occurs in chart versions
	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	archRE   = regexp.MustCompile(`^[a-z0-9]{1,32}/[a-z0-9_]{1,32}(?:/[a-z0-9]{1,16})?$`)
)

// Compiled is a validated Filter, ready to evaluate.
type Compiled struct {
	f                Filter
	include, exclude []*regexp.Regexp
	constraint       *semver.Constraints
	pins             map[string]string
}

func compileAll(field string, patterns []string) ([]*regexp.Regexp, error) {
	if len(patterns) > maxPatterns {
		return nil, fmt.Errorf("%s: at most %d patterns", field, maxPatterns)
	}
	var out []*regexp.Regexp
	for _, p := range patterns {
		re, err := CompilePattern(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// CompilePattern validates one RE2 pattern.
func CompilePattern(p string) (*regexp.Regexp, error) {
	if p == "" || len(p) > maxPatternLen {
		return nil, fmt.Errorf("a pattern has 1 to %d characters", maxPatternLen)
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, fmt.Errorf("%q is not a valid RE2 pattern: %s", p, strings.TrimPrefix(err.Error(), "error parsing regexp: "))
	}
	return re, nil
}

// Compile validates the filter.
func (f Filter) Compile() (*Compiled, error) {
	c := &Compiled{f: f, pins: map[string]string{}}
	var err error
	if c.include, err = compileAll("include", f.Include); err != nil {
		return nil, err
	}
	if c.exclude, err = compileAll("exclude", f.Exclude); err != nil {
		return nil, err
	}
	if f.Semver != "" {
		if len(f.Semver) > 256 {
			return nil, errors.New("semver: the range is too long")
		}
		if c.constraint, err = semver.NewConstraint(f.Semver); err != nil {
			return nil, fmt.Errorf("semver: %q is not a valid range", f.Semver)
		}
	}
	if f.LatestN < 0 || f.LatestN > maxLatest {
		return nil, fmt.Errorf("latest N must be between 1 and %d", maxLatest)
	}
	if f.MaxAgeDays < 0 || f.MaxAgeDays > maxAgeDays {
		return nil, fmt.Errorf("max age must be between 1 and %d days", maxAgeDays)
	}
	if len(f.Architectures) > 16 {
		return nil, errors.New("at most 16 architectures")
	}
	for i, a := range f.Architectures {
		if !archRE.MatchString(a) {
			return nil, fmt.Errorf("architecture %q must look like linux/amd64", a)
		}
		if slices.Contains(f.Architectures[:i], a) {
			return nil, fmt.Errorf("architecture %q is listed twice", a)
		}
	}
	if len(f.Pins) > maxPins {
		return nil, fmt.Errorf("at most %d pinned tags", maxPins)
	}
	for _, p := range f.Pins {
		switch {
		case !tagRE.MatchString(p.Tag):
			return nil, fmt.Errorf("pin: %q is not a valid tag", p.Tag)
		case !digestRE.MatchString(p.Digest):
			return nil, fmt.Errorf("pin %s: the digest must be sha256: and 64 hex characters", p.Tag)
		case c.pins[p.Tag] != "":
			return nil, fmt.Errorf("pin: tag %s is pinned twice", p.Tag)
		}
		c.pins[p.Tag] = p.Digest
	}
	return c, nil
}

// Selector reports whether anything but pins selects tags. A filter that only
// pins selects only its pins.
func (c *Compiled) selects() bool {
	return len(c.pins) == 0 || len(c.f.Include) > 0 || len(c.f.Exclude) > 0 || c.f.Semver != "" || c.f.LatestN > 0 || c.f.MaxAgeDays > 0
}

// Match is a selected tag. Digest is set when it is pinned.
type Match struct {
	Tag    string `json:"tag"`
	Digest string `json:"digest,omitempty"`
}

// Ignored is a tag that was neither selected nor excluded.
type Ignored struct {
	Tag    string `json:"tag"`
	Reason string `json:"reason"`
}

// Result puts every tag in exactly one list.
type Result struct {
	Matched  []Match
	Excluded []string
	Ignored  []Ignored
	// AgePending is set when a max age applies but ages were not given, so
	// Matched may shrink at run time.
	AgePending bool
}

// Reasons for ignoring a tag.
const (
	NotIncluded = "does not match an include pattern"
	NotSemver   = "is not a semantic version"
	OutOfRange  = "is outside the semver range"
	TooOld      = "is older than the maximum age"
	BeyondN     = "is beyond the latest N"
	OnlyPins    = "is not pinned"
	BadTag      = "is not a valid tag"
)

// Age returns when a tag was created. It is called newest version first, and
// only as often as needed.
type Age func(tag string) (time.Time, error)

// Evaluate selects from tags. age may be nil, for previews.
func (c *Compiled) Evaluate(tags []string, now time.Time, age Age) (Result, error) {
	res := Result{Matched: []Match{}, Excluded: []string{}, Ignored: []Ignored{}}
	ignore := func(tag, why string) { res.Ignored = append(res.Ignored, Ignored{tag, why}) }

	var candidates []version
	for _, tag := range slices.Compact(slices.Sorted(slices.Values(tags))) {
		switch {
		case c.pins[tag] != "": // added below
		case !tagRE.MatchString(tag):
			ignore(tag, BadTag)
		case matchAny(c.exclude, tag):
			res.Excluded = append(res.Excluded, tag)
		case !c.selects():
			ignore(tag, OnlyPins)
		case len(c.include) > 0 && !matchAny(c.include, tag):
			ignore(tag, NotIncluded)
		default:
			v := parse(tag)
			switch {
			case c.constraint != nil && v.v == nil:
				ignore(tag, NotSemver)
			case c.constraint != nil && !c.constraint.Check(v.v):
				ignore(tag, OutOfRange)
			default:
				candidates = append(candidates, v)
			}
		}
	}

	// Newest first, so that "latest N" counts only tags young enough and ages
	// are looked up no more often than needed.
	slices.SortFunc(candidates, func(a, b version) int { return b.compare(a) })
	cutoff := now.AddDate(0, 0, -c.f.MaxAgeDays)
	n := 0
	for _, v := range candidates {
		if c.f.LatestN > 0 && n >= c.f.LatestN {
			ignore(v.tag, BeyondN)
			continue
		}
		if c.f.MaxAgeDays > 0 {
			if age == nil {
				res.AgePending = true
			} else {
				at, err := age(v.tag)
				if err != nil {
					return Result{}, fmt.Errorf("age of %s: %w", v.tag, err)
				}
				if at.Before(cutoff) {
					ignore(v.tag, TooOld)
					continue
				}
			}
		}
		res.Matched = append(res.Matched, Match{Tag: v.tag})
		n++
	}
	// Pins come last and never use up the latest N.
	for _, p := range c.f.Pins {
		res.Matched = append(res.Matched, Match(p))
	}
	return res, nil
}

func matchAny(res []*regexp.Regexp, s string) bool {
	return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(s) })
}

type version struct {
	tag string
	v   *semver.Version // nil when the tag is not a version
}

// parse accepts MAJOR.MINOR and longer. A bare number is not a version: it is a
// floating tag ("1") or a date ("20240101"), and a date would outrank every
// real release.
func parse(tag string) version {
	core, _, _ := strings.Cut(strings.TrimPrefix(tag, "v"), "-")
	if !strings.Contains(core, ".") {
		return version{tag, nil}
	}
	v, err := semver.NewVersion(tag)
	if err != nil {
		return version{tag, nil}
	}
	return version{tag, v}
}

// compare orders versions before other tags, then by version or natural order.
// Ties break on the tag itself, so the order never depends on the input's.
func (a version) compare(b version) int {
	switch {
	case a.v != nil && b.v == nil:
		return 1
	case a.v == nil && b.v != nil:
		return -1
	case a.v != nil:
		if c := a.v.Compare(b.v); c != 0 {
			return c
		}
	}
	if c := natural(a.tag, b.tag); c != 0 {
		return c
	}
	return strings.Compare(a.tag, b.tag)
}

// natural compares digit runs by value, so that "r9" sorts before "r10".
func natural(a, b string) int {
	for a != "" && b != "" {
		da, db := digits(a), digits(b)
		if da > 0 && db > 0 {
			x, y := strings.TrimLeft(a[:da], "0"), strings.TrimLeft(b[:db], "0")
			if len(x) != len(y) {
				return len(x) - len(y)
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
			a, b = a[da:], b[db:]
			continue
		}
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b)
}

func digits(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

// Decode reads a stored filter.
func Decode(raw []byte) (Filter, error) {
	var f Filter
	err := json.Unmarshal(raw, &f)
	return f, err
}

// MatchRepositories applies a repository pattern. Unlike tag patterns it must
// match the whole name: matching part of a path would pull in other teams'
// repositories.
func MatchRepositories(pattern string, all []string) ([]string, error) {
	if _, err := CompilePattern(pattern); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(`^(?:` + pattern + `)$`)
	if err != nil {
		return nil, fmt.Errorf("%q is not a valid RE2 pattern", pattern)
	}
	out := []string{}
	for _, name := range all {
		if re.MatchString(name) {
			out = append(out, name)
		}
	}
	if len(out) > MaxRepositories {
		return nil, fmt.Errorf("the pattern matches %d repositories; the limit is %d", len(out), MaxRepositories)
	}
	return out, nil
}
