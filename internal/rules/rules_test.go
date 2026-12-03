// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

const d1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func matched(r Result) []string {
	out := []string{}
	for _, m := range r.Matched {
		out = append(out, m.Tag)
	}
	return out
}

func eval(t *testing.T, f Filter, tags []string, age Age) Result {
	t.Helper()
	c, err := f.Compile()
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Evaluate(tags, now, age)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFilter(t *testing.T) {
	tags := []string{"latest", "1", "1.24", "1.24.9", "1.25.2", "1.25.10", "v1.26.0", "1.27.0-rc1", "1.25.3-alpine", "20240101", "nightly-r9", "nightly-r10"}
	for name, c := range map[string]struct {
		f    Filter
		want []string
	}{
		"empty selects everything": {Filter{}, []string{"1.27.0-rc1", "v1.26.0", "1.25.10", "1.25.3-alpine", "1.25.2", "1.24.9", "1.24", "nightly-r10", "nightly-r9", "latest", "20240101", "1"}},
		"include is unanchored":    {Filter{Include: []string{"alpine"}}, []string{"1.25.3-alpine"}},
		"any include":              {Filter{Include: []string{"^latest$", "^1$"}}, []string{"latest", "1"}},
		"exclude beats include":    {Filter{Include: []string{`^1\.25\.`}, Exclude: []string{"alpine"}}, []string{"1.25.10", "1.25.2"}},
		"semver skips prereleases": {Filter{Semver: ">=1.25"}, []string{"v1.26.0", "1.25.10", "1.25.2"}},
		"semver with prereleases":  {Filter{Semver: ">=1.26-0"}, []string{"1.27.0-rc1", "v1.26.0"}},
		"a date is not a version":  {Filter{Semver: ">=2"}, []string{}},
		"latest N is numeric":      {Filter{Include: []string{`^1\.25\.\d+$`}, LatestN: 1}, []string{"1.25.10"}},
		"versions before dates":    {Filter{Exclude: []string{"-"}, LatestN: 1}, []string{"v1.26.0"}},
		"natural order":            {Filter{Include: []string{"^nightly"}, LatestN: 1}, []string{"nightly-r10"}},
		"only pins":                {Filter{Pins: []Pin{{"1.24.9", d1}}}, []string{"1.24.9"}},
		"pins beside filters":      {Filter{Include: []string{"^latest$"}, LatestN: 1, Pins: []Pin{{"1.24.9", d1}}}, []string{"latest", "1.24.9"}},
		"a pin survives exclude":   {Filter{Exclude: []string{"."}, Pins: []Pin{{"1.24.9", d1}}}, []string{"1.24.9"}},
		"a pin no longer listed":   {Filter{Pins: []Pin{{"gone", d1}}}, []string{"gone"}},
	} {
		if got := matched(eval(t, c.f, tags, nil)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
	if r := eval(t, Filter{Pins: []Pin{{"1.24.9", d1}}}, tags, nil); r.Matched[0].Digest != d1 {
		t.Errorf("the pinned digest was lost: %+v", r.Matched)
	}
	if r := eval(t, Filter{}, []string{"ok", "bad tag", "../x", "", "a\nb", strings.Repeat("a", 129)}, nil); !slices.Equal(matched(r), []string{"ok"}) {
		t.Errorf("hostile tags were selected: %v", matched(r))
	}
}

func TestMaxAge(t *testing.T) {
	ages := map[string]int{"1.3.0": 1, "1.2.0": 40, "1.1.0": 20, "1.0.0": 5}
	var asked []string
	age := func(tag string) (time.Time, error) {
		asked = append(asked, tag)
		return now.AddDate(0, 0, -ages[tag]), nil
	}
	tags := []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0"}
	// N counts only tags that are young enough, and stops asking once it has N.
	r := eval(t, Filter{MaxAgeDays: 30, LatestN: 2}, tags, age)
	if !slices.Equal(matched(r), []string{"1.3.0", "1.1.0"}) || r.AgePending || !slices.Equal(asked, []string{"1.3.0", "1.2.0", "1.1.0"}) {
		t.Errorf("%v, asked %v", matched(r), asked)
	}
	if r := eval(t, Filter{MaxAgeDays: 20}, tags, age); !slices.Equal(matched(r), []string{"1.3.0", "1.1.0", "1.0.0"}) {
		t.Errorf("exactly at the limit: %v", matched(r))
	}
	if r := eval(t, Filter{MaxAgeDays: 30}, tags, nil); !r.AgePending || len(r.Matched) != 4 {
		t.Errorf("preview: %+v", r)
	}
	c, _ := Filter{MaxAgeDays: 30}.Compile()
	if _, err := c.Evaluate(tags, now, func(string) (time.Time, error) { return time.Time{}, errors.New("x") }); err == nil {
		t.Error("an unknown age was ignored")
	}
}

func TestInvalidFilters(t *testing.T) {
	many := func(n int) []string { return slices.Repeat([]string{"a"}, n) }
	for name, f := range map[string]Filter{
		"bad regex": {Include: []string{"("}}, "backreference": {Include: []string{`(a)\1`}}, "lookahead": {Exclude: []string{"(?!a)"}},
		"empty pattern": {Include: []string{""}}, "long pattern": {Include: []string{strings.Repeat("a", 513)}},
		"huge repeat": {Include: []string{"(a{1000}){1000}"}}, "many patterns": {Exclude: many(21)},
		"bad semver": {Semver: "banana"}, "long semver": {Semver: strings.Repeat("1", 257)},
		"negative N": {LatestN: -1}, "big N": {LatestN: 1001}, "negative age": {MaxAgeDays: -1}, "big age": {MaxAgeDays: 3651},
		"bad arch": {Architectures: []string{"amd64"}}, "arch twice": {Architectures: []string{"linux/amd64", "linux/amd64"}},
		"bad digest": {Pins: []Pin{{"a", "sha256:1"}}}, "upper digest": {Pins: []Pin{{"a", strings.Replace(d1, "1111", "AAAA", 1)}}},
		"bad pin tag": {Pins: []Pin{{"a b", d1}}}, "pinned twice": {Pins: []Pin{{"a", d1}, {"a", d1}}},
	} {
		if _, err := f.Compile(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := (Filter{Architectures: []string{"linux/amd64", "linux/arm64/v8"}, Pins: []Pin{{"a", d1}}}).Compile(); err != nil {
		t.Error(err)
	}
}

// Properties that must hold for any filter and any tags, checked against a
// plain reimplementation on random input.
func TestProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 26))
	pick := func(s []string) string { return s[rng.IntN(len(s))] }
	for range 20_000 {
		var tags []string
		for range rng.IntN(25) {
			tags = append(tags, fmt.Sprintf("%s%d.%d%s", pick([]string{"", "v", "r"}), rng.IntN(4), rng.IntN(12),
				pick([]string{"", ".0", ".1", "-alpine", "-rc1", " bad"})))
		}
		f := Filter{}
		if rng.IntN(2) == 0 {
			f.Include = []string{pick([]string{"^v", `^\d`, "1", "alpine$"})}
		}
		if rng.IntN(2) == 0 {
			f.Exclude = []string{pick([]string{"rc", "alpine", "^r", `\.0$`})}
		}
		if rng.IntN(2) == 0 {
			f.Semver = pick([]string{">=1", "^2", "<3", ">=1.5-0"})
		}
		if rng.IntN(2) == 0 {
			f.LatestN = 1 + rng.IntN(5)
		}
		if rng.IntN(4) == 0 {
			f.Pins = []Pin{{"1.1", d1}}
		}
		ages := map[string]time.Time{}
		var age Age
		if rng.IntN(2) == 0 {
			f.MaxAgeDays = 10
			for _, tag := range tags {
				ages[tag] = now.AddDate(0, 0, -rng.IntN(20))
			}
			age = func(tag string) (time.Time, error) { return ages[tag], nil }
		}
		r := eval(t, f, tags, age)
		where := fmt.Sprintf("%+v on %q gave %+v", f, tags, r)

		seen := map[string]int{}
		for _, m := range r.Matched {
			seen[m.Tag]++
		}
		for _, x := range r.Excluded {
			seen[x]++
		}
		for _, x := range r.Ignored {
			seen[x.Tag]++
		}
		for _, tag := range tags {
			if seen[tag] != 1 {
				t.Fatalf("%q is in %d lists: %s", tag, seen[tag], where)
			}
		}
		unpinned := 0
		for _, m := range r.Matched {
			if m.Digest != "" {
				continue
			}
			unpinned++
			if strings.Contains(m.Tag, " ") || len(f.Exclude) > 0 && regexp.MustCompile(f.Exclude[0]).MatchString(m.Tag) ||
				len(f.Include) > 0 && !regexp.MustCompile(f.Include[0]).MatchString(m.Tag) ||
				f.MaxAgeDays > 0 && ages[m.Tag].Before(now.AddDate(0, 0, -10)) {
				t.Fatalf("%q should not match: %s", m.Tag, where)
			}
		}
		if f.LatestN > 0 && unpinned > f.LatestN {
			t.Fatalf("more than N: %s", where)
		}
		// N only ever drops tags ranked below the ones it keeps.
		if f.LatestN > 0 {
			g := f
			g.LatestN, g.Pins = 0, nil
			if c, _ := f.Compile(); c.selects() {
				all := []string{}
				for _, tag := range matched(eval(t, g, tags, age)) {
					if len(f.Pins) == 0 || tag != f.Pins[0].Tag {
						all = append(all, tag)
					}
				}
				if want := all[:min(f.LatestN, len(all))]; !slices.Equal(matched(r)[:unpinned], want) {
					t.Fatalf("want %v: %s", want, where)
				}
			}
		}
		shuffled := slices.Clone(tags)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if s := eval(t, f, append(shuffled, shuffled...), age); fmt.Sprint(s) != fmt.Sprint(r) {
			t.Fatalf("order or duplicates matter: %v vs %s", s, where)
		}
	}
}

// compare must be a consistent total order, or sorting is undefined.
func TestOrdering(t *testing.T) {
	tags := []string{"1.0", "1.0.0", "v1.0.0", "1", "01", "1.0-rc1", "1.0+b1", "1.0+b2", "latest", "r9", "r10", "r010", "20240101", "a", "a1", "a01", "1.2.3.4", "9.9.9-x"}
	sign := func(n int) int { return max(-1, min(1, n)) }
	for _, a := range tags {
		for _, b := range tags {
			x, y := parse(a), parse(b)
			if sign(x.compare(y)) != -sign(y.compare(x)) || (a != b) != (x.compare(y) != 0) {
				t.Errorf("%s and %s: %d, %d", a, b, x.compare(y), y.compare(x))
			}
			for _, c := range tags {
				z := parse(c)
				if x.compare(y) < 0 && y.compare(z) < 0 && x.compare(z) >= 0 {
					t.Errorf("not transitive: %s < %s < %s", a, b, c)
				}
			}
		}
	}
}

func TestSuggest(t *testing.T) {
	tags := []string{"latest", "1", "1.25", "1.25.1", "1.25.10", "1.25.9", "1.25.1-alpine", "1.25.2-alpine", "1.25.3-alpine", "1.25.4-alpine", "stable", "sha256-abc1.sig", "bad tag 1"}
	got := Suggest(tags, 3)
	want := []Suggestion{{`^\d+\.\d+\.\d+$`, 3, "1.25.10"}, {`^\d+\.\d+$`, 1, "1.25"}, {`^\d+\.\d+\.\d+-alpine$`, 4, "1.25.4-alpine"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v", got)
	}
	for _, s := range Suggest(tags, 99) {
		if n := len(eval(t, Filter{Include: []string{s.Pattern}}, tags, nil).Matched); n != s.Count {
			t.Errorf("%s claims %d tags and matches %d", s.Pattern, s.Count, n)
		}
	}
	if got := Suggest([]string{"latest"}, 5); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func FuzzCompile(f *testing.F) {
	f.Add("^1", ">=1", "1.0")
	f.Fuzz(func(t *testing.T, re, sv, tag string) {
		c, err := Filter{Include: []string{re}, Semver: sv}.Compile()
		if err != nil {
			return
		}
		if _, err := c.Evaluate([]string{tag, "1.0.0"}, now, nil); err != nil {
			t.Error(err)
		}
		Suggest([]string{tag}, 5)
	})
}

func TestMatchRepositories(t *testing.T) {
	all := []string{"team-a/api", "team-a/web", "other/team-a/evil", "team-a", "x/team-b", "team-b/y", "team-b"}
	for p, want := range map[string][]string{
		"team-a/.*":     {"team-a/api", "team-a/web"},
		"team-a":        {"team-a"},
		"team-a|team-b": {"team-a", "team-b"}, // alternation must not escape the anchors
		"nothing":       {},
	} {
		if got, err := MatchRepositories(p, all); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
	for _, p := range []string{"", "(", "a)|(b", strings.Repeat("a", 513)} {
		if _, err := MatchRepositories(p, all); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	many := []string{}
	for i := range MaxRepositories + 1 {
		many = append(many, fmt.Sprintf("r%d", i))
	}
	if _, err := MatchRepositories("r.*", many); err == nil {
		t.Error("too many repositories accepted")
	}
	if got, err := MatchRepositories("r.*", many[1:]); err != nil || len(got) != MaxRepositories {
		t.Errorf("%d %v", len(got), err)
	}
}

// Text after the last number is data, not pattern.
func TestSuggestQuotes(t *testing.T) {
	tags := []string{"1.0.0+b.x", "1.0.1+b.x", "1.0.0bbbzx"}
	for _, s := range Suggest(tags, 9) {
		if n := len(eval(t, Filter{Include: []string{s.Pattern}}, tags, nil).Matched); n != s.Count {
			t.Errorf("%s claims %d tags and matches %d", s.Pattern, s.Count, n)
		}
	}
}
