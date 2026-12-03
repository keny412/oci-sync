// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Suggestion is a starting pattern derived from the tags themselves.
type Suggestion struct {
	Pattern string `json:"pattern"`
	Count   int    `json:"count"`
	Example string `json:"example"`
}

var digitRun = regexp.MustCompile(`[0-9]+`)

// Suggest groups tags by shape, with digit runs generalized, and proposes the
// most useful shapes: releases first, then by how many tags they cover.
func Suggest(tags []string, limit int) []Suggestion {
	type group struct {
		Suggestion
		rank   int
		newest version
	}
	groups := map[string]*group{}
	for _, tag := range tags {
		if !tagRE.MatchString(tag) || !digitRun.MatchString(tag) || strings.HasPrefix(tag, "sha256-") {
			continue
		}
		p := "^" + shape(tag) + "$"
		v := parse(tag)
		g := groups[p]
		if g == nil {
			g = &group{Suggestion: Suggestion{Pattern: p}, newest: v}
			switch {
			case v.v != nil && v.v.Prerelease() == "" && strings.Count(tag, ".") >= 2:
				g.rank = 0 // a full release, such as 1.25.3
			case v.v != nil && v.v.Prerelease() == "":
				g.rank = 1
			default:
				g.rank = 2
			}
			groups[p] = g
		}
		g.Count++
		if v.compare(g.newest) >= 0 {
			g.newest, g.Example = v, tag
		}
	}
	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	slices.SortFunc(list, func(a, b *group) int {
		return cmp.Or(a.rank-b.rank, b.Count-a.Count, strings.Compare(a.Pattern, b.Pattern))
	})
	out := []Suggestion{}
	for _, g := range list[:min(limit, len(list))] {
		out = append(out, g.Suggestion)
	}
	return out
}

func shape(tag string) string {
	var b strings.Builder
	last := 0
	for _, m := range digitRun.FindAllStringIndex(tag, -1) {
		b.WriteString(regexp.QuoteMeta(tag[last:m[0]]))
		b.WriteString(`\d+`)
		last = m[1]
	}
	b.WriteString(regexp.QuoteMeta(tag[last:]))
	return b.String()
}
