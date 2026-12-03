// SPDX-License-Identifier: Apache-2.0

// Package gate decides whether an image may be pushed. It is pure, and the
// decision that must not be wrong: anything unproven blocks.
package gate

import "ocisync/internal/scan"

// Key identifies what an acceptance covers inside one project and repository.
type Key struct{ Vuln, Family, Package, Version string }

// KeyOf identifies a finding.
func KeyOf(f scan.Finding) Key { return Key{f.Vuln, f.Family, f.Package, f.Version} }

// Input is everything the decision depends on.
type Input struct {
	// Platforms holds one entry per platform image. None means nothing was
	// scanned, which never passes.
	Platforms []Platform
	// Accepted reports whether a validated, unexpired entry covers the finding.
	Accepted func(scan.Finding) bool
	// BlockUnscannable makes content no source can judge block.
	BlockUnscannable bool
}

// Platform is one scanned platform image.
type Platform struct {
	Scanned bool
	Reasons []string // why the scan is incomplete
	// Unscannable counts what no source can judge.
	Unscannable int
	Findings    []scan.Finding
}

// Decision is the result.
type Decision struct {
	Passed     bool
	Incomplete []string       // reasons, without duplicates
	Blocking   []scan.Finding // Critical and High without a valid entry
}

// Decide applies the rule: every Critical or High finding of every platform
// needs a valid entry, and every scan must be complete.
func Decide(in Input) Decision {
	var d Decision
	seen := map[string]bool{}
	incomplete := func(r string) {
		if !seen[r] {
			seen[r] = true
			d.Incomplete = append(d.Incomplete, r)
		}
	}
	if len(in.Platforms) == 0 {
		incomplete("nothing was scanned")
	}
	blocked := map[Key]bool{}
	for _, p := range in.Platforms {
		// Reasons alone block, and say more.
		if !p.Scanned && len(p.Reasons) == 0 {
			incomplete("a platform was not scanned")
		}
		for _, r := range p.Reasons {
			incomplete(r)
		}
		if in.BlockUnscannable && p.Unscannable > 0 {
			incomplete("the image holds content that no source can judge")
		}
		for _, f := range p.Findings {
			// Anything that is not clearly Medium or Low blocks.
			if f.Severity == scan.Medium || f.Severity == scan.Low {
				continue
			}
			k := KeyOf(f)
			// Asked per finding: the same risk may be worse on another platform.
			if blocked[k] || in.Accepted != nil && in.Accepted(f) {
				continue
			}
			blocked[k] = true
			d.Blocking = append(d.Blocking, f)
		}
	}
	d.Passed = len(d.Incomplete) == 0 && len(d.Blocking) == 0
	return d
}
