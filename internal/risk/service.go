// SPDX-License-Identifier: Apache-2.0

package risk

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"ocisync/internal/db/gen"
	"ocisync/internal/policy"
	"ocisync/internal/scan"
)

// Key is one risk: a CVE in one package version of one repository.
type Key struct {
	Registry                                   uuid.UUID
	Repository, Vuln, Family, Package, Version string
}

// Place is where a finding was seen.
type Place struct {
	Tag, Platform string
	Image         uuid.UUID
}

// Seen is a Critical or High finding as it is now, over all images of a project.
type Seen struct {
	Key
	Alias   string
	Finding scan.Finding // the worst of all places
	Places  []Place
}

// Tag is one processed tag with its blocking findings.
type Tag struct {
	Registry        uuid.UUID
	Repository, Tag string
	Status          string
	Keys            map[Key]scan.Finding
}

// Current collects a project's Critical and High findings. An empty repository
// means all of them.
func Current(ctx context.Context, q *gen.Queries, project uuid.UUID, repository string) (map[Key]*Seen, []*Tag, error) {
	rows, err := q.ProjectScans(ctx, gen.ProjectScansParams{ProjectID: project, Repository: repository})
	if err != nil {
		return nil, nil, err
	}
	out := map[Key]*Seen{}
	tags := map[[3]string]*Tag{}
	var order []*Tag
	for _, r := range rows {
		id := [3]string{r.RegistryID.String(), r.Repository, r.Tag}
		t := tags[id]
		if t == nil {
			t = &Tag{r.RegistryID, r.Repository, r.Tag, r.Status, map[Key]scan.Finding{}}
			tags[id] = t
			order = append(order, t)
		}
		var fs []scan.Finding
		if err := json.Unmarshal(r.Findings, &fs); err != nil {
			return nil, nil, err
		}
		for _, f := range fs {
			if f.Severity < scan.High {
				continue
			}
			k := Key{r.RegistryID, r.Repository, f.Vuln, f.Family, f.Package, f.Version}
			s := out[k]
			if s == nil {
				s = &Seen{Key: k, Alias: r.Alias, Finding: f}
				out[k] = s
			}
			s.Finding.Severity, s.Finding.KEV = max(s.Finding.Severity, f.Severity), s.Finding.KEV || f.KEV
			s.Finding.Fixed = cmp.Or(s.Finding.Fixed, f.Fixed)
			s.Places = append(s.Places, Place{r.Tag, r.Platform, r.ImageID})
			if old, ok := t.Keys[k]; ok {
				f.Severity, f.KEV = max(f.Severity, old.Severity), f.KEV || old.KEV
			}
			t.Keys[k] = f
		}
	}
	return out, order, nil
}

// KeyOf is the risk an entry is about.
func KeyOf(e gen.RiskEntry) Key {
	return Key{e.RegistryID, e.Repository, e.Vuln, e.Family, e.Package, e.Version}
}

// FromRow builds what decisions depend on.
func FromRow(e gen.RiskEntry, validators []uuid.UUID) Entry {
	return Entry{ID: e.ID, State: e.State, Requester: e.RequestedBy, Expires: e.ExpiresOn, Severity: scan.Severity(e.Severity), Validators: validators}
}

// Standing is the entry that speaks for a risk today.
type Standing struct {
	Row   gen.RiskRowsRow
	Entry Entry
}

// Standings picks, per risk, the valid entry, else the open one, else the newest.
func Standings(rows []gen.RiskRowsRow, today time.Time) map[Key]Standing {
	rank := func(s Standing) int {
		switch s.Entry.Status(today) {
		case Validated:
			return 3
		case Pending, PendingSecond:
			return 2
		case Expired, Rejected:
			return 1
		}
		return 0
	}
	out := map[Key]Standing{}
	for _, r := range rows { // newest first
		s := Standing{r, FromRow(r.RiskEntry, r.ValidatorIds)}
		k := KeyOf(r.RiskEntry)
		if old, ok := out[k]; !ok || rank(s) > rank(old) {
			out[k] = s
		}
	}
	return out
}

// Why a finding is in the inbox.
const (
	New         = "new"
	Worse       = "worse"        // more severe than when it was accepted
	SecondWants = "needs_second" // known exploited since: another risk manager must agree
)

// InboxStatus says why a finding needs attention, or "" when it does not.
func InboxStatus(s *Seen, st Standing, known bool, p policy.Policy, today time.Time) string {
	if !known {
		return New
	}
	switch status := st.Entry.Status(today); status {
	case Validated:
		if st.Entry.Covers(s.Finding, p, today) {
			return ""
		}
		if s.Finding.Severity > st.Entry.Severity {
			return Worse
		}
		return SecondWants
	case Pending, PendingSecond:
		return ""
	case Expired, Rejected:
		return status
	}
	return New
}

// Unblocked reports whether a tag that was blocked would pass now.
func Unblocked(t *Tag, standings map[Key]Standing, p policy.Policy, today time.Time) bool {
	if t.Status != "blocked" {
		return false
	}
	for k, f := range t.Keys {
		if st, ok := standings[k]; !ok || !st.Entry.Covers(f, p, today) {
			return false
		}
	}
	return true
}

// ErrNotFound means no image of the project has the finding any more.
var ErrNotFound = errors.New("no image of this project has this Critical or High finding")

// SortSeen orders an inbox: known exploited first, then by severity and EPSS.
func SortSeen(list []*Seen) {
	slices.SortFunc(list, func(a, b *Seen) int {
		k := func(s *Seen) int {
			if s.Finding.KEV {
				return 0
			}
			return 1
		}
		return cmp.Or(k(a)-k(b), cmp.Compare(b.Finding.Severity, a.Finding.Severity), cmp.Compare(b.Finding.EPSS, a.Finding.EPSS),
			cmp.Compare(a.Vuln, b.Vuln), cmp.Compare(a.Repository, b.Repository), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Version, b.Version))
	})
}
