// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Enrichment is what NVD, KEV and EPSS say about a CVE.
type Enrichment struct {
	CVSS  float64
	Rated bool
	CWE   []string
	KEV   bool
	EPSS  float64
}

var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// identities lists what a raw finding is about. An advisory that covers several
// CVEs becomes several findings: merging them would let one acceptance silently
// cover another CVE.
func identities(r Raw) []string {
	all := append([]string{r.ID}, r.Aliases...)
	var cves []string
	for _, id := range all {
		id = strings.ToUpper(id)
		if cveRE.MatchString(id) && !slices.Contains(cves, id) {
			cves = append(cves, id)
		}
	}
	// A record that is itself a CVE is about that CVE, whatever it links to.
	if id := strings.ToUpper(r.ID); cveRE.MatchString(id) {
		return []string{id}
	}
	if len(cves) > 0 {
		return cves
	}
	for _, id := range all {
		if rest, ok := strings.CutPrefix(strings.ToUpper(id), "GHSA-"); ok {
			return []string{"GHSA-" + strings.ToLower(rest)}
		}
	}
	return []string{r.ID}
}

var pySep = regexp.MustCompile(`[-_.]+`)

// key normalizes what sources spell differently about the same package.
func key(r Raw, id string) string {
	name, version := r.Package, r.Version
	switch r.Family {
	case "pypi":
		name = strings.ToLower(pySep.ReplaceAllString(name, "-"))
	case "golang":
		version = strings.TrimPrefix(strings.TrimPrefix(version, "go"), "v")
	case "nuget", "composer":
		name = strings.ToLower(name)
	}
	if r.Family != "golang" && r.Family != "os" {
		version = strings.TrimPrefix(version, "v")
	}
	return strings.Join([]string{id, r.Family, name, version}, "\x00")
}

// Rating is the platform's choice of what decides a severity. The zero value is
// the strict one.
type Rating struct {
	// IgnoreCopied makes scores that distributions only pass on count no more
	// than NVD's: they decide when nobody else rates the finding.
	IgnoreCopied bool
	// UnratedMedium treats findings nobody rates as Medium, which does not
	// block. By default they are High, which does.
	UnratedMedium bool
}

// String identifies the choice, so that changing it outdates stored scans.
func (r Rating) String() string {
	return fmt.Sprintf("ignoreCopied=%v unratedMedium=%v", r.IgnoreCopied, r.UnratedMedium)
}

// Merge combines every source's findings. A finding's severity is the highest
// any detecting source gave it. NVD decides only when none did.
func Merge(raw []Raw, enrich func(cve string) Enrichment, rating Rating) []Finding {
	type acc struct {
		Finding
		nvd Severity // a rating some source copied from NVD
	}
	found := map[string]*acc{}
	// A fixed order makes ties, such as which title wins, reproducible.
	raw = slices.Clone(raw)
	slices.SortStableFunc(raw, func(a, b Raw) int {
		return cmp.Or(-cmp.Compare(a.Source, b.Source), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Binary, b.Binary))
	})
	for _, r := range raw {
		for _, id := range identities(r) {
			k := key(r, id)
			f := found[k]
			if f == nil {
				f = &acc{Finding: Finding{Vuln: id, Family: r.Family, Package: r.Package, Version: r.Version, Aliases: []string{}, Sources: []string{}}}
				found[k] = f
			}
			if r.FromNVD {
				f.nvd = max(f.nvd, r.Severity)
			} else {
				f.Severity = max(f.Severity, r.Severity)
			}
			if rating.IgnoreCopied {
				f.nvd = max(f.nvd, r.Copied)
			} else {
				f.Severity = max(f.Severity, r.Copied)
			}
			f.Fixed, f.Title = cmp.Or(f.Fixed, r.Fixed), cmp.Or(f.Title, r.Title)
			add(&f.Sources, r.Source)
			add(&f.Binaries, r.Binary)
			for _, a := range append([]string{r.ID}, r.Aliases...) {
				// Other CVEs are findings of their own, not aliases.
				if a != id && !cveRE.MatchString(strings.ToUpper(a)) {
					add(&f.Aliases, a)
				}
			}
		}
	}
	out := make([]Finding, 0, len(found))
	for _, f := range found {
		if cveRE.MatchString(f.Vuln) && enrich != nil {
			e := enrich(f.Vuln)
			f.CVSS, f.CWE, f.KEV, f.EPSS = e.CVSS, e.CWE, e.KEV, e.EPSS
			if e.Rated {
				f.nvd = max(f.nvd, FromScore(e.CVSS))
			}
		}
		if f.Severity == Unknown {
			f.Severity = f.nvd
		}
		f.Rated = f.Severity != Unknown
		if !f.Rated {
			f.Severity = High // fail closed
			if rating.UnratedMedium {
				f.Severity = Medium
			}
		}
		for _, l := range []*[]string{&f.Sources, &f.Binaries, &f.Aliases} {
			slices.Sort(*l)
		}
		out = append(out, f.Finding)
	}
	slices.SortFunc(out, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.Vuln, b.Vuln), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Version, b.Version))
	})
	return out
}

func add(l *[]string, s string) {
	if s != "" && !slices.Contains(*l, s) {
		*l = append(*l, s)
	}
}
