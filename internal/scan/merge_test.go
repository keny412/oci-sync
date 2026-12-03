// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

func TestMergeSeverity(t *testing.T) {
	raw := func(src string, s Severity, nvd bool) Raw {
		return Raw{Source: src, ID: "CVE-2026-1000", Family: "npm", Package: "a", Version: "1", Severity: s, FromNVD: nvd}
	}
	nvd := func(score float64) func(string) Enrichment {
		return func(string) Enrichment { return Enrichment{CVSS: score, Rated: score > 0} }
	}
	for name, c := range map[string]struct {
		raw   []Raw
		nvd   float64
		want  Severity
		rated bool
	}{
		"the highest source wins":           {[]Raw{raw("trivy", Low, false), raw("osv", High, false)}, 0, High, true},
		"NVD does not raise a rating":       {[]Raw{raw("trivy", Low, false)}, 9.8, Low, true},
		"NVD decides when nobody rates":     {[]Raw{raw("osv", Unknown, false)}, 9.8, Critical, true},
		"NVD through Trivy is still NVD":    {[]Raw{raw("trivy", Critical, true), raw("osv", Medium, false)}, 0, Medium, true},
		"NVD through Trivy decides alone":   {[]Raw{raw("trivy", Medium, true)}, 0, Medium, true},
		"unrated fails closed":              {[]Raw{raw("osv", Unknown, false)}, 0, High, false},
		"a low NVD score is a rating":       {[]Raw{raw("osv", Unknown, false)}, 0.1, Low, true},
		"two NVD opinions: the higher wins": {[]Raw{raw("trivy", Medium, true)}, 9.8, Critical, true},
	} {
		f := Merge(c.raw, nvd(c.nvd), Rating{})
		if len(f) != 1 || f[0].Severity != c.want || f[0].Rated != c.rated {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// Every loosening is off unless the platform asks for it.
func TestRating(t *testing.T) {
	distro := func(own, copied Severity) Raw {
		return Raw{Source: "osv", ID: "CVE-2026-1000", Family: "os", Package: "a", Version: "1", Severity: own, Copied: copied}
	}
	for name, c := range map[string]struct {
		raw    Raw
		rating Rating
		want   Severity
	}{
		"a copied score counts":                   {distro(Low, Critical), Rating{}, Critical},
		"unless ignored":                          {distro(Low, Critical), Rating{IgnoreCopied: true}, Low},
		"ignored, it still decides alone":         {distro(Unknown, Critical), Rating{IgnoreCopied: true}, Critical},
		"unrated is High":                         {distro(Unknown, Unknown), Rating{}, High},
		"unless the platform says Medium":         {distro(Unknown, Unknown), Rating{UnratedMedium: true}, Medium},
		"which changes nothing for rated ones":    {distro(High, Unknown), Rating{UnratedMedium: true}, High},
		"a copied Low does not lower anything":    {distro(High, Low), Rating{}, High},
		"and the other setting leaves unrated be": {distro(Unknown, Unknown), Rating{IgnoreCopied: true}, High},
	} {
		if f := Merge([]Raw{c.raw}, nil, c.rating); len(f) != 1 || f[0].Severity != c.want {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if (Rating{}).String() == (Rating{IgnoreCopied: true}).String() || (Rating{}).String() == (Rating{UnratedMedium: true}).String() {
		t.Error("a changed rating would not outdate stored scans")
	}
}

func TestMergeIdentity(t *testing.T) {
	ids := func(raw ...Raw) []string {
		out := []string{}
		for _, f := range Merge(raw, nil, Rating{}) {
			out = append(out, f.Vuln+" "+f.Family+" "+f.Package+" "+f.Version)
		}
		slices.Sort(out)
		return out
	}
	r := func(id, family, pkg, version string, aliases ...string) Raw {
		return Raw{Source: "osv", ID: id, Aliases: aliases, Family: family, Package: pkg, Version: version, Severity: High}
	}
	for name, c := range map[string]struct {
		raw  []Raw
		want []string
	}{
		"an alias joins its CVE":              {[]Raw{r("GHSA-1", "npm", "a", "1", "CVE-2026-1000"), r("CVE-2026-1000", "npm", "a", "1")}, []string{"CVE-2026-1000 npm a 1"}},
		"several CVEs stay separate":          {[]Raw{r("GHSA-1", "npm", "a", "1", "CVE-2026-1000", "CVE-2026-2000")}, []string{"CVE-2026-1000 npm a 1", "CVE-2026-2000 npm a 1"}},
		"a CVE is never another CVE":          {[]Raw{r("CVE-2026-1000", "npm", "a", "1", "CVE-2026-2000")}, []string{"CVE-2026-1000 npm a 1"}},
		"GHSA before others":                  {[]Raw{r("PYSEC-1", "pypi", "a", "1", "ghsa-x")}, []string{"GHSA-x pypi a 1"}},
		"an unknown id is kept":               {[]Raw{r("RUSTSEC-1", "cargo", "a", "1")}, []string{"RUSTSEC-1 cargo a 1"}},
		"distribution ids carry the CVE":      {[]Raw{r("DEBIAN-CVE-2026-1000", "os", "a", "1", "CVE-2026-1000")}, []string{"CVE-2026-1000 os a 1"}},
		"PyPI names are normalized":           {[]Raw{r("CVE-2026-1000", "pypi", "Foo_Bar", "1"), r("CVE-2026-1000", "pypi", "foo-bar", "1")}, []string{"CVE-2026-1000 pypi Foo_Bar 1"}},
		"Go versions are normalized":          {[]Raw{r("CVE-2026-1000", "golang", "x", "v1.2.0"), r("CVE-2026-1000", "golang", "x", "1.2.0")}, []string{"CVE-2026-1000 golang x v1.2.0"}},
		"different versions are different":    {[]Raw{r("CVE-2026-1000", "npm", "a", "1"), r("CVE-2026-1000", "npm", "a", "2")}, []string{"CVE-2026-1000 npm a 1", "CVE-2026-1000 npm a 2"}},
		"different ecosystems are different":  {[]Raw{r("CVE-2026-1000", "npm", "a", "1"), r("CVE-2026-1000", "pypi", "a", "1")}, []string{"CVE-2026-1000 npm a 1", "CVE-2026-1000 pypi a 1"}},
		"case matters where names do not say": {[]Raw{r("CVE-2026-1000", "npm", "A", "1"), r("CVE-2026-1000", "npm", "a", "1")}, []string{"CVE-2026-1000 npm A 1", "CVE-2026-1000 npm a 1"}},
	} {
		if got := ids(c.raw...); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Order must not matter, nothing may be lost, and no severity may drop.
func TestMergeProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 5000 {
		var raw []Raw
		for range rng.IntN(12) {
			raw = append(raw, Raw{Source: []string{"trivy", "osv"}[rng.IntN(2)], ID: fmt.Sprintf("CVE-2026-100%d", rng.IntN(3)), Family: "npm",
				Package: []string{"a", "b"}[rng.IntN(2)], Version: "1", Severity: Severity(rng.IntN(5)), FromNVD: rng.IntN(4) == 0})
		}
		got := Merge(raw, nil, Rating{})
		shuffled := slices.Clone(raw)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if again := Merge(shuffled, nil, Rating{}); !reflect.DeepEqual(got, again) {
			t.Fatalf("order matters:\n%+v\n%+v", got, again)
		}
		for _, r := range raw {
			i := slices.IndexFunc(got, func(f Finding) bool { return f.Vuln == r.ID && f.Package == r.Package })
			if i < 0 || !r.FromNVD && got[i].Severity < r.Severity || got[i].Severity == Unknown || !slices.Contains(got[i].Sources, r.Source) {
				t.Fatalf("%+v is not represented in %+v", r, got)
			}
		}
	}
}
