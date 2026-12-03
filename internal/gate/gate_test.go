// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"math/rand/v2"
	"testing"

	"ocisync/internal/scan"
)

func f(vuln string, s scan.Severity) scan.Finding {
	return scan.Finding{Vuln: vuln, Package: "a", Version: "1", Severity: s}
}

func p(fs ...scan.Finding) Platform { return Platform{Scanned: true, Findings: fs} }

func only(keys ...string) func(scan.Finding) bool {
	return func(f scan.Finding) bool {
		for _, v := range keys {
			if KeyOf(f) == (Key{v, "", "a", "1"}) {
				return true
			}
		}
		return false
	}
}

func TestDecide(t *testing.T) {
	for name, c := range map[string]struct {
		in       Input
		passed   bool
		blocking int
	}{
		"clean":                         {Input{Platforms: []Platform{p()}}, true, 0},
		"medium and low never block":    {Input{Platforms: []Platform{p(f("C1", scan.Medium), f("C2", scan.Low))}}, true, 0},
		"high blocks":                   {Input{Platforms: []Platform{p(f("C1", scan.High))}}, false, 1},
		"critical blocks":               {Input{Platforms: []Platform{p(f("C1", scan.Critical))}}, false, 1},
		"unknown blocks":                {Input{Platforms: []Platform{p(f("C1", scan.Unknown))}}, false, 1},
		"nonsense severity blocks":      {Input{Platforms: []Platform{p(f("C1", 99))}}, false, 1},
		"accepted":                      {Input{Platforms: []Platform{p(f("C1", scan.High))}, Accepted: only("C1")}, true, 0},
		"one of two accepted":           {Input{Platforms: []Platform{p(f("C1", scan.High), f("C2", scan.Critical))}, Accepted: only("C1")}, false, 1},
		"another package is not":        {Input{Platforms: []Platform{p(scan.Finding{Vuln: "C1", Package: "b", Version: "1", Severity: scan.High})}, Accepted: only("C1")}, false, 1},
		"another version is not":        {Input{Platforms: []Platform{p(scan.Finding{Vuln: "C1", Package: "a", Version: "2", Severity: scan.High})}, Accepted: only("C1")}, false, 1},
		"another ecosystem is not":      {Input{Platforms: []Platform{p(scan.Finding{Vuln: "C1", Family: "npm", Package: "a", Version: "1", Severity: scan.High})}, Accepted: only("C1")}, false, 1},
		"unscannable is reported only":  {Input{Platforms: []Platform{{Scanned: true, Unscannable: 3}}}, true, 0},
		"unless the policy says so":     {Input{Platforms: []Platform{{Scanned: true, Unscannable: 3}}, BlockUnscannable: true}, false, 0},
		"and there is something":        {Input{Platforms: []Platform{{Scanned: true}}, BlockUnscannable: true}, true, 0},
		"any platform blocks":           {Input{Platforms: []Platform{p(), p(f("C1", scan.High))}}, false, 1},
		"the same finding counts once":  {Input{Platforms: []Platform{p(f("C1", scan.High)), p(f("C1", scan.High))}}, false, 1},
		"nothing scanned":               {Input{}, false, 0},
		"one platform not scanned":      {Input{Platforms: []Platform{p(), {}}}, false, 0},
		"incomplete":                    {Input{Platforms: []Platform{{Scanned: true, Reasons: []string{"maven"}}}}, false, 0},
		"acceptance is not completion":  {Input{Platforms: []Platform{{Scanned: true, Reasons: []string{"x"}, Findings: []scan.Finding{f("C1", scan.High)}}}, Accepted: only("C1")}, false, 0},
		"no acceptance function blocks": {Input{Platforms: []Platform{p(f("C1", scan.High))}, Accepted: nil}, false, 1},
	} {
		d := Decide(c.in)
		if d.Passed != c.passed || len(d.Blocking) != c.blocking || !c.passed && len(d.Blocking) == 0 && len(d.Incomplete) == 0 {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// Passing implies, independently recomputed, that nothing is unaccepted.
func TestNeverPassesUnproven(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for range 50_000 {
		var in Input
		ok, acc := true, map[Key]bool{}
		for range rng.IntN(3) {
			pl := Platform{Scanned: rng.IntN(8) > 0}
			if rng.IntN(8) == 0 {
				pl.Reasons = []string{"r"}
			}
			for range rng.IntN(4) {
				x := f(string(rune('A'+rng.IntN(4))), scan.Severity(rng.IntN(5)))
				k := KeyOf(x)
				if _, set := acc[k]; !set {
					acc[k] = rng.IntN(2) == 0
				}
				ok = ok && (x.Severity == scan.Low || x.Severity == scan.Medium || acc[k])
				pl.Findings = append(pl.Findings, x)
			}
			ok = ok && pl.Scanned && len(pl.Reasons) == 0
			in.Platforms = append(in.Platforms, pl)
		}
		in.Accepted = func(f scan.Finding) bool { return acc[KeyOf(f)] }
		if got := Decide(in); got.Passed != (ok && len(in.Platforms) > 0) {
			t.Fatalf("%+v gave %+v", in, got)
		}
	}
}
