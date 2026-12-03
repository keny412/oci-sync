// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/google/osv-scanner/v2/pkg/osvscanner"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
	"go.etcd.io/bbolt"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	dbtypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/cache"
	ospkgdetector "github.com/aquasecurity/trivy/pkg/detector/ospkg"
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/scan/langpkg"
	"github.com/aquasecurity/trivy/pkg/scan/local"
	"github.com/aquasecurity/trivy/pkg/scan/ospkg"
	ttypes "github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vulnerability"
)

func match(ctx context.Context, req Match) (*Matches, error) {
	out := &Matches{Raw: []Raw{}, Unscannable: []Unscannable{}, Reasons: []string{}}
	if req.TrivyDB == "" && req.OSVDB == "" {
		return nil, errors.New("no vulnerability source is enabled")
	}
	osCovered := false
	if req.TrivyDB != "" {
		var err error
		if osCovered, err = matchTrivy(ctx, req, out); err != nil {
			return nil, fmt.Errorf("trivy: %w", err)
		}
	}
	if req.OSVDB != "" {
		if err := matchOSV(req, osCovered, out); err != nil {
			return nil, fmt.Errorf("osv: %w", err)
		}
	}
	return out, nil
}

// families maps Trivy's package types to purl types, so that both sources name
// the same package the same way.
var families = map[string]string{
	"gobinary": "golang", "gomod": "golang", "jar": "maven", "pom": "maven", "gradle": "maven", "sbt": "maven",
	"node-pkg": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm",
	"python-pkg": "pypi", "pip": "pypi", "pipenv": "pypi", "poetry": "pypi", "uv": "pypi", "pylock": "pypi",
	"gemspec": "gem", "bundler": "gem", "rustbinary": "cargo", "cargo": "cargo", "composer": "composer", "composer-vendor": "composer",
	"dotnet-core": "nuget", "nuget": "nuget", "packages-props": "nuget", "pubspec-lock": "pub", "hex": "hex", "conda-pkg": "conda",
}

// matchTrivy reports whether the OS packages were really evaluated.
func matchTrivy(ctx context.Context, req Match, out *Matches) (osCovered bool, err error) {
	var target ttypes.ScanTarget
	if err := json.Unmarshal(req.Target, &target); err != nil {
		return false, err
	}
	if err := trivydb.Init(req.TrivyDB, trivydb.WithBoltOptions(&bbolt.Options{ReadOnly: true})); err != nil {
		return false, fmt.Errorf("opening the database: %w", err)
	}
	defer trivydb.Close()

	// Trivy skips an unknown or unsupported distribution without saying so.
	osCovered = len(target.Packages) == 0
	if !osCovered {
		if !target.OS.Detected() {
			out.Reasons = append(out.Reasons, "the image has OS packages but its distribution is unknown")
		} else if _, err := ospkgdetector.NewDetector(target); err != nil {
			out.Reasons = append(out.Reasons, fmt.Sprintf("the distribution %s %s is not supported", target.OS.Family, target.OS.Name))
		} else {
			osCovered = true
		}
	}
	src := map[string]string{}
	for _, p := range target.Packages {
		src[p.Name] = p.SrcName
	}
	svc := local.NewService(applier.NewApplier(cache.NewMemoryCache()), ospkg.NewScanner(), langpkg.NewScanner(), vulnerability.NewClient(trivydb.Config{}))
	// These are the command line's defaults, which the library does not apply. An
	// empty relationship list excludes every package, and an empty severity source
	// list leaves every finding unrated, both silently.
	results, osInfo, err := svc.ScanTarget(ctx, target, ttypes.ScanOptions{PkgRelationships: ftypes.Relationships,
		IncludeDevDeps: true, VulnSeveritySources: []dbtypes.SourceID{"auto"},
		PkgTypes: []string{ttypes.PkgTypeOS, ttypes.PkgTypeLibrary}, Scanners: ttypes.Scanners{ttypes.VulnerabilityScanner}})
	if err != nil {
		return false, err
	}
	if osInfo.Eosl {
		out.Unscannable = append(out.Unscannable, Unscannable{"", fmt.Sprintf("%s %s no longer receives security advisories", osInfo.Family, osInfo.Name)})
	}
	for _, r := range results {
		for _, v := range r.Vulnerabilities {
			raw := Raw{Source: "trivy", ID: v.VulnerabilityID, Aliases: v.VendorIDs, Package: v.PkgName, Version: v.InstalledVersion,
				Fixed: v.FixedVersion, Severity: ParseSeverity(v.Severity), FromNVD: v.SeveritySource == "nvd", Title: v.Title}
			if r.Class == ttypes.ClassOSPkg {
				raw.Family, raw.Binary = "os", v.PkgName
				if s := src[v.PkgName]; s != "" {
					raw.Package = s
				}
			} else if raw.Family = families[string(r.Type)]; raw.Family == "" {
				raw.Family = string(r.Type)
			}
			out.Raw = append(out.Raw, raw)
		}
	}
	return osCovered, nil
}

// osvTypes are the purl types OSV has databases for, with their names.
var osvTypes = map[string]string{"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
	"nuget": "NuGet", "composer": "Packagist", "pub": "Pub", "hex": "Hex", "cran": "CRAN"}

var osTypes = []string{"apk", "deb", "rpm", "alpm"}

// matchOSV runs osv-scanner offline. It reports neither missing databases nor
// skipped packages as errors, so both are checked here.
func matchOSV(req Match, osCovered bool, out *Matches) error {
	type component struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	}
	var list []component
	have := func(eco string) bool {
		_, err := os.Stat(filepath.Join(req.OSVDB, "osv-scalibr", eco, "all.zip"))
		return err == nil
	}
	seen, missing, sent := map[string]bool{}, map[string]bool{}, map[string]int{}
	osSent := 0
	for _, p := range withTrivy(req) {
		u, err := packageurl.FromString(p.PURL)
		if err != nil {
			out.Unscannable = append(out.Unscannable, Unscannable{p.Name, "the package identifier is malformed"})
			continue
		}
		isOS := slices.Contains(osTypes, u.Type)
		eco := osvTypes[u.Type]
		if eco == "" && !isOS {
			out.Unscannable = append(out.Unscannable, Unscannable{p.Name, "no source covers packages of type " + u.Type})
			continue
		}
		if !isOS && !have(eco) {
			missing[eco] = true
			continue
		}
		if isOS {
			if p.Source != "" { // distributions publish advisories per source package
				u.Name, u.Version = p.Source, p.SourceVers
			}
			u.Qualifiers = release(u)
		}
		if !isOS {
			// A jar and a war, or two packages of one Go module, are one thing to
			// match. Sent twice, they would look like one that went missing.
			u.Qualifiers, u.Subpath = nil, ""
		}
		s := u.ToString()
		if seen[s] {
			continue
		}
		seen[s] = true
		list = append(list, component{"library", u.Name, u.Version, s})
		if isOS {
			osSent++
		} else {
			sent[eco]++
		}
	}
	for eco := range missing {
		out.Reasons = append(out.Reasons, "the OSV database for "+eco+" is missing")
	}
	slices.Sort(out.Reasons)
	if len(list) == 0 {
		return nil
	}

	dir, err := os.MkdirTemp("", "osv-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	bom, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": list})
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "bom.cdx.json")
	if err := os.WriteFile(file, bom, 0o600); err != nil {
		return err
	}
	osvscanner.SetLogger(slog.DiscardHandler)
	res, err := osvscanner.DoScan(osvscanner.ScannerActions{LockfilePaths: []string{file}, CompareOffline: true, PluginNetworkDisabled: true,
		LocalDBPath: req.OSVDB, NoIgnore: true, ShowAllPackages: true, ShowAllVulns: true, ConfigOverridePath: emptyConfig(dir)})
	if err != nil && !errors.Is(err, osvscanner.ErrVulnerabilitiesFound) {
		return err
	}
	got, osGot := map[string]map[string]bool{}, 0
	for _, r := range res.Results {
		for _, p := range r.Packages {
			eco, _, _ := strings.Cut(p.Package.Ecosystem, ":")
			family := purlType(eco)
			if family == "os" {
				if knownRelease(p.Package.Ecosystem) && have(eco) {
					osGot++
				}
			} else {
				evaluated(got, eco, p.Package.Name+"@"+p.Package.Version)
			}
			for _, v := range p.Vulnerabilities {
				if bundle(v) {
					continue
				}
				sev, copied := osvSeverity(v, eco)
				out.Raw = append(out.Raw, Raw{Source: "osv", ID: v.GetId(), Aliases: append(slices.Clone(v.GetAliases()), v.GetUpstream()...),
					Family: family, Package: p.Package.Name, Version: p.Package.Version, Fixed: fixedIn(v, p.Package.Name),
					Severity: sev, Copied: copied, Title: v.GetSummary()})
			}
		}
	}
	out.Reasons = append(out.Reasons, gaps(sent, got)...)
	// For distributions OSV is a cross-check, and it cannot judge RPM ones at all.
	// When it is all there is, that has to be said.
	if !osCovered && osGot < osSent {
		out.Reasons = append(out.Reasons, fmt.Sprintf("%d of %d OS packages could not be evaluated", osSent-osGot, osSent))
	}
	slices.Sort(out.Reasons)
	out.Reasons = slices.Compact(out.Reasons)
	return nil
}

// evaluated notes a package OSV reported on. A variable, so that a test can
// lose one.
var evaluated = func(got map[string]map[string]bool, eco, pkg string) {
	if got[eco] == nil {
		got[eco] = map[string]bool{}
	}
	got[eco][pkg] = true
}

// gaps compares what was sent for evaluation with what came back.
func gaps(sent map[string]int, evaluated map[string]map[string]bool) []string {
	var out []string
	for eco, n := range sent {
		if got := len(evaluated[eco]); got < n {
			out = append(out, fmt.Sprintf("OSV evaluated only %d of %d %s packages", got, n, eco))
		}
	}
	return out
}

// emptyConfig overrides any osv-scanner.toml, which could hide vulnerabilities.
func emptyConfig(dir string) string {
	p := filepath.Join(dir, "osv-scanner.toml")
	if os.WriteFile(p, nil, 0o600) != nil {
		return ""
	}
	return p
}

func purlType(eco string) string {
	for t, e := range osvTypes {
		if e == eco {
			return t
		}
	}
	return "os"
}

func fixedIn(v *osvschema.Vulnerability, name string) string {
	var out []string
	for _, a := range v.GetAffected() {
		if a.GetPackage().GetName() != name {
			continue
		}
		for _, r := range a.GetRanges() {
			for _, e := range r.GetEvents() {
				if f := e.GetFixed(); f != "" && !slices.Contains(out, f) && len(out) < 5 {
					out = append(out, f)
				}
			}
		}
	}
	return strings.Join(out, ", ")
}

// withTrivy adds what only Trivy identified, such as archives without metadata
// that it knows by their hash. OSV is the primary source for languages, so it
// must see those too.
func withTrivy(req Match) []Package {
	out := slices.Clone(req.Packages)
	var t ttypes.ScanTarget
	if json.Unmarshal(req.Target, &t) != nil {
		return out
	}
	for _, a := range t.Applications {
		for _, p := range a.Packages {
			if u := p.Identifier.PURL; u != nil && p.Version != "" {
				out = append(out, Package{Name: p.Name, Version: p.Version, PURL: u.ToString()})
			}
		}
	}
	return out
}

// release gives the distribution the way OSV names it. Debian's advisories are
// per major release, while images carry the point release.
func release(u packageurl.PackageURL) packageurl.Qualifiers {
	q := u.Qualifiers.Map()
	d := q["distro"]
	if v, ok := strings.CutPrefix(d, "debian-"); ok {
		v, _, _ = strings.Cut(v, ".")
		d = "debian-" + v
	}
	return packageurl.QualifiersFromMap(map[string]string{"distro": d, "arch": q["arch"], "epoch": q["epoch"]})
}

// knownRelease reports whether OSV knew which release a package belongs to.
// Without it no advisory can match.
func knownRelease(ecosystem string) bool {
	eco, rel, _ := strings.Cut(ecosystem, ":")
	return releaseRE.MatchString(rel) || eco == "Wolfi" || eco == "Chainguard"
}

var releaseRE = regexp.MustCompile(`^v?[0-9]`)

// bundle recognizes notices that only group records published on their own,
// such as a USN listing UBUNTU-CVE ids. Each of those is evaluated itself, for
// this package and release. Attributing all of a notice's CVEs to every package
// it touches would report vulnerabilities fixed long ago.
func bundle(v *osvschema.Vulnerability) bool {
	for _, pre := range []string{"UBUNTU-CVE-", "DEBIAN-CVE-"} {
		if strings.HasPrefix(v.GetId(), pre) {
			return false
		}
		for _, id := range append(slices.Clone(v.GetAliases()), v.GetUpstream()...) {
			if strings.HasPrefix(id, pre) {
				return true
			}
		}
	}
	return false
}

// osvSeverity separates a database's own rating from a score it only passes on.
// Debian, Ubuntu and Alpine records carry the upstream CVSS score beside, or
// without, the distribution's own assessment.
func osvSeverity(v *osvschema.Vulnerability, eco string) (own, copied Severity) {
	if f := v.GetDatabaseSpecific().GetFields()["severity"]; f != nil {
		own = ParseSeverity(strings.ToUpper(f.GetStringValue()))
	}
	score := Unknown
	for _, x := range v.GetSeverity() {
		own = max(own, ParseSeverity(strings.ToUpper(x.GetScore()))) // Ubuntu's priority
		if n, ok := cvssScore(x.GetScore()); ok {
			score = max(score, FromScore(n))
		}
	}
	if eco == "Debian" || eco == "Ubuntu" || eco == "Alpine" {
		return own, score
	}
	return max(own, score), Unknown
}

func cvssScore(vector string) (float64, bool) {
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		if c, err := gocvss40.ParseVector(vector); err == nil {
			return c.Score(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		if c, err := gocvss31.ParseVector(vector); err == nil {
			return c.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		if c, err := gocvss30.ParseVector(vector); err == nil {
			return c.BaseScore(), true
		}
	default:
		if c, err := gocvss20.ParseVector(vector); err == nil {
			return c.BaseScore(), true
		}
	}
	return 0, false
}
