// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/iac/detection"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/helm/parser"
	"github.com/aquasecurity/trivy/pkg/misconf"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
)

// Chart asks to read and check a chart. Its templates are rendered in memory,
// with default values, only to check them; the result is thrown away.
type Chart struct {
	Dir    string `json:"dir"`    // holds only chart.tgz
	Checks string `json:"checks"` // empty uses the scanner's own checks
}

// ChartInfo is what a chart says about itself, and what the checks found.
type ChartInfo struct {
	Name, Version string
	Metadata      json.RawMessage // Chart.yaml as JSON, the OCI config
	Description   string
	Missing       []Dependency // declared, but not in the archive
	Misconfigs    []Misconfig
	Unchecked     string // why the templates could not be checked
}

// Dependency is a subchart that still has to be fetched.
type Dependency struct {
	Name, Version, Repository string
	Locked                    string // the version the chart's lock file pins
	Nested                    bool   // a subchart's own; cannot be vendored here
}

// Misconfig is a failed check. They are reported and never block.
type Misconfig struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Resource string   `json:"resource,omitempty"`
	Message  string   `json:"message"`
}

const maxMisconfigs = 2000

func inspectChart(ctx context.Context, req Chart) (*ChartInfo, error) {
	path := filepath.Join(req.Dir, "chart.tgz")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := loader.LoadArchive(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("the chart cannot be read")
	}
	if err := c.Validate(); err != nil {
		return nil, errors.New("the chart is not valid")
	}
	out := &ChartInfo{Name: c.Metadata.Name, Version: c.Metadata.Version, Description: c.Metadata.Description}
	if out.Metadata, err = json.Marshal(c.Metadata); err != nil {
		return nil, err
	}
	out.Missing = missing(c, false)
	if len(out.Missing) > 0 {
		return out, nil // checked once it is complete
	}
	out.check(ctx, req, path)
	return out, nil
}

// missing lists declared dependencies that the archive does not hold. Like Helm,
// it looks at names only: what is vendored already is left as it is.
func missing(c *chart.Chart, nested bool) []Dependency {
	var out []Dependency
	for _, d := range c.Metadata.Dependencies {
		if d == nil {
			continue
		}
		if !slices.ContainsFunc(c.Dependencies(), func(s *chart.Chart) bool { return s.Metadata.Name == d.Name }) {
			m := Dependency{Name: d.Name, Version: d.Version, Repository: d.Repository, Nested: nested}
			if c.Lock != nil {
				for _, l := range c.Lock.Dependencies {
					if l != nil && l.Name == d.Name && l.Repository == d.Repository && satisfies(d.Version, l.Version) {
						m.Locked = l.Version
					}
				}
			}
			out = append(out, m)
		}
	}
	for _, s := range c.Dependencies() {
		out = append(out, missing(s, true)...)
	}
	return out
}

func satisfies(constraint, version string) bool {
	k, err := semver.NewConstraint(constraint)
	if err != nil {
		return false
	}
	v, err := semver.NewVersion(version)
	return err == nil && k.Check(v)
}

func misconfigs(ctx context.Context, dir, checks string) ([]types.Misconfiguration, error) {
	o := misconf.ScannerOption{RegoErrorLimit: 0, Namespaces: []string{"builtin"}}
	if checks != "" {
		o.PolicyPaths, o.DisableEmbeddedPolicies, o.DisableEmbeddedLibraries = []string{checks}, true, true
	}
	s, err := misconf.NewScanner(detection.FileTypeHelm, o)
	if err != nil {
		return nil, err
	}
	return s.Scan(ctx, os.DirFS(dir))
}

func (c *ChartInfo) check(ctx context.Context, req Chart, path string) {
	// The scanner skips a chart that it cannot render without saying so, and
	// would report no finding.
	p, err := parser.New()
	if err == nil {
		_, err = p.ParseArchive(ctx, os.DirFS(req.Dir), filepath.Base(path))
	}
	if err != nil {
		c.Unchecked = "the templates do not render with default values, so they could not be checked"
		return
	}
	res, err := misconfigs(ctx, req.Dir, req.Checks)
	// A bundle made for another version of the scanner may not compile. Its own
	// checks always do, and they are better than none.
	if err != nil && req.Checks != "" {
		c.Unchecked = "the mirrored checks could not run, so the scanner's own were used"
		res, err = misconfigs(ctx, req.Dir, "")
	}
	if err != nil {
		c.Unchecked = "the checks could not run"
		return
	}
	ran := 0
	for _, m := range res {
		ran += len(m.Successes) + len(m.Failures)
		for _, f := range m.Failures {
			c.Misconfigs = append(c.Misconfigs, Misconfig{ID: f.ID, Title: clean(f.Title), Severity: ParseSeverity(f.Severity), File: clean(m.FilePath), Resource: clean(f.Resource), Message: clean(f.Message)})
		}
	}
	slices.SortStableFunc(c.Misconfigs, func(a, b Misconfig) int {
		if a.Severity != b.Severity {
			return int(b.Severity) - int(a.Severity)
		}
		return strings.Compare(a.ID+a.File+a.Message, b.ID+b.File+b.Message)
	})
	if n := len(c.Misconfigs); n > maxMisconfigs {
		c.Misconfigs, c.Unchecked = c.Misconfigs[:maxMisconfigs], fmt.Sprintf("only the first %d of %d findings are kept", maxMisconfigs, n)
	}
	if ran == 0 && c.Unchecked == "" {
		c.Unchecked = "no check applied to this chart"
	}
}
