// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"runtime/debug"
	"strings"
)

// engineRules is raised whenever matching or merging changes what a scan reports.
const engineRules = "3"

// Engine identifies everything but the databases that decides a scan's result.
// When it changes, stored scans are made again.
func Engine() string {
	parts := []string{"rules=" + engineRules}
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, d := range b.Deps {
			switch d.Path {
			case "github.com/aquasecurity/trivy", "github.com/google/osv-scanner/v2", "github.com/google/osv-scalibr":
				parts = append(parts, d.Path[strings.LastIndex(strings.TrimSuffix(d.Path, "/v2"), "/")+1:]+"="+d.Version)
			}
		}
	}
	return strings.Join(parts, " ")
}
