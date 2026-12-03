// SPDX-License-Identifier: Apache-2.0

// Package scan finds vulnerabilities in images. The scanners run in a child
// process without credentials, because they parse hostile input. A scan is
// complete only if every step proves it covered what it should: the libraries
// often report nothing at all when a database is missing.
package scan

import (
	"encoding/json"
	"time"
)

// Analyze asks the child to inventory one platform image.
type Analyze struct {
	Layout          string `json:"layout"` // OCI layout holding exactly this image
	MavenURL        string `json:"mavenUrl,omitempty"`
	JavaDB          string `json:"javaDb,omitempty"` // directory holding java-db/
	MaxUncompressed int64  `json:"maxUncompressed"`
}

// Analysis is what rescans start from. No image is needed again.
type Analysis struct {
	SPDX        []byte          `json:"spdx"`
	CycloneDX   []byte          `json:"cyclonedx"`
	Packages    []Package       `json:"packages"`
	Target      json.RawMessage `json:"target"` // Trivy's own inventory
	Unscannable []Unscannable   `json:"unscannable"`
	Reasons     []string        `json:"reasons"` // why the inventory is incomplete
}

// Package is one entry of the syft inventory.
type Package struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	PURL       string `json:"purl"`
	Source     string `json:"source,omitempty"`
	SourceVers string `json:"sourceVersion,omitempty"`
}

// Unscannable is content no source can judge.
type Unscannable struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Match asks the child to look packages up in local databases. An empty
// directory means that source is disabled.
type Match struct {
	Packages []Package       `json:"packages"`
	Target   json.RawMessage `json:"target"`
	TrivyDB  string          `json:"trivyDb,omitempty"`
	OSVDB    string          `json:"osvDb,omitempty"`
}

// Matches is every raw finding of every source.
type Matches struct {
	Raw         []Raw         `json:"raw"`
	Unscannable []Unscannable `json:"unscannable"`
	Reasons     []string      `json:"reasons"`
}

// Raw is one finding as one source reports it.
type Raw struct {
	Source   string   `json:"source"` // trivy or osv
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Family   string   `json:"family"` // ecosystem, or "os"
	Package  string   `json:"package"`
	Binary   string   `json:"binary,omitempty"`
	Version  string   `json:"version"`
	Fixed    string   `json:"fixed,omitempty"`
	Severity Severity `json:"severity"`
	// FromNVD marks a severity the source itself took from NVD.
	FromNVD bool `json:"fromNvd,omitempty"`
	// Copied is a score that a distribution's record carries but that is not the
	// distribution's own rating. It counts, unless the platform says otherwise.
	Copied Severity `json:"copied,omitempty"`
	Title  string   `json:"title,omitempty"`
}

// Finding is one vulnerability in one package, merged over all sources.
type Finding struct {
	Vuln     string   `json:"vuln"`
	Aliases  []string `json:"aliases,omitempty"`
	Family   string   `json:"family"`
	Package  string   `json:"package"`
	Binaries []string `json:"binaries,omitempty"`
	Version  string   `json:"version"`
	Fixed    string   `json:"fixed,omitempty"`
	Severity Severity `json:"severity"`
	// Rated is false when no source gave a severity. It is then treated as High.
	Rated   bool      `json:"rated"`
	Sources []string  `json:"sources"`
	Title   string    `json:"title,omitempty"`
	CVSS    float64   `json:"cvss,omitempty"`
	CWE     []string  `json:"cwe,omitempty"`
	KEV     bool      `json:"kev,omitempty"`
	EPSS    float64   `json:"epss,omitempty"`
	At      time.Time `json:"-"`
}

type Severity int

const (
	Unknown Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"unknown", "low", "medium", "high", "critical"}

func (s Severity) String() string { return severityNames[s] }

// ParseSeverity understands every source's vocabulary. Negligible and None count
// as Low: they are ratings, unlike a missing one.
func ParseSeverity(s string) Severity {
	switch s {
	case "CRITICAL", "critical":
		return Critical
	case "HIGH", "high", "IMPORTANT", "important":
		return High
	case "MEDIUM", "medium", "MODERATE", "moderate":
		return Medium
	case "LOW", "low", "NEGLIGIBLE", "negligible", "NONE", "none", "MINOR", "minor":
		return Low
	}
	return Unknown
}

// FromScore maps a CVSS base score.
func FromScore(score float64) Severity {
	switch {
	case score >= 9:
		return Critical
	case score >= 7:
		return High
	case score >= 4:
		return Medium
	case score >= 0:
		return Low
	}
	return Unknown
}
