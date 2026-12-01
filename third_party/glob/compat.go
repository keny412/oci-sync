package glob

// Glob restores the interface removed in v1.0.0. osv-scalibr still names it,
// while Trivy and OPA require >= v1.0.0. This file is the only local change;
// see third_party/README.md.
type Glob interface{ Match(string) bool }
