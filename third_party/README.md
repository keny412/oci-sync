# third_party

## glob

`github.com/gobwas/glob` v1.1.0 (MIT) with one added file, `compat.go`.

v1.0.0 removed the `glob.Glob` interface without a new module path. Trivy and
OPA need >= v1.0.0; osv-scalibr needs the interface. No published version
satisfies both, so `go.mod` replaces the module with this copy. Delete it once
osv-scalibr supports v1, then run `make linkcheck`.
