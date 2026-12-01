export CGO_ENABLED = 0

.PHONY: build web generate test linkcheck image e2e e2e-local alerts
build: web
	$(MAKE) binary

# Node is needed only here. The result is embedded in the binary.
web:
	cd web && npm ci && npm test && npm run build

.PHONY: binary
binary:
	go build -trimpath -ldflags='-s -w' -o bin/oci-sync ./cmd/oci-sync

# Needs sqlc v1.31.1 and oapi-codegen v2.8.2 on PATH.
generate:
	sqlc generate
	oapi-codegen -config internal/httpapi/oas/config.yaml api/openapi.yaml
	cd web && npm run generate

# OCISYNC_TEST_DATABASE_URL must point at a throwaway PostgreSQL superuser.
# Set OCISYNC_TEST_ZOT to a Zot binary to also test against a real registry.
test:
	go vet ./...
	OCISYNC_TEST_REQUIRE_DB=1 go test ./...

# Also applies the chart to a real API server if OCISYNC_TEST_KUBE names a directory
# with etcd, kube-apiserver and kubectl.

# Needs a container runtime with BuildKit.
image:
	docker build -t oci-sync:dev .

# The whole platform against real services: in containers, or as processes with
# OCISYNC_TEST_ZOT, _BAO, _GLAUTH and _DATABASE_URL where there is no Docker.
e2e: image
	go test -count=1 -tags e2e -timeout 20m ./test/e2e

e2e-local: binary
	OCISYNC_E2E=local OCISYNC_E2E_BINARY=$(CURDIR)/bin/oci-sync go test -count=1 -tags e2e -timeout 20m ./test/e2e

alerts:
	promtool check rules deploy/helm/oci-sync/files/alerts.yaml
	promtool test rules deploy/alerts_test.yaml

# Proves every scanner and registry library links into one static binary.
linkcheck:
	go build -trimpath -tags linkcheck -ldflags='-s -w' -o bin/linkcheck ./internal/linkcheck/cmd
	./bin/linkcheck
