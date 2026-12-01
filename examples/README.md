# Examples

Every file here is a request body that the API accepts as it is; tests check that. Use
them as a start in the interface, or with a token:

```sh
api() { curl -sS --fail-with-body -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
B=https://oci-sync.corp.example/api/v1

# a source registry: test it, then save what passed (see registries/)
jq -n --slurpfile c registries/quay.json '{connection: $c[0], sampleRepository: "prometheus/busybox"}' |
  api -d @- $B/platform/registry-tests
# a sync rule: set registryId first (see rules/)
jq --arg r "$REGISTRY_ID" '.registryId = $r' rules/family.json | api -d @- $B/projects/$PROJECT_ID/rules
# a trust policy: test it, then save it under a name (see trust/)
jq -n --slurpfile s trust/cosign-key.json '{spec: $s[0]}' | api -d @- $B/platform/trust-tests
# the platform's risk policy, and a project's stricter one (see risk/)
api -X PUT -d @risk/platform-strict.json $B/platform/policy
api -X PUT -d @risk/project-internet-facing.json $B/projects/$PROJECT_ID/settings/policy
```

| Directory | File | What it shows |
|---|---|---|
| registries | `docker-hub`, `quay`, `kubernetes` | Public registries. Docker Hub with an account, for its higher pull limit; the password goes in the request's `secret` |
| | `ecr`, `artifact-registry` | Cloud registries. ECR with the pod's identity and a role |
| | `helm-ingress-nginx` | A classic Helm repository |
| rules | `latest-patches` | The newest five Alpine patch versions of two release lines. A version range would not do: to it, `1.29.1-alpine` is a pre-release |
| | `both-architectures` | Only these platforms are scanned and pushed, as `17.6-bookworm-amd64` and `-arm64` |
| | `pinned` | One digest, whatever upstream does with the tag |
| | `family` | Three repositories with one rule, without pre-releases, and not older than a year |
| | `chart` | The newest three versions of a chart |
| trust | `cosign-key` | Images of a vendor must carry its cosign signature. The key in it belongs to nobody |
| | `cosign-keyless` | Images must have been signed by a release workflow on GitHub. Paste Sigstore's `trusted_root.json` |
| | `notation` | Notation signatures, only audited. Paste the vendor's CA |
| risk | `platform-default` | What a new installation starts with |
| | `platform-strict` | Shorter acceptance, two risk managers for Critical, and nothing that cannot be scanned |
| | `project-internet-facing` | A project that is stricter than the platform |
| cluster | `only-internal-registry.yaml` | Built into Kubernetes: no image from anywhere else |
| | `kyverno.yaml`, `ratify.yaml` | Only signed images. Made from `signing/example-chain.pem`: **export your own** |
