# OCI Sync

OCI Sync brings container images and Helm charts from outside into an internal
registry. Nothing gets there unless it was scanned completely, every Critical and
High finding was accepted by a risk manager, and it was signed with your key
([signing can be turned off](#without-signing)). The digest stays what it is upstream.

```
upstream registries ──pull──▶ builder: scan ▶ gate ▶ sign ──push──▶ registry.internal
                                 │
     people ──HTTPS──▶ api ── PostgreSQL
```

* **Contents**: [Try it](#try-it) · [Requirements](#requirements) · [Install](#install) ·
  [Configuration](#configuration) · [Firewall allowlist](#firewall-allowlist) ·
  [Key rotation](#key-rotation) · [Cache settings](#cache-settings) ·
  [Vulnerability databases](#vulnerability-databases) · [People and roles](#people-and-roles) ·
  [Cluster admission](#cluster-admission) · [Monitoring](#monitoring) ·
  [Backup, upgrade, recovery](#backup-upgrade-recovery) · [Troubleshooting](#troubleshooting) ·
  [Development](#development)
* **Why it works this way**: [docs/design.md](docs/design.md)
* **Ready-made rules and policies**: [examples/](examples/)

## Try it

Needs Docker with compose and BuildKit, and `openssl`.

```sh
cd deploy/compose
./dev.sh up        # builds the image and prints the address and passwords
./dev.sh down      # stops it; ./dev.sh destroy also deletes its data
```

It starts PostgreSQL, an internal and an upstream Zot registry, OpenBao as key
service, an LDAP directory and a mailbox (http://localhost:8025). Certificates, keys and
passwords are made on the first start, in `deploy/compose/state`. They are for
development: everything can read that directory. The first start downloads about 4 GB
of vulnerability databases.

Then, in the browser: sign in as `breakglass`, add the signing key (Platform →
Signing and trust), add a source registry (Platform → Source registries), create a project with
`olivia` as owner and make `rene` its risk manager. Sign in as `olivia`, allow the
registry in the project's settings, and create a sync rule.

## Requirements

| What | Details |
|---|---|
| Kubernetes | 1.30 or newer, with a network plugin that enforces NetworkPolicy. Linux 6.7 or newer on the builder's node confines the scanners' network as well; from 5.13, only their files. The container runtime's default seccomp profile must allow Landlock (containerd and CRI-O do). |
| PostgreSQL | 17; older ones are not tested. Two roles: an owner that migrates, and a service role without rights to alter tables or the audit log. |
| Internal registry | Must support the **OCI Referrers API**, and keep Docker-format manifests. Harbor 2.11+ does. Zot 2.1+ does with `"http": {"compat": ["docker2s2"]}`. One account that can push. In Harbor, create one project per OCI Sync project, and `oci-sync-db`. |
| Key service | Vault or OpenBao transit, AWS KMS, Azure Key Vault, or a PKCS#11 HSM. Keys never leave it. Not needed [without signing](#without-signing). |
| Builder | One pod. 8 GB of memory requested, 24 GB allowed, and a volume of 620 GB with the default settings. |

## Install

**1. Database.** As a superuser:

```sql
CREATE ROLE oci_sync_owner LOGIN PASSWORD '...';
CREATE ROLE oci_sync LOGIN PASSWORD '...';
CREATE DATABASE ocisync OWNER oci_sync_owner;
```

**2. Image.** Each release publishes `ghcr.io/oci-sync/oci-sync:<version>` (amd64 and
arm64) and the chart, `oci://ghcr.io/oci-sync/charts/oci-sync`. The packaged chart already
pins the image's digest. To use your own registry, copy the image there and set its
repository and digest below. [security/](security/README.md) explains how to verify a release.
Every commit on `main` also publishes `ghcr.io/oci-sync/oci-sync:main` and `:sha-<commit>`, to
try changes before a release. They have no chart, are not rescanned, and are deleted after 30 days.

**3. Secrets.** Registry credentials are encrypted before they are stored. With the
default provider, only the builder can decrypt them: the API gets the public half.

```sh
oci-sync keygen > keys     # prints both halves; keep the private one in your vault
kubectl create namespace oci-sync
kubectl label namespace oci-sync pod-security.kubernetes.io/enforce=restricted
DB='db.internal:5432/ocisync?sslmode=verify-full&sslrootcert=/etc/oci-sync/ca/db.pem'
kubectl -n oci-sync create secret generic oci-sync-migrate --from-literal=DATABASE_URL="postgres://oci_sync_owner:...@$DB"
kubectl -n oci-sync create secret generic oci-sync-api --from-literal=DATABASE_URL="postgres://oci_sync:...@$DB" \
  --from-literal=LDAP_BIND_PASSWORD=... --from-literal=HPKE_PUBLIC_KEY=...
kubectl -n oci-sync create secret generic oci-sync-builder --from-literal=DATABASE_URL="postgres://oci_sync:...@$DB" \
  --from-literal=REGISTRY_USER=... --from-literal=REGISTRY_PASSWORD=... --from-literal=HPKE_PRIVATE_KEY=...
kubectl -n oci-sync create secret tls oci-sync-tls --cert=tls.crt --key=tls.key
kubectl -n oci-sync create configmap corp-ca --from-file=db.pem --from-file=registry.pem --from-file=ldap.pem --from-file=vault.pem
```

**4. Values.** Every setting is explained in
[values.yaml](deploy/helm/oci-sync/values.yaml). A typo is an error, not ignored.

```yaml
image: {repository: registry.internal/platform/oci-sync, digest: "sha256:..."} # only for a copy of the image
registryHost: registry.internal
proxy: {url: "http://proxy.corp.example:3128"}
ca: {configMap: corp-ca, registry: registry.pem, ldap: ldap.pem, signVault: vault.pem}
ldap:
  url: ldaps://ldap.corp.example
  bindDN: cn=oci-sync,ou=services,dc=corp,dc=example
  baseDN: ou=people,dc=corp,dc=example
signing:
  vault: {addr: "https://vault.corp.example:8200", tokenPath: /vault/secrets/token}
builder: # whatever keeps the token fresh, such as the Vault agent
  extraVolumes: [{name: vault-token, csi: {driver: secrets-store.csi.k8s.io, readOnly: true, volumeAttributes: {secretProviderClass: oci-sync}}}]
  extraVolumeMounts: [{name: vault-token, mountPath: /vault/secrets, readOnly: true}]
networkPolicy: # these and nothing else
  postgres: {to: [{ipBlock: {cidr: 10.0.0.5/32}}], ports: [5432]}
  registry: {to: [{ipBlock: {cidr: 10.0.1.5/32}}], ports: [443]}
  proxy: {to: [{ipBlock: {cidr: 10.0.2.5/32}}], ports: [3128]}
  ldap: {to: [{ipBlock: {cidr: 10.0.3.5/32}}], ports: [636]}
  vault: {to: [{ipBlock: {cidr: 10.0.4.5/32}}], ports: [8200]}
podMonitor: {enabled: true}
prometheusRule: {enabled: true}
```

```sh
helm install oci-sync oci://ghcr.io/oci-sync/charts/oci-sync --version <version> -n oci-sync -f values.yaml
```

From a checkout instead: `helm install oci-sync deploy/helm/oci-sync ...`.

Migrations run first, as a job. If the namespace already denies all traffic, let that
job reach the database: its own policy comes with the rest of the chart.

**5. First sign-in.** Set the break-glass password, sign in with it, and give the
platform admin role to someone in the directory. Afterwards keep it for emergencies;
every sign-in with it is audited.

```sh
kubectl -n oci-sync exec -i deploy/oci-sync-api -- /oci-sync breakglass breakglass < password-file
```

**6. Set up**, all in the interface: a signing key, source registries, projects, and a
risk manager for each project.

### Signing keys

The token or role of the builder needs to sign, and nothing else:

| Service | Permission | Reference |
|---|---|---|
| Vault, OpenBao | `path "transit/sign/*" { capabilities = ["update"] }` | `transit/oci-sync@1`, always with the version |
| AWS KMS | `kms:Sign` on an asymmetric `SIGN_VERIFY` key | the key's ARN |
| Azure Key Vault | `keys/sign` | the URL of a key version |
| PKCS#11 | a PIN that can sign | `token label/key label` |

Create the key there, not exportable, and have your CA issue a code signing
certificate for its public key: key usage *digital signature* (critical), extended key
usage *code signing*, and a subject with country, state and organization, so that
policies can name it. **The CA should issue nothing else**: Kyverno can only pin the
CA. Add the key under Platform → Signing and trust with the chain, leaf first.

### Without signing

A platform admin can turn signing off under Platform → Signing and trust. It applies to
every project, is recorded in the audit log, and needs no key service. Scans, the gate,
accepted risks and trust policies apply as before, SBOMs and the scan report are still
attached, and upstream signatures are carried over.

What is lost is the proof: anybody who can push to the internal registry can put an image
there that looks the same. Clusters that require our signature refuse unsigned images, so
take [that policy](#cluster-admission) away first. The push history marks them *Unsigned*.

Signatures that exist stay, but nothing is signed again while signing is off, not even
after a rotation. Once it is on again, what was pushed unsigned goes through the gate
and is signed at the next run of a rule that still selects it.

### HSM (PKCS#11)

The HSM's library needs cgo, so a sidecar loads it. The builder talks to it over a
socket only their own user can open.

```yaml
signing:
  pkcs11:
    enabled: true
    image: registry.internal/platform/oci-sync-p11@sha256:... # docker build --target oci-sync-p11 .
    module: /opt/hsm/lib/libpkcs11.so
    pinSecret: oci-sync-hsm # key PIN
    extraVolumes: [{name: hsm, image: {reference: "registry.internal/platform/hsm-client@sha256:..."}}]
    extraVolumeMounts: [{name: hsm, mountPath: /opt/hsm, readOnly: true}]
```

The image volume in this example needs a Kubernetes that has them enabled; any other
volume with the library does as well. Without the chart, the sidecar reads `OCISYNC_P11_SOCKET`, `OCISYNC_P11_MODULE` and
`OCISYNC_P11_PIN_FILE`.

## Configuration

The chart sets what it knows from its values. Everything else goes to `api.env` or
`builder.env`, without the prefix: `builder: {env: {MAX_IMAGE_GB: 40}}`. Every
`OCISYNC_X` can be `OCISYNC_X_FILE` instead, the path of a file that holds the value.

**Both**

| Variable | Default | |
|---|---|---|
| `OCISYNC_DATABASE_URL` | | Of the service role, not the owner |
| `OCISYNC_REGISTRY_HOST` | `registry.internal` | The internal registry |
| `OCISYNC_METRICS_LISTEN` | `:9090` | `/metrics`, `/healthz`, `/readyz`. Never expose it |
| `OCISYNC_SECRETS_PROVIDER` | `hpke` | `hpke`, `vault` (transit: the API encrypts, the builder decrypts) or `awskms` |
| `OCISYNC_VAULT_ADDR`, `OCISYNC_VAULT_CA_FILE`, `OCISYNC_VAULT_MOUNT`, `OCISYNC_VAULT_KEY`, `OCISYNC_VAULT_TOKEN_PATH` | `transit`, `oci-sync` | For `vault` |
| `OCISYNC_KMS_KEY_ID`, `OCISYNC_KMS_REGION` | | For `awskms` |
| `OCISYNC_TAG_TTL` | `1h` | How long a tag list is reused |

**API**

| Variable | Default | |
|---|---|---|
| `OCISYNC_LISTEN` | `:8443` | |
| `OCISYNC_TLS_CERT`, `OCISYNC_TLS_KEY` | | Required. Read at start: restart after renewing |
| `OCISYNC_INSECURE_HTTP` | | `true` serves plain HTTP. Development only |
| `OCISYNC_TRUSTED_PROXIES` | | Networks whose `X-Forwarded-For` is believed |
| `OCISYNC_HPKE_PUBLIC_KEY` | | For `hpke`. The API refuses to start with the private one |
| `OCISYNC_LDAP_URL` | | `ldaps://`, or `ldap://` with StartTLS. Empty: only the break-glass account |
| `OCISYNC_LDAP_CA_FILE` | system | |
| `OCISYNC_LDAP_BIND_DN`, `OCISYNC_LDAP_BIND_PASSWORD`, `OCISYNC_LDAP_BASE_DN` | | The service account that searches |
| `OCISYNC_LDAP_USER_FILTER` | `(&(objectClass=person)(uid=%s))` | Active Directory: `(&(objectClass=user)(sAMAccountName=%s))` |
| `OCISYNC_LDAP_USERNAME_ATTR`, `OCISYNC_LDAP_DISPLAY_NAME_ATTR`, `OCISYNC_LDAP_EMAIL_ATTR` | `uid`, `cn`, `mail` | |
| `OCISYNC_LDAP_GROUP_BASE_DN` | | Where groups are. Empty: groups are off |
| `OCISYNC_LDAP_GROUP_FILTER` | `(&(objectClass=groupOfNames)(cn=%s))` | Finds a group by its name. Active Directory: `(&(objectClass=group)(cn=%s))` |
| `OCISYNC_LDAP_MEMBER_FILTER` | `(&(objectClass=groupOfNames)(member=%s))` | Finds a user's groups by the user's DN. Active Directory, with nested groups: `(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))` |
| `OCISYNC_LDAP_GROUP_NAME_ATTR` | `cn` | |

**Builder**

| Variable | Default | |
|---|---|---|
| `OCISYNC_REGISTRY_USER`, `OCISYNC_REGISTRY_PASSWORD` | | Required. The account that pushes |
| `OCISYNC_REGISTRY_CA_FILE` | system | |
| `OCISYNC_HPKE_PRIVATE_KEY` | | For `hpke` |
| `OCISYNC_PROXY_URL` | | The corporate proxy. Without it, only what is marked *direct* is reachable |
| `OCISYNC_PROXY_CA_FILE` | system | Of a proxy that inspects TLS |
| `OCISYNC_DATA_DIR` | `/var/lib/oci-sync` | Cache, databases and work files |
| `OCISYNC_MAX_IMAGE_GB`, `OCISYNC_MAX_UNPACKED_GB` | `20`, `60` | Larger images are refused |
| `OCISYNC_SCAN_MEMORY_MB`, `OCISYNC_SCAN_TIMEOUT` | `4096`, `20m` | Per scan. Four run at once |
| `OCISYNC_SCAN_NO_SANDBOX` | | `true` runs scanners unconfined, on kernels without Landlock. Do not |
| `OCISYNC_MAVEN_URLS` | Maven Central | Mirrors, in order, separated by commas |
| `OCISYNC_MAVEN_USER`, `OCISYNC_MAVEN_PASSWORD`, `OCISYNC_MAVEN_CA_FILE` | | |
| `OCISYNC_MAVEN_DIRECT` | | `true` skips the proxy, for a mirror inside |
| `OCISYNC_FEED_PROJECT` | `oci-sync-db` | Where the databases are kept in the internal registry |
| `OCISYNC_FEEDS_DIRECT` | | `true` skips the proxy for databases |
| `OCISYNC_FEED_TRIVY_DB`, `OCISYNC_FEED_TRIVY_JAVA_DB`, `OCISYNC_FEED_TRIVY_CHECKS` | Docker Hub, `aquasec/*` | OCI references |
| `OCISYNC_FEED_OSV`, `OCISYNC_FEED_NVD`, `OCISYNC_FEED_KEV`, `OCISYNC_FEED_EPSS` | public sources | URLs |
| `OCISYNC_FEED_OSV_ECOSYSTEMS` | 21 ecosystems | An ecosystem that is left out makes images that need it incomplete |
| `OCISYNC_SIGN_VAULT_ADDR`, `OCISYNC_SIGN_VAULT_TOKEN_PATH`, `OCISYNC_SIGN_VAULT_CA_FILE` | | The token is read again for every signature |
| `OCISYNC_SIGN_AWS_KMS`, `OCISYNC_SIGN_AZURE` | | `true`. They use the pod's workload identity |
| `OCISYNC_SIGN_PKCS11_SOCKET` | | The sidecar's socket |
| `OCISYNC_SMTP_HOST`, `OCISYNC_SMTP_PORT`, `OCISYNC_SMTP_TLS`, `OCISYNC_SMTP_FROM` | `587`, `starttls` | Empty host: no mail. TLS is `starttls` or `implicit`, never off |
| `OCISYNC_SMTP_USER`, `OCISYNC_SMTP_PASSWORD`, `OCISYNC_SMTP_CA_FILE` | | |
| `OCISYNC_WEBHOOKS_DIRECT`, `OCISYNC_WEBHOOKS_PRIVATE` | | `true` skips the proxy, and then allows private addresses |

## Firewall allowlist

Only the builder talks to the outside, and only over HTTPS. **Platform → Firewall allowlist** lists
every host it needs, why, and whether through the proxy. It follows from the enabled
registries and databases, and from what the builder really contacted. Download it as
CSV for the firewall team, or fetch it:
`curl -H "Authorization: Bearer $TOKEN" https://oci-sync.corp.example/api/v1/platform/firewall.csv`

A host is `observed` (contacted), `configured`, or `documented` (by the vendor). Content
delivery networks change: after adding a registry, test it with a sample repository,
so that its CDN hosts are observed before the first run.

With default sources and no registry added, the builder needs these on port 443:

| Host | For |
|---|---|
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` | Trivy's databases and checks, and Docker Hub |
| `osv-vulnerabilities.storage.googleapis.com` | OSV |
| `nvd.nist.gov` | CVSS and CWE |
| `www.cisa.gov` | Known exploited vulnerabilities |
| `epss.empiricalsecurity.com` | EPSS |
| `repo1.maven.org` | Maven dependencies. Point `OCISYNC_MAVEN_URLS` at your mirror to drop it |

Typical registries add these. Vendors change them, so what is observed counts:

| Registry | Hosts |
|---|---|
| quay.io | `quay.io`, `cdn.quay.io`, `cdn01.quay.io` … `cdn06.quay.io` |
| ghcr.io | `ghcr.io`, `pkg-containers.githubusercontent.com` |
| registry.k8s.io | `registry.k8s.io`, and the region's `*.pkg.dev` and S3 hosts: see what is observed |
| gcr.io, Artifact Registry | the host itself, `storage.googleapis.com`, and `oauth2.googleapis.com` with a service account |
| ECR | the registry's host, `api.ecr.<region>.amazonaws.com`, `sts.<region>.amazonaws.com`, `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com` |

Connections inside your network are yours to open; the chart's NetworkPolicies need
their addresses:

| From | To | Port |
|---|---|---|
| ingress controller | api | 8443 |
| Prometheus | api, builder | 9090 |
| api, builder, migrate | PostgreSQL | 5432 |
| api | LDAP | 636 |
| builder | internal registry | 443 |
| builder | proxy | 3128 |
| builder (and the api, with `secretsProvider: vault`) | Vault | 8200 |
| builder | SMTP | 587 |
| builder | webhook receivers | through the proxy, unless `OCISYNC_WEBHOOKS_DIRECT` |

Names are resolved by the proxy where there is one. Direct connections never go to
link-local or metadata addresses, and to private addresses only where an administrator
allowed it. Nothing connects to the internal registry's clients, and the internal
network needs no way out.

## Key rotation

**Signing key.** No image is pulled again, and nothing stops working in between:

1. Create the new key in the key service and get its certificate. For Vault, rotating
   the transit key is enough: the reference then ends in `@2`.
2. Add it under Platform → Signing and trust **without** activating it. It is *staged*, and a test
   signature proves that it works.
3. Download the admission policy again (Platform → Signing and trust → Export for the cluster) and apply it, so that
   clusters trust both keys. With the same CA and subject, nothing changes there.
4. Activate it. The old key becomes *verify only*, and everything in the internal
   registry is signed again in the background. The old signature is verified first.
5. When the old key shows 0 pending (`ocisync_resign_pending`), delete it in OCI Sync, and
   export and apply the policy once more. Then retire it in the key service.

Certificates warn 60 days ahead, in the interface and with
`OCISyncSigningKeyExpiring`. Renewing a certificate for the same key is a rotation as well.
After a key was **compromised**, do the same, but remove it from the admission policy
first: what is not signed again yet cannot be deployed until it is.

**Registry credentials' encryption key (HPKE).** Run `oci-sync keygen`, replace both
Secrets, restart both, and enter every registry's password and every webhook again: what
was encrypted with the old key cannot be read any more. With `vault` or `awskms`, rotate in
the key service instead; old ciphertexts stay readable.

**Everything else.** Replace the Secret and restart what uses it. The Vault token for
signing is read again for every signature, and needs no restart. Upstream trust keys
are part of trust policies: edit the policy, test it, save it.

## Cache settings

The builder keeps pulled layers to push them, to rescan, and not to download a layer
twice. It is not a registry, and nothing else can read it. Under Platform → Builder cache:

| Setting | Default | |
|---|---|---|
| Quota | 500 GB | Before a pull, the oldest images make room. Age counts from the pull, not from the last use |
| Retention | 7 days | Older images are deleted every day at 07:00 UTC. A lowered quota takes effect then, or with the next pull |

Images are deleted earlier when they are blocked, and layers when no image uses them. A
blocked image is judged again from its stored inventory, without another pull, until it
passes. **Purge** deletes every image that no run uses at that moment. An image that is larger
than the quota is refused.

The volume must hold the quota, about 10 GB of databases, and up to
`OCISYNC_MAX_UNPACKED_GB` per running scan. The chart's 620 GB fit the defaults for
typical images; lower the quota if the volume is smaller. An alert fires at 90%.

To grow: raise `builder.persistence.size` (the storage class must allow expansion),
upgrade, then raise the quota. To move it, use a new claim: the cache fills itself again.

## Vulnerability databases

The builder fetches them every 6 hours, right after the first start, and after it was
down. It validates each, and stores it in the internal registry (`oci-sync-db`). Scans
use exactly what was validated. A version that is damaged, older, or much smaller than
the last one is refused, and the last good one stays in use.

Change the limits under Platform → Vulnerability databases.

| Name | For | Too old after |
|---|---|---|
| `trivy-db`, `osv` | Finding vulnerabilities. **If one is too old, every scan is incomplete, and nothing is pushed** | 48 hours |
| `trivy-java-db` | Java archives. The same applies | 10 days |
| `nvd`, `kev`, `epss` | Scores, known exploitation, likelihood of exploitation. They never block | 7 days |
| `trivy-checks` | Misconfigurations in charts. Never blocks | a year |

Turning off `trivy-db` makes RPM distributions unscannable: OSV cannot judge them. A new
database means a new scan of everything that is current, from stored inventories.

## People and roles

| Role | Given by | May |
|---|---|---|
| Platform admin | platform admin, to users or groups | Registries, keys, trust, databases, cache, projects, the audit log. Has an owner's rights in every project, but decides on risks only as its risk manager |
| Auditor | platform admin, to users or groups | Read every project, decide nothing |
| Risk manager | platform admin, per project | Accept or reject risks. Never their own |
| Owner | platform admin, then owners, to users or groups | Project settings, members, allowed registries |
| Developer | owner, to users or groups | Rules, runs, risk requests |
| Read only | owner, to users or groups | Read |

* A High or Critical finding blocks until a risk manager validates a request for that CVE,
  in that package version, in that repository. The requester can never validate. A known
  exploited CVE needs **two** risk managers, so give such projects two.
* High residual risk can be accepted for at most 8 months, and Critical never. A project
  can only make the platform's limits stricter.
* Accounts come from the directory, and are checked again every hour. Who disappears from
  it loses access; if the directory is down, access lasts 24 hours.
* A role can be given to a directory group, once [groups are set up](#configuration): every
  member has it. Someone with several roles in a project has the highest. Who is in a group
  is read at sign-in and at the hourly check. Risk managers are always people.
* API tokens (your name → API tokens) can do what their owner can, except create tokens.

## Cluster admission

OCI Sync signs, unless [that is off](#without-signing); the cluster has to check. Platform → Signing and trust → Export for the cluster has the policy for
[Kyverno](examples/cluster/kyverno.yaml), [Ratify](examples/cluster/ratify.yaml) or the
`notation` command. Apply
[only-internal-registry.yaml](examples/cluster/only-internal-registry.yaml) as well: a
policy about signatures says nothing about images from elsewhere. Change
`registry.internal` in it to your registry.

## Monitoring

`/healthz` and `/readyz` are on the metrics port. Logs are JSON on stderr, and hold no
secrets. Alerts are in [alerts.yaml](deploy/helm/oci-sync/files/alerts.yaml). The builder
exports these, next to Go's and the process' own:

| Metric | |
|---|---|
| `ocisync_cache_used_bytes`, `ocisync_cache_quota_bytes`, `ocisync_cache_images`, `ocisync_cache_layers`, `ocisync_cache_oldest_seconds` | The cache |
| `ocisync_cache_hits_total`, `ocisync_cache_misses_total`, `ocisync_cache_saved_bytes_total` | What it saved |
| `ocisync_feed_enabled`, `ocisync_feed_age_seconds`, `ocisync_feed_max_age_seconds`, `ocisync_feed_failing` | Each database |
| `ocisync_signing_enabled`, `ocisync_signing_key_active`, `ocisync_signing_key_expiry_seconds`, `ocisync_resign_pending` | Signing keys |
| `ocisync_runs_open`, `ocisync_run_oldest_open_seconds`, `ocisync_rules_overdue`, `ocisync_runs_failed_day` | Runs |
| `ocisync_tags`, `ocisync_pushed_tags` | Tags by their newest state, and those in the internal registry |
| `ocisync_risks_pending`, `ocisync_risks_expiring` | Waiting for a decision; ending within 30 days |
| `ocisync_notifications_unsent` | Mail and webhooks that fail |

The API exports `ocisync_http_request_seconds`, by operation and status.

## Backup, upgrade, recovery

* **Back up** PostgreSQL, the HPKE private key (in your vault), and the Helm values. The
  builder's volume needs no backup. The internal registry has its own.
* **Upgrade** with `helm upgrade`. Migrations run first, and the old version keeps working
  while they do. Take a backup before: there is no automatic way back. The API is
  updated without interruption; the builder stops, and continues where it was.
* **Restore**: the database, then start. Runs continue; a daily job compares with the
  internal registry, and whatever is missing there is pushed again at its next run.
* **Lost HPKE key**: make a new pair and enter the credentials again. Nothing else is lost.
* **Locked out**: set a new break-glass password, as at the first sign-in.

## Troubleshooting

| What you see | Why |
|---|---|
| Every image is *incomplete* | A database is missing or too old: Platform → Vulnerability databases. Right after the installation, the first download takes a while |
| *incomplete*: Maven | The mirror answered 429 or 5xx. The run tries again by itself |
| *failed*: no signing key is active | Add one and activate it, or [turn signing off](#without-signing) |
| *failed*: Referrers API, or Docker manifests | The internal registry needs both: see [Requirements](#requirements) |
| A registry test times out | The proxy or firewall: the steps of the test say which host. Without a proxy, the registry must be *direct*, and the builder's egress open |
| "private addresses" | Direct registries inside need *allow private addresses* |
| A rule selects nothing | Tags with a suffix (`1.29.1-alpine`) are pre-releases to a version range. Use a pattern |
| The builder does not start: data directory | Another builder uses the volume, or it is not writable for user 65532 |
| Scans fail: Landlock | The node's kernel or seccomp profile. See [Requirements](#requirements) |
| A user "does not exist" | They must match the LDAP filter exactly once |
| A group "does not exist" | It must match `OCISYNC_LDAP_GROUP_FILTER` exactly once, under `OCISYNC_LDAP_GROUP_BASE_DN` |
| A group's members have no access | `OCISYNC_LDAP_MEMBER_FILTER` must find the group by the member's DN. They get it at their next sign-in, or within the hour |
| Nobody can sign in after setting up groups | The service account must be allowed to search the groups: a failed group search refuses the sign-in |

## Development

Go 1.27, Node 24. Node is needed to build and never to run.

```sh
make build         # web interface and one static binary, bin/oci-sync
make test          # needs OCISYNC_TEST_DATABASE_URL, a throwaway PostgreSQL superuser
make e2e           # the whole platform in containers
make e2e-local     # the same as processes, where there is no Docker
make image         # oci-sync:dev
make alerts        # checks the alert rules with promtool
make generate      # after changing api/openapi.yaml or internal/db/queries
```

Tests use real services where the environment names them: `OCISYNC_TEST_ZOT`, `_BAO` and
`_GLAUTH` (binaries), and `_KUBE` (a directory with `etcd`, `kube-apiserver` and
`kubectl`). Without them those tests are skipped.

The API is described in [api/openapi.yaml](api/openapi.yaml), and the interface uses
nothing else. Signed in, you can read and try it with Swagger UI: *Account → API
documentation*, at `/api-docs`. Clients get the specification from
`/api/v1/openapi.yaml`.
