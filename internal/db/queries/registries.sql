-- name: CreateSecret :exec
INSERT INTO secrets (id, ciphertext) VALUES ($1, $2);
-- name: SecretByID :one
SELECT ciphertext FROM secrets WHERE id = $1;
-- name: DeleteUnusedSecrets :execrows
DELETE FROM secrets s
WHERE s.created_at < now() - interval '2 hours'
  AND NOT EXISTS (SELECT FROM registries r WHERE r.secret_id = s.id)
  AND NOT EXISTS (SELECT FROM registry_tests t WHERE t.secret_id = s.id)
  AND NOT EXISTS (SELECT FROM notification_settings n WHERE n.webhook_id = s.id);

-- name: CreateRegistryTest :one
INSERT INTO registry_tests (requested_by, registry_id, connection, secret_id, sample_repo)
VALUES ($1, $2, $3, $4, $5) RETURNING *;
-- name: RegistryTestByID :one
SELECT * FROM registry_tests WHERE id = $1;
-- name: FinishRegistryTest :exec
UPDATE registry_tests SET status = $2, steps = $3, hosts = $4, finished_at = now()
WHERE id = $1 AND status = 'pending';
-- name: ClaimRegistryTest :one
UPDATE registry_tests SET used_at = now()
WHERE id = $1 AND requested_by = $2 AND status = 'passed' AND used_at IS NULL
  AND finished_at > now() - interval '1 hour'
  AND registry_id IS NOT DISTINCT FROM sqlc.narg(registry_id)::uuid
RETURNING *;
-- name: DeleteOldRegistryTests :execrows
DELETE FROM registry_tests WHERE created_at < now() - interval '2 hours';

-- name: CreateRegistry :one
INSERT INTO registries (alias, name, type, url, connection, secret_id, rate_limit_per_hour, max_parallel_pulls, tested_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *;
-- name: RegistryByID :one
SELECT * FROM registries WHERE id = $1;
-- name: LockRegistry :one
SELECT * FROM registries WHERE id = $1 FOR UPDATE;
-- name: ListRegistries :many
SELECT * FROM registries ORDER BY name;
-- name: UpdateRegistry :one
UPDATE registries SET name = $2, rate_limit_per_hour = $3, max_parallel_pulls = $4, enabled = $5,
    url = $6, connection = $7, secret_id = $8, tested_at = $9
WHERE id = $1 RETURNING *;
-- name: DeleteRegistry :exec
DELETE FROM registries WHERE id = $1;
-- name: AddRegistryHosts :exec
INSERT INTO registry_hosts (registry_id, host) SELECT $1, unnest(sqlc.arg(hosts)::text[]) ON CONFLICT DO NOTHING;
-- name: ClearRegistryHosts :exec
DELETE FROM registry_hosts WHERE registry_id = $1;
-- name: RegistryHosts :many
SELECT host FROM registry_hosts WHERE registry_id = $1 ORDER BY host;

-- name: ProjectRegistries :many
SELECT r.id, r.alias, r.name, r.type, r.enabled, (p.registry_id IS NOT NULL)::boolean AS allowed
FROM registries r LEFT JOIN project_registries p ON p.registry_id = r.id AND p.project_id = $1
ORDER BY r.name;
-- name: AllowRegistry :execrows
INSERT INTO project_registries (project_id, registry_id) VALUES ($1, $2) ON CONFLICT DO NOTHING;
-- name: DisallowRegistry :execrows
DELETE FROM project_registries WHERE project_id = $1 AND registry_id = $2;
-- name: UsableRegistry :one
SELECT r.* FROM registries r JOIN project_registries p ON p.registry_id = r.id
WHERE p.project_id = $1 AND r.id = $2 AND r.enabled;

-- name: CachedTags :one
SELECT * FROM tag_cache WHERE registry_id = $1 AND repository = $2;
-- name: SaveTags :exec
INSERT INTO tag_cache (registry_id, repository, tags, fetched_at, status) VALUES ($1, $2, $3, now(), 'ok')
ON CONFLICT (registry_id, repository) DO UPDATE
SET tags = excluded.tags, fetched_at = now(), status = 'ok', message = '', checked_at = now();
-- name: SaveTagFailure :exec
-- A temporary error keeps the last good list. "Not found" and "denied" drop it.
INSERT INTO tag_cache (registry_id, repository, status, message) VALUES ($1, $2, $3, $4)
ON CONFLICT (registry_id, repository) DO UPDATE
SET status = excluded.status, message = excluded.message, checked_at = now(),
    tags = CASE WHEN excluded.status = 'error' THEN tag_cache.tags ELSE '{}' END,
    fetched_at = CASE WHEN excluded.status = 'error' THEN tag_cache.fetched_at END;
-- name: ClearTags :exec
DELETE FROM tag_cache WHERE registry_id = $1;
-- name: DeleteOldTags :execrows
DELETE FROM tag_cache WHERE checked_at < now() - interval '30 days';

-- name: LockLimits :exec
SELECT pg_advisory_xact_lock(hashtextextended('pulls:' || sqlc.arg(registry_id)::uuid::text, 0));
-- name: PullWindow :one
SELECT count(*) AS used, (coalesce(min(at), clock_timestamp()) + interval '1 hour')::timestamptz AS frees_at
FROM pull_log WHERE registry_id = $1 AND at > clock_timestamp() - interval '1 hour';
-- name: LogPull :exec
INSERT INTO pull_log (registry_id) VALUES ($1);
-- name: DeleteOldPulls :execrows
DELETE FROM pull_log WHERE at < now() - interval '2 hours';
-- name: CountSlots :one
SELECT count(*) FROM pull_slots WHERE registry_id = $1 AND expires_at > clock_timestamp();
-- name: TakeSlot :one
INSERT INTO pull_slots (registry_id, expires_at) VALUES ($1, clock_timestamp() + sqlc.arg(lease)::interval) RETURNING id;
-- name: RenewSlot :execrows
UPDATE pull_slots SET expires_at = clock_timestamp() + sqlc.arg(lease)::interval
WHERE id = $1 AND expires_at > clock_timestamp();
-- name: ReleaseSlot :exec
DELETE FROM pull_slots WHERE id = $1 OR expires_at < clock_timestamp();
