-- name: PlatformSettings :one
SELECT * FROM platform_settings;
-- name: LockPlatformSettings :one
SELECT * FROM platform_settings FOR UPDATE;
-- name: SetPullWindow :exec
UPDATE platform_settings SET window_start = $1, window_end = $2;
-- name: SetSignImages :exec
UPDATE platform_settings SET sign_images = $1;

-- name: CreateRule :one
INSERT INTO rules (project_id, registry_id, repository, repository_regex, filter, cron, enabled, next_run_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *;
-- name: UpdateRule :one
UPDATE rules SET registry_id = $2, repository = $3, repository_regex = $4, filter = $5, cron = $6,
    enabled = $7, next_run_at = $8, version = version + 1
WHERE id = $1 RETURNING *;
-- name: RuleByID :one
SELECT * FROM rules WHERE id = $1;
-- name: ProjectRule :one
SELECT * FROM rules WHERE id = $1 AND project_id = $2;
-- name: LockProjectRule :one
SELECT * FROM rules WHERE id = $1 AND project_id = $2 FOR UPDATE;
-- name: ListRules :many
SELECT sqlc.embed(r), g.alias, g.url, g.name AS registry_name, g.enabled AS registry_enabled,
    EXISTS (SELECT FROM project_registries p WHERE p.project_id = r.project_id AND p.registry_id = r.registry_id)::boolean AS registry_allowed
FROM rules r JOIN registries g ON g.id = r.registry_id
WHERE r.project_id = $1 ORDER BY g.alias, r.repository, r.id;
-- name: CountRules :one
SELECT count(*) FROM rules WHERE project_id = $1;
-- name: DeleteRule :exec
DELETE FROM rules WHERE id = $1;
-- name: LastRuns :many
SELECT DISTINCT ON (s.rule_id) s.* FROM sync_runs s JOIN rules r ON r.id = s.rule_id
WHERE r.project_id = $1 ORDER BY s.rule_id, s.created_at DESC;

-- name: AddRuleVersion :exec
INSERT INTO rule_versions (rule_id, version, spec, author, restored_from) VALUES ($1, $2, $3, $4, $5);
-- name: RuleVersions :many
SELECT * FROM rule_versions WHERE rule_id = $1 ORDER BY version DESC;
-- name: RuleVersion :one
SELECT * FROM rule_versions WHERE rule_id = $1 AND version = $2;

-- name: DueRules :many
SELECT r.* FROM rules r JOIN projects p ON p.id = r.project_id
WHERE r.enabled AND r.next_run_at <= sqlc.arg(now)::timestamptz AND p.archived_at IS NULL
ORDER BY r.next_run_at LIMIT sqlc.arg(max_rows) FOR UPDATE OF r SKIP LOCKED;
-- name: SetNextRun :exec
UPDATE rules SET next_run_at = $2 WHERE id = $1;

-- name: CreateRun :exec
INSERT INTO sync_runs (id, rule_id, rule_version, trigger, requested_by) VALUES ($1, $2, $3, $4, $5);
-- name: StartRun :execrows
UPDATE sync_runs SET status = 'running', started_at = coalesce(started_at, now()), message = ''
WHERE id = $1 AND status IN ('queued', 'running');
-- name: WaitRun :exec
UPDATE sync_runs SET status = 'queued', message = $2 WHERE id = $1 AND status = 'running';
-- name: FinishRun :execrows
UPDATE sync_runs SET status = $2, message = $3, tags_seen = $4, finished_at = now()
WHERE id = $1 AND status IN ('queued', 'running');
-- name: AddItems :exec
INSERT INTO sync_items (run_id, repository, tag, digest)
SELECT $1, unnest(sqlc.arg(repositories)::text[]), unnest(sqlc.arg(tags)::text[]), unnest(sqlc.arg(digests)::text[]);
-- name: ListRuns :many
SELECT s.*, (SELECT count(*) FROM sync_items i WHERE i.run_id = s.id) AS items
FROM sync_runs s WHERE s.rule_id = $1 ORDER BY s.created_at DESC LIMIT $2;
-- name: RuleRun :one
SELECT s.* FROM sync_runs s JOIN rules r ON r.id = s.rule_id
WHERE s.id = $1 AND r.id = $2 AND r.project_id = $3;
-- name: RunItems :many
SELECT * FROM sync_items WHERE run_id = $1 ORDER BY repository, tag;
-- name: FailLostRuns :execrows
-- A run whose job is gone can never finish: say so instead of showing it
-- running forever.
UPDATE sync_runs s SET status = 'failed', message = 'the builder stopped before this run finished', finished_at = now()
WHERE s.status IN ('queued', 'running') AND s.created_at < now() - interval '5 minutes'
  AND NOT EXISTS (SELECT FROM river_job j WHERE j.kind = 'sync_rule' AND j.args->>'runId' = s.id::text
                  AND j.state IN ('available', 'pending', 'running', 'retryable', 'scheduled'));
-- name: DeleteOldRuns :execrows
DELETE FROM sync_runs WHERE finished_at < now() - interval '180 days';

-- name: ImageCreated :one
SELECT created FROM image_created WHERE registry_id = $1 AND repository = $2 AND digest = $3;
-- name: SaveImageCreated :exec
INSERT INTO image_created (registry_id, repository, digest, created) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING;
