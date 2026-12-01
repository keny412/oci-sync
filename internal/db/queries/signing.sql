-- name: CreateSigningTest :one
INSERT INTO signing_tests (requested_by, source, ref, chain) VALUES ($1, $2, $3, $4) RETURNING *;
-- name: SigningTestByID :one
SELECT * FROM signing_tests WHERE id = $1;
-- name: FinishSigningTest :exec
UPDATE signing_tests SET status = $2, message = $3, finished_at = now() WHERE id = $1 AND status = 'pending';
-- name: ClaimSigningTest :one
UPDATE signing_tests SET used_at = now()
WHERE id = $1 AND requested_by = $2 AND status = 'passed' AND used_at IS NULL AND finished_at > now() - interval '1 hour' RETURNING *;
-- name: DeleteOldSigningTests :execrows
DELETE FROM signing_tests WHERE created_at < now() - interval '2 hours';

-- name: LockSigning :exec
SELECT pg_advisory_xact_lock(7228);
-- name: CreateSigningKey :one
INSERT INTO signing_keys (name, source, ref, chain, thumbprint, not_before, not_after, state, tested_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'staged', $8) RETURNING *;
-- name: SigningKeyByID :one
SELECT * FROM signing_keys WHERE id = $1;
-- name: ActiveSigningKey :one
SELECT * FROM signing_keys WHERE state = 'active';
-- name: ListSigningKeys :many
-- pending counts what only this key's signature vouches for so far.
SELECT sqlc.embed(k), (SELECT count(*) FROM signatures s WHERE s.key_id = k.id AND s.missing_at IS NULL) AS signed,
    (SELECT count(*) FROM signatures s WHERE s.key_id = k.id AND s.missing_at IS NULL AND NOT EXISTS (
        SELECT FROM signatures n JOIN signing_keys a ON a.id = n.key_id AND a.state = 'active'
        WHERE n.destination = s.destination AND n.digest = s.digest AND n.missing_at IS NULL)) AS pending
FROM signing_keys k ORDER BY k.created_at DESC, k.id;
-- name: RetireActiveKey :exec
UPDATE signing_keys SET state = 'verify_only' WHERE state = 'active';
-- name: ActivateSigningKey :one
UPDATE signing_keys SET state = 'active', activated_at = now() WHERE id = $1 RETURNING *;
-- name: DeleteSigningKey :exec
DELETE FROM signing_keys WHERE id = $1 AND state <> 'active';
-- name: PendingResign :one
SELECT count(*) FROM signatures s WHERE s.key_id = $1 AND s.missing_at IS NULL AND NOT EXISTS (
    SELECT FROM signatures n JOIN signing_keys a ON a.id = n.key_id AND a.state = 'active'
    WHERE n.destination = s.destination AND n.digest = s.digest AND n.missing_at IS NULL);
-- name: KeysToWarn :many
UPDATE signing_keys SET warned_at = now()
WHERE state <> 'verify_only' AND not_after < now() + interval '60 days' AND (warned_at IS NULL OR warned_at < now() - interval '7 days') RETURNING *;

-- name: SignedDigests :many
-- Everything a retired key vouches for and the active key does not yet.
SELECT DISTINCT ON (s.destination, s.digest) s.* FROM signatures s
WHERE s.missing_at IS NULL AND NOT EXISTS (SELECT FROM signatures n JOIN signing_keys a ON a.id = n.key_id AND a.state = 'active'
    WHERE n.destination = s.destination AND n.digest = s.digest AND n.missing_at IS NULL)
  AND (s.destination, s.digest) > (sqlc.arg(after_destination)::text, sqlc.arg(after_digest)::text)
ORDER BY s.destination, s.digest LIMIT 200;
-- name: LiveDigests :many
SELECT DISTINCT s.destination, s.digest FROM signatures s
WHERE s.missing_at IS NULL AND (s.destination, s.digest) > (sqlc.arg(after_destination)::text, sqlc.arg(after_digest)::text)
ORDER BY s.destination, s.digest LIMIT 500;
-- name: LiveTags :many
SELECT * FROM pushed_tags WHERE missing_at IS NULL AND (destination, tag) > (sqlc.arg(after_destination)::text, sqlc.arg(after_tag)::text)
ORDER BY destination, tag LIMIT 500;
-- name: MissDigest :exec
UPDATE signatures SET missing_at = now() WHERE destination = $1 AND digest = $2 AND missing_at IS NULL;
-- name: MissTag :exec
UPDATE pushed_tags SET missing_at = now() WHERE destination = $1 AND tag = $2 AND digest = $3 AND missing_at IS NULL;
-- name: SaveSignature :exec
INSERT INTO signatures (destination, digest, key_id, media_type, size, signature) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (destination, digest, key_id) DO UPDATE SET signature = excluded.signature, signed_at = now(), missing_at = NULL;
-- name: SignatureOf :one
SELECT * FROM signatures WHERE destination = $1 AND digest = $2 AND key_id = $3 AND missing_at IS NULL;

-- name: PushedTags :many
SELECT * FROM pushed_tags WHERE destination = $1 AND registry_id = $2 AND repository = $3 AND source_tag = $4 ORDER BY tag;
-- name: SavePushedTag :exec
INSERT INTO pushed_tags (project_id, destination, tag, digest, media_type, size, registry_id, repository, source_tag, source, trust, repackaged)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (destination, tag) DO UPDATE SET digest = excluded.digest, media_type = excluded.media_type, size = excluded.size,
    source = excluded.source, trust = excluded.trust, source_tag = excluded.source_tag, repackaged = excluded.repackaged, registry_id = excluded.registry_id, pushed_at = now(), missing_at = NULL;
-- name: LastPush :one
SELECT * FROM push_history WHERE project_id = $1 AND registry_id = $2 AND repository = $3 AND tag = $4 ORDER BY id DESC LIMIT 1;
-- name: AddPush :exec
INSERT INTO push_history (project_id, registry_id, registry, repository, tag, source, result, reason, destination, digest, key_name, signature, upstream, repackaged, run_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15);
-- name: PushHistory :many
SELECT * FROM push_history WHERE project_id = sqlc.arg(project_id) AND id < sqlc.arg(before)
  AND (sqlc.arg(result)::text = '' OR result = sqlc.arg(result)::text)
  AND (sqlc.arg(search)::text = '' OR position(sqlc.arg(search)::text IN repository || ':' || tag || ' ' || source || ' ' || digest) > 0)
ORDER BY id DESC LIMIT sqlc.arg(max);
-- name: ImageSignatures :many
-- Our signatures on what an image was pushed as.
SELECT DISTINCT t.destination, t.tag, t.digest, k.name AS key_name, k.state AS key_state, s.signature, s.signed_at
FROM pushed_tags t JOIN signatures s ON s.destination = t.destination AND s.digest = t.digest AND s.missing_at IS NULL
JOIN signing_keys k ON k.id = s.key_id
WHERE t.project_id = $1 AND t.registry_id = $2 AND t.repository = $3 AND t.source = ANY(sqlc.arg(sources)::text[]) AND t.missing_at IS NULL
ORDER BY t.tag, k.name;
-- name: ItemDigestsOfImage :many
SELECT DISTINCT i.digest FROM sync_item_images l JOIN sync_items i USING (run_id, repository, tag)
JOIN sync_runs sr ON sr.id = i.run_id JOIN rules r ON r.id = sr.rule_id WHERE l.image_id = $1 AND r.project_id = $2;
-- name: ScansOfImages :many
-- The newest scan of each image, as it is now.
SELECT i.id, i.unscannable, s.findings, s.reasons, s.feeds FROM images i JOIN scans s ON s.id = i.scan_id WHERE i.id = ANY(sqlc.arg(ids)::uuid[]);
-- name: ImagesOfItem :many
SELECT image_id FROM sync_item_images WHERE run_id = $1 AND repository = $2 AND tag = $3;
-- name: ShareRisks :exec
-- Until the push is decided, nobody can revoke what it relies on.
SELECT id FROM risk_entries WHERE project_id = $1 AND registry_id = $2 AND repository = $3 AND state = 'validated' FOR SHARE;
-- name: ShareRegistry :one
SELECT r.id FROM registries r JOIN project_registries p ON p.registry_id = r.id AND p.project_id = $1
JOIN projects j ON j.id = p.project_id WHERE r.id = $2 AND r.enabled AND j.archived_at IS NULL FOR SHARE;
-- name: SaveMisconfigs :exec
UPDATE scans SET misconfigs = $2 WHERE id = $1;

-- name: CreateTrustTest :one
INSERT INTO trust_tests (requested_by, policy_id, spec) VALUES ($1, $2, $3) RETURNING *;
-- name: TrustTestByID :one
SELECT * FROM trust_tests WHERE id = $1;
-- name: FinishTrustTest :exec
UPDATE trust_tests SET status = $2, message = $3, samples = $4, finished_at = now() WHERE id = $1 AND status = 'pending';
-- name: ClaimTrustTest :one
UPDATE trust_tests SET used_at = now()
WHERE id = $1 AND requested_by = $2 AND status = 'passed' AND used_at IS NULL AND finished_at > now() - interval '1 hour'
  AND policy_id IS NOT DISTINCT FROM sqlc.narg(policy_id)::uuid RETURNING *;
-- name: DeleteOldTrustTests :execrows
DELETE FROM trust_tests WHERE created_at < now() - interval '2 hours';
-- name: ListTrustPolicies :many
SELECT * FROM trust_policies ORDER BY name;
-- name: EnabledTrustPolicies :many
SELECT * FROM trust_policies WHERE enabled ORDER BY name;
-- name: ShareTrustPolicies :many
SELECT * FROM trust_policies WHERE enabled ORDER BY name FOR SHARE;
-- name: LockTrustPolicy :one
SELECT * FROM trust_policies WHERE id = $1 FOR UPDATE;
-- name: CreateTrustPolicy :one
INSERT INTO trust_policies (name, spec, tested_at) VALUES ($1, $2, $3) RETURNING *;
-- name: UpdateTrustPolicy :one
UPDATE trust_policies SET name = $2, spec = $3, enabled = $4, tested_at = $5 WHERE id = $1 RETURNING *;
-- name: DeleteTrustPolicy :exec
DELETE FROM trust_policies WHERE id = $1;
-- name: RecentImages :many
-- Synced images, newest first, for verifying a sample.
SELECT x.* FROM (SELECT DISTINCT ON (r.registry_id, i.repository, i.digest) r.registry_id, i.repository, i.tag, i.digest, i.updated_at
    FROM sync_items i JOIN sync_runs sr ON sr.id = i.run_id JOIN rules r ON r.id = sr.rule_id JOIN registries g ON g.id = r.registry_id
    WHERE g.enabled ORDER BY r.registry_id, i.repository, i.digest, i.updated_at DESC) x ORDER BY x.updated_at DESC LIMIT 2000;
-- name: LockSigningShared :exec
SELECT pg_advisory_xact_lock_shared(7228);
-- name: AllowedRegistries :many
SELECT r.* FROM registries r JOIN project_registries p ON p.registry_id = r.id WHERE p.project_id = $1 AND r.enabled ORDER BY r.name;
-- name: SetImageSize :exec
UPDATE images SET size = $2 WHERE id = $1;
