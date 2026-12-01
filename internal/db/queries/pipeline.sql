-- name: UpsertImage :one
INSERT INTO images (registry_id, repository, digest, platform, size) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (registry_id, repository, digest) DO UPDATE SET used_at = now() RETURNING *;
-- name: ImageByID :one
SELECT * FROM images WHERE id = $1;
-- name: KnownPlatform :one
SELECT platform FROM images WHERE registry_id = $1 AND repository = $2 AND digest = $3;
-- name: SaveInventory :exec
UPDATE images SET inventory = $2, unscannable = $3, analyzed_at = now() WHERE id = $1;
-- name: SaveUnscannable :exec
UPDATE images SET unscannable = $2 WHERE id = $1;
-- name: SaveSBOM :exec
INSERT INTO sboms (image_id, format, data) VALUES ($1, $2, $3)
ON CONFLICT (image_id, format) DO UPDATE SET data = excluded.data;
-- name: SBOM :one
SELECT data FROM sboms WHERE image_id = $1 AND format = $2;
-- name: CreateScan :one
INSERT INTO scans (image_id, feeds, reasons, findings, counts) VALUES ($1, $2, $3, $4, $5) RETURNING *;
-- name: SetLatestScan :exec
UPDATE images SET scan_id = $2 WHERE id = $1;
-- name: ScanByID :one
SELECT * FROM scans WHERE id = $1;
-- name: DeleteOldScans :execrows
DELETE FROM scans s WHERE s.created_at < now() - interval '90 days'
  AND NOT EXISTS (SELECT FROM images i WHERE i.scan_id = s.id);
-- name: ImagesToRescan :many
SELECT i.id FROM images i LEFT JOIN scans s ON s.id = i.scan_id
WHERE i.inventory IS NOT NULL AND i.used_at > now() - interval '90 days'
  AND (s.id IS NULL OR s.feeds <> sqlc.arg(feeds)::jsonb) ORDER BY s.created_at NULLS FIRST LIMIT 1000;

-- name: Manifest :one
SELECT media_type, raw FROM image_manifests WHERE registry_id = $1 AND repository = $2 AND digest = $3;
-- name: SaveManifest :exec
INSERT INTO image_manifests (registry_id, repository, digest, media_type, raw) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING;
-- name: DeleteOldManifests :execrows
DELETE FROM image_manifests WHERE created_at < now() - interval '90 days';

-- name: RunItem :one
SELECT * FROM sync_items WHERE run_id = $1 AND repository = $2 AND tag = $3;
-- name: RunRule :one
SELECT r.* FROM rules r JOIN sync_runs s ON s.rule_id = r.id WHERE s.id = $1;
-- name: LockRun :exec
SELECT 1 FROM sync_runs WHERE id = $1 FOR UPDATE;
-- name: FinishItem :execrows
UPDATE sync_items SET status = $4, message = $5, blocking = $6, updated_at = now()
WHERE run_id = $1 AND repository = $2 AND tag = $3 AND status = 'pending';
-- name: NoteItem :exec
UPDATE sync_items SET message = $4, updated_at = now() WHERE run_id = $1 AND repository = $2 AND tag = $3 AND status = 'pending';
-- name: LinkItemImage :exec
INSERT INTO sync_item_images (run_id, repository, tag, image_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING;
-- name: FinishProcessing :execrows
UPDATE sync_runs r SET status = 'done', finished_at = now()
WHERE r.id = $1 AND r.status = 'processing'
  AND NOT EXISTS (SELECT FROM sync_items i WHERE i.run_id = r.id AND i.status = 'pending');
-- name: StartProcessing :execrows
UPDATE sync_runs SET status = 'processing', tags_seen = $2 WHERE id = $1 AND status IN ('queued', 'running');
-- name: FailLostItems :execrows
UPDATE sync_items i SET status = 'failed', message = 'the builder stopped before this image was processed', updated_at = now()
WHERE i.status = 'pending' AND i.updated_at < now() - interval '5 minutes'
  AND EXISTS (SELECT FROM sync_runs r WHERE r.id = i.run_id AND r.status = 'processing')
  AND NOT EXISTS (SELECT FROM river_job j WHERE j.kind = 'process_item' AND j.args->>'runId' = i.run_id::text
                  AND j.args->>'repository' = i.repository AND j.args->>'tag' = i.tag
                  AND j.state IN ('available', 'pending', 'running', 'retryable', 'scheduled'));
-- name: FinishAllProcessed :execrows
UPDATE sync_runs r SET status = 'done', finished_at = now()
WHERE r.status = 'processing' AND NOT EXISTS (SELECT FROM sync_items i WHERE i.run_id = r.id AND i.status = 'pending');

-- name: ProjectImages :many
-- The newest processed state of every tag in a project, with its platform images.
SELECT DISTINCT ON (r.registry_id, i.repository, i.tag, m.id)
    m.id, g.alias, i.repository, i.tag, i.digest AS tag_digest, m.digest, m.platform, m.size, i.status, i.message, i.blocking, i.updated_at,
    s.created_at AS scanned_at, s.counts, coalesce(cardinality(s.reasons), 0)::integer AS incomplete,
    EXISTS (SELECT FROM cache_images c WHERE c.registry_id = m.registry_id AND c.repository = m.repository AND c.digest = m.digest AND c.complete)::boolean AS cached
FROM sync_items i JOIN sync_runs sr ON sr.id = i.run_id JOIN rules r ON r.id = sr.rule_id JOIN registries g ON g.id = r.registry_id
JOIN sync_item_images l ON l.run_id = i.run_id AND l.repository = i.repository AND l.tag = i.tag
JOIN images m ON m.id = l.image_id LEFT JOIN scans s ON s.id = m.scan_id
WHERE r.project_id = $1
ORDER BY r.registry_id, i.repository, i.tag, m.id, i.updated_at DESC;
-- name: ProjectImage :one
SELECT m.* FROM images m WHERE m.id = sqlc.arg(id) AND EXISTS (
    SELECT FROM sync_item_images l JOIN sync_runs sr ON sr.id = l.run_id JOIN rules r ON r.id = sr.rule_id
    WHERE l.image_id = m.id AND r.project_id = sqlc.arg(project_id));

-- name: CacheSettings :one
SELECT cache_quota_gb, cache_retention_days FROM platform_settings;
-- name: SetCacheSettings :exec
UPDATE platform_settings SET cache_quota_gb = $1, cache_retention_days = $2;
-- name: CacheStats :one
SELECT s.hits, s.misses, s.bytes_saved,
    (SELECT coalesce(sum(size), 0) FROM cache_blobs)::bigint AS used,
    (SELECT count(*) FROM cache_blobs) AS blobs,
    (SELECT count(*) FROM cache_images WHERE complete) AS images,
    (SELECT coalesce(min(pulled_at), 'epoch') FROM cache_images WHERE complete)::timestamptz AS oldest
FROM cache_stats s;
-- name: CountCacheUse :exec
UPDATE cache_stats SET hits = hits + $1, misses = misses + $2, bytes_saved = bytes_saved + $3;
-- name: CacheLock :exec
SELECT pg_advisory_xact_lock(7227);
-- name: CacheImage :one
SELECT * FROM cache_images WHERE registry_id = $1 AND repository = $2 AND digest = $3;
-- name: AddCacheImage :one
INSERT INTO cache_images (registry_id, repository, digest) VALUES ($1, $2, $3)
ON CONFLICT (registry_id, repository, digest) DO UPDATE SET in_use = cache_images.in_use + 1 RETURNING *;
-- name: AddCacheBlob :exec
INSERT INTO cache_blobs (digest, size) VALUES ($1, $2) ON CONFLICT DO NOTHING;
-- name: LinkCacheBlob :exec
INSERT INTO cache_image_blobs (image_id, digest) VALUES ($1, $2) ON CONFLICT DO NOTHING;
-- name: CacheUsed :one
SELECT coalesce(sum(size), 0)::bigint FROM cache_blobs;
-- name: CacheFloor :one
-- What would remain after evicting everything that may be evicted.
SELECT coalesce(sum(b.size), 0)::bigint FROM cache_blobs b WHERE EXISTS (
    SELECT FROM cache_image_blobs l JOIN cache_images i ON i.id = l.image_id WHERE l.digest = b.digest AND i.in_use > 0);
-- name: CompleteCacheImage :exec
UPDATE cache_images SET complete = true, pulled_at = clock_timestamp() WHERE id = $1 AND NOT complete;
-- name: ReleaseCacheImage :exec
UPDATE cache_images SET in_use = greatest(in_use - 1, 0) WHERE id = $1;
-- name: ReleaseAllCacheImages :exec
UPDATE cache_images SET in_use = 0;
-- name: OldestCacheImage :one
SELECT * FROM cache_images WHERE in_use = 0 AND id <> $1 ORDER BY pulled_at, id LIMIT 1;
-- name: DeleteCacheImage :execrows
DELETE FROM cache_images WHERE id = $1 AND in_use = 0;
-- name: ExpiredCacheImages :many
SELECT id FROM cache_images WHERE in_use = 0 AND pulled_at < now() - make_interval(days => sqlc.arg(days)::integer);
-- name: IdleCacheImages :many
SELECT id FROM cache_images WHERE in_use = 0;
-- name: IncompleteCacheImages :many
SELECT id FROM cache_images WHERE in_use = 0 AND NOT complete;
-- name: DropUnusedBlobs :many
DELETE FROM cache_blobs b WHERE NOT EXISTS (SELECT FROM cache_image_blobs i WHERE i.digest = b.digest) RETURNING b.digest;
-- name: ListCacheBlobs :many
SELECT digest, size FROM cache_blobs;

-- name: ListFeeds :many
SELECT * FROM vuln_feeds ORDER BY name;
-- name: FeedByName :one
SELECT * FROM vuln_feeds WHERE name = $1;
-- name: LockFeed :one
SELECT * FROM vuln_feeds WHERE name = $1 FOR UPDATE;
-- name: SetFeed :exec
UPDATE vuln_feeds SET enabled = $2, max_age_hours = $3 WHERE name = $1;
-- name: FeedFetched :exec
UPDATE vuln_feeds SET digest = $2, updated_at = $3, records = $4, fetched_at = now(), checked_at = now(), message = '' WHERE name = $1;
-- name: FeedFailed :exec
UPDATE vuln_feeds SET checked_at = now(), message = $2 WHERE name = $1;
-- name: ClearNVD :exec
UPDATE cve_enrichment SET cvss = NULL, cwe = '{}';
-- name: ClearKEV :exec
UPDATE cve_enrichment SET kev = false WHERE kev;
-- name: ClearEPSS :exec
UPDATE cve_enrichment SET epss = NULL;
-- name: PutNVD :exec
INSERT INTO cve_enrichment (cve, cvss, cwe)
SELECT c, nullif(s, -1), string_to_array(w, ',') FROM (SELECT unnest(sqlc.arg(cves)::text[]) AS c, unnest(sqlc.arg(scores)::real[]) AS s, unnest(sqlc.arg(cwes)::text[]) AS w) x
ON CONFLICT (cve) DO UPDATE SET cvss = excluded.cvss, cwe = excluded.cwe;
-- name: PutKEV :exec
INSERT INTO cve_enrichment (cve, kev) SELECT unnest(sqlc.arg(cves)::text[]), true ON CONFLICT (cve) DO UPDATE SET kev = true;
-- name: PutEPSS :exec
INSERT INTO cve_enrichment (cve, epss) SELECT unnest(sqlc.arg(cves)::text[]), unnest(sqlc.arg(scores)::real[])
ON CONFLICT (cve) DO UPDATE SET epss = excluded.epss;
-- name: Enrichment :many
SELECT * FROM cve_enrichment WHERE cve = ANY(sqlc.arg(cves)::text[]);
-- name: FeedFiles :many
SELECT name, etag FROM feed_files WHERE feed = $1 AND version = $2;
-- name: SetFeedFile :exec
INSERT INTO feed_files (feed, name, etag, version) VALUES ($1, $2, $3, $4)
ON CONFLICT (feed, name) DO UPDATE SET etag = excluded.etag, version = excluded.version;
-- name: SetRating :exec
UPDATE platform_settings SET ignore_copied_scores = $1, unrated_medium = $2;
