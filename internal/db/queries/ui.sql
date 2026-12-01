-- name: ClearConfiguredEndpoints :exec
DELETE FROM builder_endpoints WHERE NOT seen OR updated_at < now() - interval '30 days';
-- name: AddEndpoint :exec
-- What was seen stays marked as seen, also when it is configured as well.
INSERT INTO builder_endpoints (purpose, name, host, proxied, seen) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (purpose, name, host) DO UPDATE SET proxied = excluded.proxied, seen = builder_endpoints.seen OR excluded.seen, updated_at = now();
-- name: ListEndpoints :many
SELECT * FROM builder_endpoints ORDER BY purpose, name, host;
-- name: FirewallRegistries :many
SELECT sqlc.embed(r), EXISTS (SELECT FROM images i WHERE i.registry_id = r.id AND (i.analyzed_at IS NOT NULL OR i.platform = 'chart'))::boolean AS pulled FROM registries r WHERE r.enabled ORDER BY r.alias;

-- name: RecentRuns :many
SELECT s.id, s.rule_id, s.status, s.trigger, s.created_at, s.finished_at, g.alias, r.repository,
    (SELECT count(*) FROM sync_items i WHERE i.run_id = s.id) AS items,
    (SELECT count(*) FROM sync_items i WHERE i.run_id = s.id AND i.status = 'pushed') AS pushed,
    (SELECT count(*) FROM sync_items i WHERE i.run_id = s.id AND i.status = 'blocked') AS blocked
FROM sync_runs s JOIN rules r ON r.id = s.rule_id JOIN registries g ON g.id = r.registry_id
WHERE r.project_id = $1 ORDER BY s.created_at DESC LIMIT 6;
-- name: UpcomingRules :many
SELECT r.id, g.alias, r.repository, r.next_run_at FROM rules r JOIN registries g ON g.id = r.registry_id
WHERE r.project_id = $1 AND r.enabled AND r.next_run_at IS NOT NULL ORDER BY r.next_run_at LIMIT 6;
-- name: CountPushedTags :one
SELECT count(*) FROM pushed_tags WHERE project_id = $1 AND missing_at IS NULL;
-- name: TagStates :many
-- How many tags are in each newest state.
SELECT status, count(*) FROM (SELECT DISTINCT ON (r.registry_id, i.repository, i.tag) i.status
    FROM sync_items i JOIN sync_runs s ON s.id = i.run_id JOIN rules r ON r.id = s.rule_id
    WHERE r.project_id = $1 AND i.status <> 'pending' ORDER BY r.registry_id, i.repository, i.tag, i.updated_at DESC) t GROUP BY status;
-- name: FindingTrend :many
-- Per day, the Critical and High findings of the scans that were current then.
WITH mine AS (SELECT DISTINCT l.image_id FROM sync_item_images l JOIN sync_runs s ON s.id = l.run_id JOIN rules r ON r.id = s.rule_id WHERE r.project_id = $1),
     days AS (SELECT d::date AS day FROM generate_series((now() AT TIME ZONE 'utc')::date - 29, (now() AT TIME ZONE 'utc')::date, interval '1 day') d)
SELECT days.day::date AS day, count(c.counts)::bigint AS images,
    coalesce(sum((c.counts->>'critical')::int), 0)::bigint AS critical, coalesce(sum((c.counts->>'high')::int), 0)::bigint AS high
FROM days LEFT JOIN LATERAL (SELECT x.counts FROM mine m CROSS JOIN LATERAL (
    SELECT s.counts FROM scans s WHERE s.image_id = m.image_id AND s.created_at < (days.day + 1)::timestamp AT TIME ZONE 'utc'
    ORDER BY s.created_at DESC LIMIT 1) x) c ON true
GROUP BY days.day ORDER BY days.day;

-- name: SearchRules :many
SELECT r.id, r.project_id, p.slug, g.alias, r.repository FROM rules r JOIN registries g ON g.id = r.registry_id JOIN projects p ON p.id = r.project_id
WHERE r.project_id = ANY(sqlc.arg(projects)::uuid[]) AND position(sqlc.arg(q)::text IN lower(g.alias || '/' || r.repository)) > 0
ORDER BY length(r.repository), r.repository LIMIT 8;
-- name: SearchImages :many
SELECT x.* FROM (SELECT DISTINCT ON (r.project_id, r.registry_id, i.repository, i.tag) m.id, r.project_id, p.slug, g.alias, i.repository, i.tag, i.status, i.digest
    FROM sync_items i JOIN sync_runs s ON s.id = i.run_id JOIN rules r ON r.id = s.rule_id JOIN registries g ON g.id = r.registry_id JOIN projects p ON p.id = r.project_id
    JOIN sync_item_images l ON l.run_id = i.run_id AND l.repository = i.repository AND l.tag = i.tag JOIN images m ON m.id = l.image_id
    WHERE r.project_id = ANY(sqlc.arg(projects)::uuid[])
      AND (position(sqlc.arg(q)::text IN lower(g.alias || '/' || i.repository || ':' || i.tag)) > 0 OR i.digest = sqlc.arg(q)::text OR m.digest = sqlc.arg(q)::text)
    ORDER BY r.project_id, r.registry_id, i.repository, i.tag, i.updated_at DESC) x
ORDER BY length(x.repository), x.repository, x.tag LIMIT 8;
-- name: SearchFindings :many
-- Images that have this vulnerability, by its exact identifier.
SELECT DISTINCT r.project_id, p.slug, g.alias, m.repository, m.id, m.platform FROM images m JOIN scans c ON c.id = m.scan_id
JOIN sync_item_images l ON l.image_id = m.id JOIN sync_runs s ON s.id = l.run_id JOIN rules r ON r.id = s.rule_id
JOIN projects p ON p.id = r.project_id JOIN registries g ON g.id = m.registry_id
WHERE r.project_id = ANY(sqlc.arg(projects)::uuid[])
  AND c.findings @> jsonb_build_array(jsonb_build_object('vuln', sqlc.arg(vuln)::text)) ORDER BY g.alias, m.repository, m.platform, m.id LIMIT 8;
-- name: SearchRisks :many
SELECT e.id, e.project_id, p.slug, e.vuln, e.registry, e.repository, e.package, e.version, e.state FROM risk_entries e JOIN projects p ON p.id = e.project_id
WHERE e.project_id = ANY(sqlc.arg(projects)::uuid[]) AND (position(sqlc.arg(q)::text IN lower(e.vuln)) > 0 OR position(sqlc.arg(q)::text IN lower(e.package)) = 1)
ORDER BY e.created_at DESC LIMIT 8;

-- name: Operations :one
-- What an operator wants to be woken up for.
SELECT (SELECT count(*) FROM sync_runs WHERE status IN ('queued', 'running', 'processing')) AS open_runs,
    coalesce((SELECT extract(epoch FROM now() - min(created_at)) FROM sync_runs WHERE status IN ('queued', 'running', 'processing')), 0)::float8 AS oldest_open,
    (SELECT count(*) FROM rules r JOIN projects p ON p.id = r.project_id WHERE r.enabled AND p.archived_at IS NULL AND r.next_run_at < now() - interval '15 minutes') AS overdue_rules,
    (SELECT count(*) FROM sync_runs WHERE status = 'failed' AND created_at > now() - interval '1 day') AS failed_runs,
    (SELECT count(*) FROM risk_entries WHERE state IN ('pending', 'pending_second') AND expires_on >= (now() AT TIME ZONE 'utc')::date) AS pending_risks,
    (SELECT count(*) FROM risk_entries WHERE state = 'validated' AND expires_on BETWEEN (now() AT TIME ZONE 'utc')::date AND (now() AT TIME ZONE 'utc')::date + 30) AS expiring_risks,
    (SELECT count(*) FROM notifications WHERE sent_at IS NULL AND created_at < now() - interval '1 hour' AND created_at > now() - interval '7 days') AS unsent,
    (SELECT count(*) FROM pushed_tags WHERE missing_at IS NULL) AS pushed_tags;
-- name: TagStatesAll :many
SELECT status, count(*) FROM (SELECT DISTINCT ON (r.project_id, r.registry_id, i.repository, i.tag) i.status
    FROM sync_items i JOIN sync_runs s ON s.id = i.run_id JOIN rules r ON r.id = s.rule_id JOIN projects p ON p.id = r.project_id
    WHERE i.status <> 'pending' AND p.archived_at IS NULL ORDER BY r.project_id, r.registry_id, i.repository, i.tag, i.updated_at DESC) t GROUP BY status;
