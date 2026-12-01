-- name: SetPlatformPolicy :exec
UPDATE platform_settings SET policy = $1;
-- name: SetProjectPolicy :exec
UPDATE projects SET policy = $2 WHERE id = $1;

-- name: CreateRiskEntry :one
INSERT INTO risk_entries (project_id, registry_id, registry, repository, vuln, family, package, version, fixed, severity, kev, state, expires_on, renews, requested_by, requester)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', $12, $13, $14, $15) RETURNING *;
-- name: RiskEntry :one
SELECT * FROM risk_entries WHERE id = $1;
-- name: ProjectRiskEntry :one
SELECT * FROM risk_entries WHERE id = $1 AND project_id = $2;
-- name: LockRiskEntry :one
SELECT * FROM risk_entries WHERE id = $1 FOR UPDATE;
-- name: SetRiskState :exec
UPDATE risk_entries SET state = $2, expires_on = $3, decided_at = now() WHERE id = $1;
-- name: SupersedeRisk :many
UPDATE risk_entries o SET state = 'superseded' FROM risk_entries n
WHERE n.id = sqlc.arg(by) AND o.state = 'validated' AND o.id <> n.id AND o.project_id = n.project_id AND o.registry_id = n.registry_id
  AND o.repository = n.repository AND o.vuln = n.vuln AND o.family = n.family AND o.package = n.package AND o.version = n.version
RETURNING o.id;
-- name: CloseExpiredPending :many
-- A request nobody decided in time must not stand in the way of a new one.
UPDATE risk_entries SET state = 'withdrawn', decided_at = now() WHERE state IN ('pending', 'pending_second') AND expires_on < sqlc.arg(today)::date
  AND project_id = $1 AND registry_id = $2 AND repository = $3 AND vuln = $4 AND family = $5 AND package = $6 AND version = $7
RETURNING id;
-- name: AddAssessment :exec
INSERT INTO risk_assessments (entry_id, version, author_id, author, by_manager, exposure, likelihood, impact, mitigations, treatment, justification, expires_on)
VALUES ($1, (SELECT coalesce(max(version), 0) + 1 FROM risk_assessments WHERE entry_id = $1), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);
-- name: Assessments :many
SELECT * FROM risk_assessments WHERE entry_id = $1 ORDER BY version;
-- name: LatestAssessment :one
SELECT * FROM risk_assessments WHERE entry_id = $1 ORDER BY version DESC LIMIT 1;
-- name: AddDecision :exec
INSERT INTO risk_decisions (entry_id, actor_id, actor, action, comment) VALUES ($1, $2, $3, $4, $5);
-- name: Decisions :many
SELECT * FROM risk_decisions WHERE entry_id = $1 ORDER BY id;
-- name: Validators :many
SELECT actor_id FROM risk_decisions WHERE entry_id = $1 AND action = 'validated' ORDER BY id;
-- name: RiskRows :many
SELECT sqlc.embed(e), sqlc.embed(a), p.slug,
    array(SELECT d.actor FROM risk_decisions d WHERE d.entry_id = e.id AND d.action = 'validated' ORDER BY d.id)::text[] AS validators,
    array(SELECT d.actor_id FROM risk_decisions d WHERE d.entry_id = e.id AND d.action = 'validated' ORDER BY d.id)::uuid[] AS validator_ids,
    coalesce((SELECT c.kev FROM cve_enrichment c WHERE c.cve = e.vuln), false)::boolean AS kev_now,
    coalesce((SELECT d.comment FROM risk_decisions d WHERE d.entry_id = e.id ORDER BY d.id DESC LIMIT 1), '')::text AS last_comment
FROM risk_entries e JOIN projects p ON p.id = e.project_id
JOIN risk_assessments a ON a.entry_id = e.id AND a.version = (SELECT max(x.version) FROM risk_assessments x WHERE x.entry_id = e.id)
WHERE e.project_id = ANY(sqlc.arg(projects)::uuid[]) AND (sqlc.arg(all_states)::boolean OR e.state IN ('pending', 'pending_second', 'validated'))
ORDER BY e.created_at DESC, e.id;
-- name: RepositoryRisks :many
-- Everything that could let a finding of one repository through the gate.
SELECT e.*, array(SELECT d.actor_id FROM risk_decisions d WHERE d.entry_id = e.id AND d.action = 'validated')::uuid[] AS validator_ids
FROM risk_entries e WHERE e.project_id = $1 AND e.registry_id = $2 AND e.repository = $3 AND e.state = 'validated';
-- name: ProjectScans :many
-- The newest processed state of every tag, with the scan of each platform.
WITH latest AS (
    SELECT DISTINCT ON (r.registry_id, i.repository, i.tag) r.registry_id, i.run_id, i.repository, i.tag, i.status
    FROM sync_items i JOIN sync_runs sr ON sr.id = i.run_id JOIN rules r ON r.id = sr.rule_id
    WHERE r.project_id = sqlc.arg(project_id) AND i.status IN ('passed', 'pushed', 'blocked', 'incomplete', 'untrusted')
      AND (sqlc.arg(repository)::text = '' OR i.repository = sqlc.arg(repository)::text)
    ORDER BY r.registry_id, i.repository, i.tag, i.updated_at DESC)
SELECT l.registry_id, g.alias, l.repository, l.tag, l.status, m.id AS image_id, m.platform, s.findings
FROM latest l JOIN registries g ON g.id = l.registry_id
JOIN sync_item_images x ON x.run_id = l.run_id AND x.repository = l.repository AND x.tag = l.tag
JOIN images m ON m.id = x.image_id JOIN scans s ON s.id = m.scan_id;
-- name: BlockedRules :many
-- Rules in which the newest state of some tag of a repository is blocked.
SELECT r.* FROM rules r JOIN projects p ON p.id = r.project_id
WHERE r.project_id = $1 AND r.registry_id = $2 AND r.enabled AND p.archived_at IS NULL AND EXISTS (
    SELECT FROM sync_items i JOIN sync_runs s ON s.id = i.run_id
    WHERE s.rule_id = r.id AND i.repository = $3 AND i.status = 'blocked' AND NOT EXISTS (
        SELECT FROM sync_items n JOIN sync_runs t ON t.id = n.run_id
        WHERE t.rule_id = r.id AND n.repository = i.repository AND n.tag = i.tag AND n.status <> 'pending' AND n.updated_at > i.updated_at));
-- name: ExpiringRisks :many
SELECT e.* FROM risk_entries e WHERE e.state = 'validated' AND e.expires_on >= sqlc.arg(today)::date
  AND e.expires_on <= sqlc.arg(today)::date + sqlc.arg(days)::integer
  AND NOT EXISTS (SELECT FROM risk_reminders r WHERE r.entry_id = e.id AND r.days <= sqlc.arg(days)::integer)
  AND NOT EXISTS (SELECT FROM risk_entries n WHERE n.renews = e.id AND n.state IN ('pending', 'pending_second'));
-- name: AddReminder :execrows
INSERT INTO risk_reminders (entry_id, days) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: NotificationSettings :one
SELECT * FROM notification_settings WHERE project_id = $1;
-- name: SaveNotificationSettings :exec
INSERT INTO notification_settings (project_id, emails, webhook_id, events) VALUES ($1, $2, $3, $4)
ON CONFLICT (project_id) DO UPDATE SET emails = excluded.emails, webhook_id = excluded.webhook_id, events = excluded.events;
-- name: AddNotification :one
INSERT INTO notifications (project_id, event, body)
SELECT $1, sqlc.arg(event)::text, $2 FROM notification_settings s
WHERE s.project_id = $1 AND sqlc.arg(event)::text = ANY(s.events) AND (cardinality(s.emails) > 0 OR s.webhook_id IS NOT NULL)
RETURNING id;
-- name: Notification :one
SELECT * FROM notifications WHERE id = $1;
-- name: FinishNotification :exec
UPDATE notifications SET sent_at = now(), message = $2 WHERE id = $1;
-- name: FailNotification :exec
UPDATE notifications SET message = $2 WHERE id = $1;
-- name: DeleteOldNotifications :execrows
DELETE FROM notifications WHERE created_at < now() - interval '90 days';
-- name: PreviousItem :one
SELECT i.status, i.blocking FROM sync_items i JOIN sync_runs s ON s.id = i.run_id
WHERE s.rule_id = sqlc.arg(rule_id) AND i.run_id <> sqlc.arg(run_id) AND i.repository = $1 AND i.tag = $2 AND i.status <> 'pending'
ORDER BY i.updated_at DESC LIMIT 1;
