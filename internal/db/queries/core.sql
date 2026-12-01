-- name: UserByUsername :one
SELECT * FROM users WHERE username = $1;
-- name: UserByID :one
SELECT * FROM users WHERE id = $1;
-- name: UpsertLDAPUser :one
INSERT INTO users (username, source, display_name, email, directory_checked_at)
VALUES ($1, 'ldap', $2, $3, now())
ON CONFLICT (username) DO UPDATE SET display_name = excluded.display_name,
    email = excluded.email, directory_checked_at = now(), disabled = false
WHERE users.source = 'ldap'
RETURNING *;
-- name: UpsertBreakGlass :one
INSERT INTO users (username, source, display_name, password_hash)
VALUES ($1, 'local', 'Break-glass administrator', $2)
ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash, disabled = false
WHERE users.source = 'local'
RETURNING *;
-- name: DisableUser :exec
UPDATE users SET disabled = true, directory_checked_at = now() WHERE id = $1;
-- name: DeleteUserSessions :exec
DELETE FROM sessions WHERE user_id = $1;

-- name: CreateSession :exec
INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3);
-- name: TouchSession :one
UPDATE sessions SET last_seen_at = now()
WHERE token_hash = $1 AND expires_at > now() AND last_seen_at > sqlc.arg(idle_cutoff)::timestamptz
RETURNING user_id;
-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = $1;
-- name: DeleteExpiredSessions :exec
DELETE FROM sessions WHERE expires_at < now();

-- name: CreateToken :one
INSERT INTO api_tokens (user_id, name, token_hash, expires_at) VALUES ($1, $2, $3, $4) RETURNING *;
-- name: UseToken :one
UPDATE api_tokens SET last_used_at = now()
WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()
RETURNING user_id;
-- name: ListTokens :many
SELECT * FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC;
-- name: RevokeToken :one
UPDATE api_tokens SET revoked_at = now()
WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING *;

-- name: RecordLoginFailure :exec
INSERT INTO login_failures (username, remote_ip) VALUES ($1, $2);
-- name: CountLoginFailures :one
SELECT count(*) FILTER (WHERE remote_ip = $2) AS from_ip, count(*) AS total
FROM login_failures WHERE username = $1 AND at > now() - interval '15 minutes';
-- name: ClearLoginFailures :exec
DELETE FROM login_failures
WHERE (username = $1 AND remote_ip = $2) OR at < now() - interval '1 day';

-- name: PlatformRolesOf :many
SELECT role FROM platform_roles WHERE user_id = $1;
-- name: MembershipsOf :many
SELECT m.project_id, m.role, p.owners_only_rules
FROM project_members m JOIN projects p ON p.id = m.project_id WHERE m.user_id = $1;
-- name: RiskManagedBy :many
SELECT project_id FROM risk_manager_assignments WHERE user_id = $1;
-- name: ListPlatformRoles :many
SELECT u.id AS user_id, u.username, u.display_name, r.role
FROM platform_roles r JOIN users u ON u.id = r.user_id ORDER BY r.role, u.username;
-- name: GrantPlatformRole :execrows
INSERT INTO platform_roles (user_id, role) VALUES ($1, $2) ON CONFLICT DO NOTHING;
-- name: RevokePlatformRole :execrows
DELETE FROM platform_roles WHERE user_id = $1 AND role = $2;
-- name: ListRiskManagers :many
SELECT a.project_id, p.slug, u.id AS user_id, u.username, u.display_name
FROM risk_manager_assignments a JOIN users u ON u.id = a.user_id JOIN projects p ON p.id = a.project_id
ORDER BY p.slug, u.username;
-- name: AssignRiskManager :execrows
INSERT INTO risk_manager_assignments (project_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING;
-- name: UnassignRiskManager :execrows
DELETE FROM risk_manager_assignments WHERE project_id = $1 AND user_id = $2;

-- name: CreateProject :one
INSERT INTO projects (slug, display_name, description) VALUES ($1, $2, $3) RETURNING *;
-- name: ProjectByID :one
SELECT * FROM projects WHERE id = $1;
-- name: LockProject :one
SELECT * FROM projects WHERE id = $1 FOR UPDATE;
-- name: ListAllProjects :many
SELECT * FROM projects ORDER BY slug;
-- name: ListProjectsByIDs :many
SELECT * FROM projects WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY slug;
-- name: UpdateProject :one
UPDATE projects SET display_name = $2, description = $3, owners_only_rules = $4, window_start = $5, window_end = $6
WHERE id = $1 RETURNING *;
-- name: SetProjectArchived :one
UPDATE projects SET archived_at = CASE WHEN sqlc.arg(archived)::boolean THEN coalesce(archived_at, now()) END
WHERE id = $1 RETURNING *;

-- name: ListMembers :many
SELECT m.role, u.id AS user_id, u.username, u.display_name
FROM project_members m JOIN users u ON u.id = m.user_id WHERE m.project_id = $1 ORDER BY u.username;
-- name: MemberRole :one
SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2;
-- name: PutMember :exec
INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, $3)
ON CONFLICT (project_id, user_id) DO UPDATE SET role = excluded.role;
-- name: RemoveMember :exec
DELETE FROM project_members WHERE project_id = $1 AND user_id = $2;
-- name: CountOwners :one
SELECT count(*) FROM project_members WHERE project_id = $1 AND role = 'owner';

-- name: InsertAudit :exec
INSERT INTO audit_log (actor_id, actor, auth_method, remote_ip, request_id, scope,
    project_id, action, target, before_state, after_state)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);
-- name: ListAudit :many
SELECT * FROM audit_log
WHERE (sqlc.narg(before_id)::bigint IS NULL OR id < sqlc.narg(before_id))
  AND (sqlc.narg(project)::uuid IS NULL OR project_id = sqlc.narg(project))
  AND (sqlc.narg(actor)::text IS NULL OR actor = sqlc.narg(actor))
  AND (sqlc.narg(action)::text IS NULL OR action = sqlc.narg(action))
  AND (sqlc.narg(since)::timestamptz IS NULL OR at >= sqlc.narg(since))
  AND (sqlc.narg(until)::timestamptz IS NULL OR at < sqlc.narg(until))
  AND (sqlc.narg(search)::text IS NULL
       OR strpos(lower(target || ' ' || action || ' ' || actor), lower(sqlc.narg(search))) > 0)
ORDER BY id DESC LIMIT sqlc.arg(max_rows);
