-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
CREATE TABLE users (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username             text NOT NULL UNIQUE CHECK (username = lower(username) AND username <> ''),
    source               text NOT NULL CHECK (source IN ('ldap', 'local')),
    display_name         text NOT NULL DEFAULT '',
    email                text NOT NULL DEFAULT '',
    password_hash        text,
    disabled             boolean NOT NULL DEFAULT false,
    directory_checked_at timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    CHECK ((source = 'local') = (password_hash IS NOT NULL))
);
-- There is exactly one local account: break-glass.
CREATE UNIQUE INDEX users_single_local ON users (source) WHERE source = 'local';

CREATE TABLE sessions (
    token_hash   bytea PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    name         text NOT NULL CHECK (name <> ''),
    token_hash   bytea NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at   timestamptz
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);

CREATE TABLE login_failures (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username  text NOT NULL,
    remote_ip text NOT NULL,
    at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_failures_lookup ON login_failures (username, at);

CREATE TABLE platform_roles (
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('platform_admin', 'auditor')),
    PRIMARY KEY (user_id, role)
);

CREATE TABLE projects (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug         text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+([._-][a-z0-9]+)*$' AND length(slug) BETWEEN 2 AND 63),
    display_name text NOT NULL,
    description  text NOT NULL DEFAULT '',
    archived_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE project_members (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    role       text NOT NULL CHECK (role IN ('owner', 'developer', 'read_only')),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_members_user ON project_members (user_id);

CREATE TABLE risk_manager_assignments (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX risk_manager_user ON risk_manager_assignments (user_id);

-- No foreign keys: audit rows outlive what they describe.
CREATE TABLE audit_log (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at           timestamptz NOT NULL DEFAULT now(),
    actor_id     uuid,
    actor        text NOT NULL,
    auth_method  text NOT NULL,
    remote_ip    text NOT NULL,
    request_id   text NOT NULL,
    scope        text NOT NULL CHECK (scope IN ('platform', 'project')),
    project_id   uuid,
    action       text NOT NULL,
    target       text NOT NULL,
    before_state jsonb,
    after_state  jsonb,
    CHECK ((scope = 'project') = (project_id IS NOT NULL))
);
CREATE INDEX audit_log_project ON audit_log (project_id, id DESC);

-- +goose StatementBegin
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- +goose Down
DROP TABLE audit_log, risk_manager_assignments, project_members, projects,
    platform_roles, login_failures, api_tokens, sessions, users;
DROP FUNCTION audit_log_immutable();
