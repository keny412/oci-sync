-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- One row, so the platform window always exists.
CREATE TABLE platform_settings (
    id           boolean PRIMARY KEY DEFAULT true CHECK (id),
    window_start integer NOT NULL DEFAULT 0 CHECK (window_start BETWEEN 0 AND 1439),
    window_end   integer NOT NULL DEFAULT 359 CHECK (window_end BETWEEN 0 AND 1439)
);
INSERT INTO platform_settings DEFAULT VALUES;

ALTER TABLE projects
    ADD COLUMN owners_only_rules boolean NOT NULL DEFAULT false,
    ADD COLUMN window_start integer CHECK (window_start BETWEEN 0 AND 1439),
    ADD COLUMN window_end integer CHECK (window_end BETWEEN 0 AND 1439),
    ADD CHECK ((window_start IS NULL) = (window_end IS NULL));

CREATE TABLE rules (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id       uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    -- RESTRICT is what blocks deleting a registry that rules use.
    registry_id      uuid NOT NULL REFERENCES registries ON DELETE RESTRICT,
    repository       text NOT NULL,
    repository_regex boolean NOT NULL DEFAULT false,
    filter           jsonb NOT NULL,
    cron             text NOT NULL,
    enabled          boolean NOT NULL DEFAULT true,
    version          integer NOT NULL DEFAULT 1,
    next_run_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (enabled = (next_run_at IS NOT NULL))
);
CREATE INDEX rules_project ON rules (project_id);
CREATE INDEX rules_registry ON rules (registry_id);
CREATE INDEX rules_due ON rules (next_run_at) WHERE enabled;

CREATE TABLE rule_versions (
    rule_id       uuid NOT NULL REFERENCES rules ON DELETE CASCADE,
    version       integer NOT NULL,
    spec          jsonb NOT NULL,
    author        text NOT NULL,
    restored_from integer,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, version)
);

-- 'resolved' means tags were selected and pinned to digests. The pull, scan and
-- push stages continue from sync_items.
CREATE TABLE sync_runs (
    id           uuid PRIMARY KEY,
    rule_id      uuid NOT NULL REFERENCES rules ON DELETE CASCADE,
    rule_version integer NOT NULL,
    trigger      text NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    requested_by text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'resolved', 'failed')),
    message      text NOT NULL DEFAULT '',
    tags_seen    integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz
);
CREATE INDEX sync_runs_rule ON sync_runs (rule_id, created_at DESC);
CREATE INDEX sync_runs_open ON sync_runs (status) WHERE status IN ('queued', 'running');

CREATE TABLE sync_items (
    run_id     uuid NOT NULL REFERENCES sync_runs ON DELETE CASCADE,
    repository text NOT NULL,
    tag        text NOT NULL,
    digest     text NOT NULL,
    PRIMARY KEY (run_id, repository, tag)
);

-- Creation time never changes for a digest, so it is fetched once.
CREATE TABLE image_created (
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    repository  text NOT NULL,
    digest      text NOT NULL,
    created     timestamptz NOT NULL,
    PRIMARY KEY (registry_id, repository, digest)
);

-- +goose Down
DROP TABLE image_created, sync_items, sync_runs, rule_versions, rules, platform_settings;
ALTER TABLE projects DROP COLUMN owners_only_rules, DROP COLUMN window_start, DROP COLUMN window_end;
