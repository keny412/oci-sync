-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
CREATE TABLE secrets (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- A test carries the connection settings. Saving a registry copies them from a
-- passed test, so what is saved is exactly what was tested.
CREATE TABLE registry_tests (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    requested_by uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    registry_id  uuid,
    connection   jsonb NOT NULL,
    secret_id    uuid REFERENCES secrets,
    sample_repo  text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'passed', 'failed')),
    steps        jsonb NOT NULL DEFAULT '[]',
    hosts        text[] NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    used_at      timestamptz
);

CREATE TABLE registries (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    alias               text NOT NULL UNIQUE CHECK (alias ~ '^[a-z0-9]+([._-][a-z0-9]+)*$' AND length(alias) <= 63),
    name                text NOT NULL UNIQUE,
    type                text NOT NULL CHECK (type IN ('oci', 'helm')),
    url                 text NOT NULL UNIQUE,
    connection          jsonb NOT NULL,
    secret_id           uuid REFERENCES secrets,
    rate_limit_per_hour integer NOT NULL DEFAULT 0 CHECK (rate_limit_per_hour >= 0),
    max_parallel_pulls  integer NOT NULL DEFAULT 3 CHECK (max_parallel_pulls BETWEEN 1 AND 50),
    enabled             boolean NOT NULL DEFAULT true,
    tested_at           timestamptz NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE registry_hosts (
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    host        text NOT NULL,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (registry_id, host)
);

-- Absent means not allowed, so a new registry is off for every project.
CREATE TABLE project_registries (
    project_id  uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    PRIMARY KEY (project_id, registry_id)
);

CREATE TABLE tag_cache (
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    repository  text NOT NULL,
    tags        text[] NOT NULL DEFAULT '{}',
    fetched_at  timestamptz,
    status      text NOT NULL CHECK (status IN ('ok', 'not_found', 'denied', 'error')),
    message     text NOT NULL DEFAULT '',
    checked_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (registry_id, repository)
);

CREATE TABLE pull_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    at          timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX pull_log_window ON pull_log (registry_id, at);

CREATE TABLE pull_slots (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    expires_at  timestamptz NOT NULL
);
CREATE INDEX pull_slots_registry ON pull_slots (registry_id);

-- +goose Down
DROP TABLE pull_slots, pull_log, tag_cache, project_registries, registry_hosts,
    registries, registry_tests, secrets;
