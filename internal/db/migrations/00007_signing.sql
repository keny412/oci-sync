-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- pushed: in the internal registry. untrusted: a required upstream signature is
-- missing or wrong. 'passed' and 'unsupported' remain for older runs.
ALTER TABLE sync_items DROP CONSTRAINT sync_items_status_check,
    ADD CONSTRAINT sync_items_status_check CHECK (status IN ('pending', 'passed', 'pushed', 'blocked', 'incomplete', 'untrusted', 'failed', 'unsupported'));

ALTER TABLE scans ADD COLUMN misconfigs jsonb NOT NULL DEFAULT '[]';

-- Optional: charts are checked with the checks built into the scanner without it.
INSERT INTO vuln_feeds (name, max_age_hours) VALUES ('trivy-checks', 8760);

CREATE TABLE signing_keys (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL UNIQUE,
    source       text NOT NULL CHECK (source IN ('vault', 'pkcs11', 'awskms', 'azurekv')),
    ref          text NOT NULL,
    chain        text NOT NULL,
    thumbprint   text NOT NULL UNIQUE,
    not_before   timestamptz NOT NULL,
    not_after    timestamptz NOT NULL,
    state        text NOT NULL CHECK (state IN ('staged', 'active', 'verify_only')),
    tested_at    timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz,
    warned_at    timestamptz
);
CREATE UNIQUE INDEX signing_keys_active ON signing_keys (state) WHERE state = 'active';

CREATE TABLE signing_tests (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    requested_by uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    source       text NOT NULL,
    ref          text NOT NULL,
    chain        text NOT NULL,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'passed', 'failed')),
    message      text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    used_at      timestamptz
);

CREATE TABLE trust_policies (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE,
    spec       jsonb NOT NULL,
    enabled    boolean NOT NULL DEFAULT true,
    tested_at  timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE trust_tests (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    requested_by uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    policy_id    uuid,
    spec         jsonb NOT NULL,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'passed', 'failed')),
    message      text NOT NULL DEFAULT '',
    samples      jsonb NOT NULL DEFAULT '[]',
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    used_at      timestamptz
);

-- What is in the internal registry, by our own account. missing_at is set when
-- it is found to be gone, or its tag to have been moved by someone else.
CREATE TABLE pushed_tags (
    project_id  uuid NOT NULL REFERENCES projects,
    destination text NOT NULL, -- repository path
    tag         text NOT NULL,
    digest      text NOT NULL,
    media_type  text NOT NULL,
    size        bigint NOT NULL,
    registry_id uuid NOT NULL,
    repository  text NOT NULL,
    source_tag  text NOT NULL,
    source      text NOT NULL, -- the upstream digest; differs for repackaged charts
    trust       text NOT NULL, -- which trust policies it was checked against
    repackaged  boolean NOT NULL DEFAULT false,
    pushed_at   timestamptz NOT NULL DEFAULT now(),
    missing_at  timestamptz,
    PRIMARY KEY (destination, tag)
);
CREATE INDEX pushed_tags_project ON pushed_tags (project_id);

CREATE TABLE signatures (
    destination text NOT NULL,
    digest      text NOT NULL,
    key_id      uuid NOT NULL REFERENCES signing_keys ON DELETE CASCADE,
    media_type  text NOT NULL,
    size        bigint NOT NULL,
    signature   text NOT NULL, -- digest of the signature manifest
    signed_at   timestamptz NOT NULL DEFAULT now(),
    missing_at  timestamptz,
    PRIMARY KEY (destination, digest, key_id)
);
CREATE INDEX signatures_key ON signatures (key_id) WHERE missing_at IS NULL;

-- Append-only, and free of foreign keys to what may be deleted.
CREATE TABLE push_history (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  uuid NOT NULL REFERENCES projects,
    registry_id uuid NOT NULL,
    registry    text NOT NULL,
    repository  text NOT NULL,
    tag         text NOT NULL,
    source      text NOT NULL,
    result      text NOT NULL CHECK (result IN ('pushed', 'not_pushed')),
    reason      text NOT NULL DEFAULT '',
    destination text NOT NULL DEFAULT '',
    digest      text NOT NULL DEFAULT '',
    key_name    text NOT NULL DEFAULT '',
    signature   text NOT NULL DEFAULT '',
    upstream    text NOT NULL DEFAULT '',
    repackaged  boolean NOT NULL DEFAULT false,
    run_id      uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX push_history_project ON push_history (project_id, id DESC);
CREATE INDEX push_history_tag ON push_history (project_id, registry_id, repository, tag, id DESC);
CREATE TRIGGER push_history_no_change BEFORE UPDATE OR DELETE ON push_history
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- +goose Down
DROP TABLE push_history, signatures, pushed_tags, trust_tests, trust_policies, signing_tests, signing_keys;
DELETE FROM feed_files WHERE feed = 'trivy-checks';
DELETE FROM vuln_feeds WHERE name = 'trivy-checks';
ALTER TABLE scans DROP COLUMN misconfigs;
UPDATE sync_items SET status = 'passed' WHERE status = 'pushed';
UPDATE sync_items SET status = 'failed' WHERE status = 'untrusted';
ALTER TABLE sync_items DROP CONSTRAINT sync_items_status_check,
    ADD CONSTRAINT sync_items_status_check CHECK (status IN ('pending', 'passed', 'blocked', 'incomplete', 'failed', 'unsupported'));
