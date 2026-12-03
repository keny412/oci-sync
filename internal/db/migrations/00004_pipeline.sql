-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
ALTER TABLE platform_settings
    ADD COLUMN cache_quota_gb integer NOT NULL DEFAULT 500 CHECK (cache_quota_gb BETWEEN 1 AND 1000000),
    ADD COLUMN cache_retention_days integer NOT NULL DEFAULT 7 CHECK (cache_retention_days BETWEEN 1 AND 365);

ALTER TABLE sync_runs DROP CONSTRAINT sync_runs_status_check,
    ADD CHECK (status IN ('queued', 'running', 'resolved', 'processing', 'done', 'failed'));
DROP INDEX sync_runs_open;
CREATE INDEX sync_runs_open ON sync_runs (status) WHERE status IN ('queued', 'running', 'processing');

-- passed: ready to sign and push. blocked: findings need acceptance. incomplete:
-- the scan could not prove it saw everything. unsupported: charts, until phase 6.
ALTER TABLE sync_items
    ADD COLUMN status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'passed', 'blocked', 'incomplete', 'failed', 'unsupported')),
    ADD COLUMN message text NOT NULL DEFAULT '',
    ADD COLUMN blocking integer NOT NULL DEFAULT 0,
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

-- One platform image. Its inventory lets it be rescanned without a pull, and is
-- shared by every project that uses it.
CREATE TABLE images (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    repository  text NOT NULL,
    digest      text NOT NULL,
    platform    text NOT NULL,
    size        bigint NOT NULL,
    inventory   bytea,           -- gzip JSON; null until analyzed completely
    unscannable jsonb NOT NULL DEFAULT '[]',
    analyzed_at timestamptz,
    scan_id     uuid,
    used_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (registry_id, repository, digest)
);

CREATE TABLE sboms (
    image_id uuid NOT NULL REFERENCES images ON DELETE CASCADE,
    format   text NOT NULL CHECK (format IN ('spdx', 'cyclonedx')),
    data     bytea NOT NULL, -- gzip
    PRIMARY KEY (image_id, format)
);

CREATE TABLE scans (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    image_id   uuid NOT NULL REFERENCES images ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    feeds      jsonb NOT NULL,
    reasons    text[] NOT NULL, -- empty means complete
    findings   jsonb NOT NULL,
    counts     jsonb NOT NULL
);
CREATE INDEX scans_image ON scans (image_id, created_at DESC);

CREATE TABLE sync_item_images (
    run_id     uuid NOT NULL,
    repository text NOT NULL,
    tag        text NOT NULL,
    image_id   uuid NOT NULL REFERENCES images ON DELETE CASCADE,
    PRIMARY KEY (run_id, repository, tag, image_id),
    FOREIGN KEY (run_id, repository, tag) REFERENCES sync_items ON DELETE CASCADE
);
CREATE INDEX sync_item_images_image ON sync_item_images (image_id);

-- Manifests never change for a digest, and fetching one counts as a pull.
CREATE TABLE image_manifests (
    registry_id uuid NOT NULL REFERENCES registries ON DELETE CASCADE,
    repository  text NOT NULL,
    digest      text NOT NULL,
    media_type  text NOT NULL,
    raw         bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (registry_id, repository, digest)
);

CREATE TABLE cache_images (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    registry_id uuid NOT NULL,
    repository  text NOT NULL,
    digest      text NOT NULL,
    pulled_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    complete    boolean NOT NULL DEFAULT false,
    in_use      integer NOT NULL DEFAULT 1,
    UNIQUE (registry_id, repository, digest)
);
CREATE TABLE cache_blobs (
    digest text PRIMARY KEY,
    size   bigint NOT NULL
);
CREATE TABLE cache_image_blobs (
    image_id uuid NOT NULL REFERENCES cache_images ON DELETE CASCADE,
    digest   text NOT NULL REFERENCES cache_blobs,
    PRIMARY KEY (image_id, digest)
);
CREATE INDEX cache_image_blobs_digest ON cache_image_blobs (digest);
CREATE TABLE cache_stats (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    hits        bigint NOT NULL DEFAULT 0,
    misses      bigint NOT NULL DEFAULT 0,
    bytes_saved bigint NOT NULL DEFAULT 0
);
INSERT INTO cache_stats DEFAULT VALUES;

-- updated_at is when the data was made, fetched_at when we got it.
CREATE TABLE vuln_feeds (
    name          text PRIMARY KEY,
    enabled       boolean NOT NULL DEFAULT true,
    max_age_hours integer NOT NULL CHECK (max_age_hours BETWEEN 1 AND 8760),
    digest        text NOT NULL DEFAULT '',
    updated_at    timestamptz,
    fetched_at    timestamptz,
    records       bigint NOT NULL DEFAULT 0,
    checked_at    timestamptz,
    message       text NOT NULL DEFAULT ''
);
INSERT INTO vuln_feeds (name, max_age_hours) VALUES
    ('trivy-db', 48), ('trivy-java-db', 240), ('osv', 48), ('nvd', 168), ('kev', 168), ('epss', 168);

CREATE TABLE cve_enrichment (
    cve  text PRIMARY KEY,
    cvss real,
    cwe  text[] NOT NULL DEFAULT '{}',
    kev  boolean NOT NULL DEFAULT false,
    epss real
);

-- +goose Down
DROP TABLE image_manifests, cve_enrichment, vuln_feeds, cache_stats, cache_image_blobs, cache_blobs, cache_images,
    sync_item_images, scans, sboms, images;
ALTER TABLE sync_items DROP COLUMN status, DROP COLUMN message, DROP COLUMN blocking, DROP COLUMN updated_at;
DROP INDEX sync_runs_open;
UPDATE sync_runs SET status = 'failed' WHERE status IN ('processing', 'done');
ALTER TABLE sync_runs DROP CONSTRAINT sync_runs_status_check,
    ADD CONSTRAINT sync_runs_status_check CHECK (status IN ('queued', 'running', 'resolved', 'failed'));
CREATE INDEX sync_runs_open ON sync_runs (status) WHERE status IN ('queued', 'running');
ALTER TABLE platform_settings DROP COLUMN cache_quota_gb, DROP COLUMN cache_retention_days;
