-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- Both loosen the gate, so both are off.
ALTER TABLE platform_settings
    ADD COLUMN ignore_copied_scores boolean NOT NULL DEFAULT false,
    ADD COLUMN unrated_medium boolean NOT NULL DEFAULT false;

CREATE TABLE feed_files (
    feed    text NOT NULL REFERENCES vuln_feeds,
    name    text NOT NULL,
    etag    text NOT NULL,
    version text NOT NULL,
    PRIMARY KEY (feed, name)
);

-- +goose Down
DROP TABLE feed_files;
ALTER TABLE platform_settings DROP COLUMN ignore_copied_scores, DROP COLUMN unrated_medium;
