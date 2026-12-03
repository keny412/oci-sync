-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- What the builder connects to: as it was configured, and as it was seen. The
-- API cannot know, because only the builder has that configuration.
CREATE TABLE builder_endpoints (
    purpose    text NOT NULL CHECK (purpose IN ('proxy', 'feed', 'maven', 'signing', 'internal')),
    name       text NOT NULL,
    host       text NOT NULL, -- host, or host:port
    proxied    boolean NOT NULL,
    seen       boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (purpose, name, host)
);

-- +goose Down
DROP TABLE builder_endpoints;
