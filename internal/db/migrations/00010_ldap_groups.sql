-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- The directory groups a user was in when the directory was last asked:
-- at sign-in, when given a role, and at the hourly re-check.
ALTER TABLE users ADD COLUMN group_dns text[] NOT NULL DEFAULT '{}';

-- A group that was given access. The DN is what membership is matched on;
-- the name is what people typed and see.
CREATE TABLE directory_groups (
    id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dn   text NOT NULL UNIQUE CHECK (dn = lower(dn) AND dn <> ''),
    name text NOT NULL CHECK (name <> '')
);

CREATE TABLE platform_group_roles (
    group_id uuid NOT NULL REFERENCES directory_groups ON DELETE CASCADE,
    role     text NOT NULL CHECK (role IN ('platform_admin', 'auditor')),
    PRIMARY KEY (group_id, role)
);

CREATE TABLE project_group_members (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    group_id   uuid NOT NULL REFERENCES directory_groups ON DELETE CASCADE,
    role       text NOT NULL CHECK (role IN ('owner', 'developer', 'read_only')),
    PRIMARY KEY (project_id, group_id)
);

-- +goose Down
DROP TABLE project_group_members;
DROP TABLE platform_group_roles;
DROP TABLE directory_groups;
ALTER TABLE users DROP COLUMN group_dns;
