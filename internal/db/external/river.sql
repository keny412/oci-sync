-- SPDX-License-Identifier: Apache-2.0

-- Only for sqlc: the part of River's schema that our queries read. River's own
-- migrator creates the real table.
CREATE TABLE river_job (kind text NOT NULL, args jsonb NOT NULL, state text NOT NULL);
