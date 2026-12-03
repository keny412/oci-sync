-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- Off: what passes the gate is pushed without our signature.
ALTER TABLE platform_settings ADD COLUMN sign_images boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE platform_settings DROP COLUMN sign_images;
