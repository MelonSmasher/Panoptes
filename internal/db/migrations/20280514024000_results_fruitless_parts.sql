-- How often in a row nothing came of trying a part of a device's ports, so that a device whose part is cut off again and again goes on with its
-- other parts.

-- +goose Up
SET LOCAL lock_timeout = '3s';
ALTER TABLE block_coverage
    ADD COLUMN fruitless smallint NOT NULL DEFAULT 0,
    ADD COLUMN fruitless_at timestamptz;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE block_coverage DROP COLUMN fruitless_at, DROP COLUMN fruitless;
