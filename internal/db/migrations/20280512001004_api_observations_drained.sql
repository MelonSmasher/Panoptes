-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Only an empty broker or a committed acknowledgement floor can establish
-- when every earlier observation was processed.
ALTER TABLE single_caught_up ADD COLUMN drained_at timestamptz;

-- +goose Down
ALTER TABLE single_caught_up DROP COLUMN drained_at;
