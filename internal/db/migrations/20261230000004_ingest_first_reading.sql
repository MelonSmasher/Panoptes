-- +goose Up

-- When a polled device's interfaces were read for the first time, and the time before the newest one.
-- Which other devices turn out to be its interfaces depends on both.
ALTER TABLE infrastructure_state ADD COLUMN interfaces_first_at timestamptz, ADD COLUMN interfaces_before timestamptz;
-- baseline_until is from its first readings.
UPDATE infrastructure_state SET interfaces_first_at = least(baseline_until, interfaces_at), interfaces_before = interfaces_at;

-- +goose Down
ALTER TABLE infrastructure_state DROP COLUMN interfaces_before, DROP COLUMN interfaces_first_at;
