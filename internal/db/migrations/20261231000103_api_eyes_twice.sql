-- +goose Up

-- When the eye's program started, going by its newest heartbeat, and when the one before that did. A
-- program never goes back to an earlier start. So if they take turns, there are two, with the same keys.
-- That has been so since twice_since, was last seen at twice_at, and people were told at twice_told_at.
ALTER TABLE eye_heartbeats ADD COLUMN started_at timestamptz, ADD COLUMN started_before timestamptz,
    ADD COLUMN twice_since timestamptz, ADD COLUMN twice_at timestamptz, ADD COLUMN twice_told_at timestamptz;

-- +goose Down
ALTER TABLE eye_heartbeats DROP COLUMN started_at, DROP COLUMN started_before, DROP COLUMN twice_since, DROP COLUMN twice_at, DROP COLUMN twice_told_at;
