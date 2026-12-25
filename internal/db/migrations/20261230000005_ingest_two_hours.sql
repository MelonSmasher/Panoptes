-- +goose Up

-- It doesn't matter any more when a polled device's interfaces were read the time before.
ALTER TABLE infrastructure_state DROP COLUMN interfaces_before;

-- +goose Down
ALTER TABLE infrastructure_state ADD COLUMN interfaces_before timestamptz;
