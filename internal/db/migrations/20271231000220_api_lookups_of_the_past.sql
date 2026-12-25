-- A lookup can be about who had an address at some time.

-- +goose Up

-- NULL: it was about who has it now.
ALTER TABLE lookup_log ADD COLUMN about_time timestamptz;

-- +goose Down
ALTER TABLE lookup_log DROP COLUMN about_time;
