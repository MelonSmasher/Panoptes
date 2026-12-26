-- +goose Up
-- When the last gap in any sign-in server's log ended. The rows in signin_gaps go after a while, and with their server. But a device can
-- have its last sign-in from long ago, and it mustn't become personal because nobody remembers any more that something is missing.
ALTER TABLE whose_runs ADD COLUMN gap_until timestamptz;

-- +goose Down
ALTER TABLE whose_runs DROP COLUMN gap_until;
