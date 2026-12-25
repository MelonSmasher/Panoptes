-- A worker only connects to some IPv6 addresses if they're on its own network. When one said last that
-- they aren't, so that people can be told why there's no scan.

-- +goose Up
ALTER TABLE enrichment_schedule ADD COLUMN too_far_at timestamptz;

-- +goose Down
ALTER TABLE enrichment_schedule DROP COLUMN too_far_at;
