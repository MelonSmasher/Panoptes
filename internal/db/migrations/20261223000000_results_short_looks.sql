-- +goose Up
-- How many looks in a row didn't get to every port. After the first, there's another one soon. After
-- that, it's no use: the device is looked at as often as someone chose.
ALTER TABLE enrichment_schedule ADD COLUMN short_looks integer NOT NULL DEFAULT 0 CHECK (short_looks >= 0);

-- +goose Down
ALTER TABLE enrichment_schedule DROP COLUMN short_looks;
