-- +goose Up

-- How many rows device_days had for the day and the seven before it when the day was counted. If there
-- are others by now, an eye that had been offline has told of them, and the day is counted again.
-- NULL: it was counted before there was device_days, and stays as it is.
ALTER TABLE trend_days ADD COLUMN seen_rows bigint;

-- Why a tracked search can't be counted, in words for people to read. '': it can.
ALTER TABLE trend_searches ADD COLUMN problem text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE trend_searches DROP COLUMN problem;
ALTER TABLE trend_days DROP COLUMN seen_rows;
