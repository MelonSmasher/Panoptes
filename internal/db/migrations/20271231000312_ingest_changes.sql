-- What an eye sends can change far more than it is long, so its allowance pays for changes too.

-- +goose Up
-- How many changes to who has which address, and to names, were put down to it in that hour.
ALTER TABLE eye_usage ADD COLUMN changes bigint NOT NULL DEFAULT 0 CHECK (changes >= 0);

-- +goose Down
ALTER TABLE eye_usage DROP COLUMN changes;
