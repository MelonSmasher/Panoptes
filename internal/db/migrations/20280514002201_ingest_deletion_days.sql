-- +goose Up

-- What people have goes by the year: a cabin, a school, the yearly accounts. So devices stay for more than two years, and those that make up
-- their MAC address for more than one, with some weeks to be late. Whoever has chosen other days keeps them, and so does whoever has it
-- turned on already.
ALTER TABLE deletion_settings ALTER COLUMN kept_days SET DEFAULT 800, ALTER COLUMN randomized_days SET DEFAULT 450;
UPDATE deletion_settings SET kept_days = 800, randomized_days = 450 WHERE kept_days = 730 AND randomized_days = 180 AND NOT by_age;

-- +goose Down
ALTER TABLE deletion_settings ALTER COLUMN kept_days SET DEFAULT 730, ALTER COLUMN randomized_days SET DEFAULT 180;
