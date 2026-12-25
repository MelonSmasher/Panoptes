-- +goose Up

-- What the queries in a row mean: see query.Meaning. 1 is what they meant until bare words also found names. An older version
-- doesn't know these columns, and what it writes gets a 1, which is right.
ALTER TABLE saved_searches ADD COLUMN meaning smallint NOT NULL DEFAULT 1;
ALTER TABLE trend_search_queries ADD COLUMN meaning smallint NOT NULL DEFAULT 1;
ALTER TABLE alert_rules ADD COLUMN checked_meaning smallint NOT NULL DEFAULT 1; -- of checked_query
-- No older version writes these, so whoever does has to say it.
ALTER TABLE tag_rules ADD COLUMN meaning smallint NOT NULL DEFAULT 1;
ALTER TABLE tag_rules ALTER COLUMN meaning DROP DEFAULT;
GRANT UPDATE (meaning) ON saved_searches TO panoptes_app;
GRANT UPDATE (checked_meaning) ON alert_rules TO panoptes_app;

-- +goose Down
ALTER TABLE tag_rules DROP COLUMN meaning;
ALTER TABLE alert_rules DROP COLUMN checked_meaning;
ALTER TABLE trend_search_queries DROP COLUMN meaning;
ALTER TABLE saved_searches DROP COLUMN meaning;
