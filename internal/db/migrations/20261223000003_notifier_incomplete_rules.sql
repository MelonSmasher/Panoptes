-- +goose Up

-- How many of the devices that a rule's search found the last time have more services than the index
-- holds. The rule may miss some of those.
ALTER TABLE alert_rules ADD COLUMN incomplete integer NOT NULL DEFAULT 0 CHECK (incomplete >= 0);
GRANT UPDATE (incomplete) ON alert_rules TO panoptes_app;

-- +goose Down
ALTER TABLE alert_rules DROP COLUMN incomplete;
