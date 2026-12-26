-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Since when a rule doesn't work, when it was last seen not to, and whether people have been told. NULL: it does, or nobody has
-- tried it since.
ALTER TABLE alert_rules
    ADD COLUMN failing_since timestamptz,
    ADD COLUMN failing_seen timestamptz,
    ADD COLUMN failing_told boolean NOT NULL DEFAULT false;
GRANT UPDATE (failing_since, failing_seen, failing_told) ON alert_rules TO panoptes_app;

-- +goose Down
ALTER TABLE alert_rules DROP COLUMN failing_since, DROP COLUMN failing_seen, DROP COLUMN failing_told;
