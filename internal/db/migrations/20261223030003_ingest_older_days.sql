-- +goose Up

-- The days on which each device was seen, once they're too old for device_days: up to
-- inventory.DaysKept ago. That's one row for each device instead of one for each day, because nobody
-- counts by these any more. Ingest moves them once a day. As there, what a device was seen on before
-- it was merged stays under its old ID.
CREATE TABLE device_older_days (
    org_id    text   NOT NULL REFERENCES organizations,
    device_id text   NOT NULL,
    days      date[] NOT NULL CHECK (cardinality(days) > 0), -- the oldest first
    PRIMARY KEY (org_id, device_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_older_days TO panoptes_app;

-- Since when all of those days are written down. Of the days before that, only some are.
ALTER TABLE organizations ADD COLUMN days_known_since date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')::date;

-- +goose Down
ALTER TABLE organizations DROP COLUMN days_known_since;
DROP TABLE device_older_days;
