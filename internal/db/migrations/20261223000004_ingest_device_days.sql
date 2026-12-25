-- +goose Up

-- The days, in UTC, on which each device was seen, also if the evidence arrived late. devices only
-- knows the last time. Ingest writes a row whenever a device is seen on another day than before, so
-- it's one for each device and day, and deletes it after inventory.EvidenceKept. internal/trends counts by
-- them. What a device was seen on before it was merged stays under its old ID: see device_aliases.
CREATE TABLE device_days (
    org_id    text NOT NULL REFERENCES organizations,
    day       date NOT NULL,
    device_id text NOT NULL,
    PRIMARY KEY (org_id, day, device_id)
);

-- The day of a device's last evidence always has a row, because ingest doesn't write it again.
INSERT INTO device_days (org_id, day, device_id)
SELECT org_id, (last_seen AT TIME ZONE 'UTC')::date, device_id FROM devices;

-- Right after midnight, nothing says any more who was there the day before. Those who are here now
-- probably were: that's what trends went by until now.
INSERT INTO device_days (org_id, day, device_id)
SELECT org_id, (now() AT TIME ZONE 'UTC')::date - 1, device_id FROM devices
WHERE (now() AT TIME ZONE 'UTC')::time < '02:00' AND (last_seen AT TIME ZONE 'UTC')::date >= (now() AT TIME ZONE 'UTC')::date
    AND (first_seen AT TIME ZONE 'UTC')::date < (now() AT TIME ZONE 'UTC')::date
ON CONFLICT DO NOTHING;

GRANT SELECT, INSERT, DELETE ON device_days TO panoptes_app;

-- +goose Down
DROP TABLE device_days;
