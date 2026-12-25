-- +goose Up

-- Whether people have been told that nobody reads the device, because its login is kept back.
ALTER TABLE infrastructure_snmp ADD COLUMN withheld_told boolean NOT NULL DEFAULT false;
GRANT UPDATE (withheld_told) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN withheld_told;
