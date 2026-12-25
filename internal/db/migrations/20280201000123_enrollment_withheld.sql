-- +goose Up

-- Why an eye isn't given the login of a device that it's to read, by the newest config: one of the reasons in
-- internal/enroll/mayuse. Empty: it's given.
ALTER TABLE infrastructure_snmp ADD COLUMN withheld text NOT NULL DEFAULT '', ADD COLUMN withheld_since timestamptz;
GRANT UPDATE (withheld, withheld_since) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN withheld, DROP COLUMN withheld_since;
