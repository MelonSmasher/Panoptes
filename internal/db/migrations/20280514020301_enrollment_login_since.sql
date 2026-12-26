-- +goose Up

SET LOCAL lock_timeout = '3s';

-- Since when a device has the login that it was given last. What it answered before says nothing about that one. NULL: since before
-- anybody noted it.
ALTER TABLE infrastructure_snmp ADD COLUMN login_since timestamptz;
GRANT UPDATE (login_since) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN login_since;
