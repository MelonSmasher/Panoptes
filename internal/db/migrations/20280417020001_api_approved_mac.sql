-- Store approved MAC addresses (up to 8, for stacks and failover pairs) on each SNMPv2c device so
-- an eye compares against approved hardware before sending a community string. DDL only; backfill
-- runs in the next migration so ALTER TABLE never holds a lock across a history scan.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE infrastructure_snmp
    ADD COLUMN approved_macs macaddr[] NOT NULL DEFAULT '{}' CHECK (cardinality(approved_macs) <= 8),
    ADD COLUMN told_macs macaddr[] NOT NULL DEFAULT '{}';
GRANT UPDATE (approved_macs, told_macs) ON infrastructure_snmp TO panoptes_app;

-- +goose Down
SET LOCAL lock_timeout = '3s';

ALTER TABLE infrastructure_snmp
    DROP COLUMN told_macs,
    DROP COLUMN approved_macs;
