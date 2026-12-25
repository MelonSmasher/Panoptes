-- +goose Up

SET LOCAL lock_timeout = '3s';

-- Since when a network's community string is sent by itself to the network gear that's found there. NULL: only after a press for each
-- device. v2c_by_itself was from before that rule, has no effect, and nobody who had set it has agreed to this.
ALTER TABLE management_networks ADD COLUMN v2c_sent_by_itself_since timestamptz;
GRANT UPDATE (v2c_sent_by_itself_since) ON management_networks TO panoptes_app;

ALTER TABLE infrastructure_snmp
    -- It's read over SNMPv2c because of that, and nobody has pressed for it.
    ADD COLUMN sent_by_itself    boolean NOT NULL DEFAULT false,
    -- It isn't settled yet what it is.
    ADD COLUMN first_look        boolean NOT NULL DEFAULT false,
    -- Why Panoptes has stopped by itself since, if it has: it's no network gear. Then it waits for a press.
    ADD COLUMN stopped_by_itself text    NOT NULL DEFAULT '' CHECK (stopped_by_itself IN ('', 'no_gear'));
GRANT UPDATE (sent_by_itself, first_look, stopped_by_itself) ON infrastructure_snmp TO panoptes_app;
CREATE INDEX infrastructure_snmp_by_itself ON infrastructure_snmp (org_id) WHERE sent_by_itself;

-- +goose Down
DROP INDEX infrastructure_snmp_by_itself;
ALTER TABLE infrastructure_snmp DROP COLUMN sent_by_itself, DROP COLUMN first_look, DROP COLUMN stopped_by_itself;
ALTER TABLE management_networks DROP COLUMN v2c_sent_by_itself_since;
