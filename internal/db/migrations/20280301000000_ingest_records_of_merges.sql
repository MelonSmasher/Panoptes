-- +goose Up

-- While two devices are merged, one's address can go on with the other's MAC. If somebody undoes the merge, that
-- stretch is cut in two, also if it's in the history by then. Nothing else may change what was: see inventory.Tx.writeArchived.
GRANT UPDATE (mac, earlier_macs, opened_at, closed_at, close_reason, last_observed, last_confirmed_alive, sources, lookups) ON binding_history TO panoptes_app;

ALTER TABLE device_decisions
    -- merge: what there was before, as an inventory.Record, to put it back. NULL: it's from before that was kept, or it
    -- has been undone.
    ADD COLUMN record  jsonb,
    -- The addresses that both devices used while they were one, once they're two again:
    -- [{"space": "", "ip": "", "from": "", "to": ""}]. Nobody can say which of them it was.
    ADD COLUMN shared  jsonb,
    -- apart: the merge that was undone by splitting them. Undoing that merges them again.
    ADD COLUMN instead text;
GRANT UPDATE (record, shared) ON device_decisions TO panoptes_app;

-- What has ended of the announcements that such a record has, while the two were one: passive_service_history has a
-- limit for each day, and doesn't have those that another one had taken the place of. An address of 0.0.0.0 stands for all.
CREATE TABLE ended_announcements (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    protocol         text        NOT NULL,
    transport        text        NOT NULL,
    port             integer     NOT NULL,
    instance         text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    -- When it was still true there.
    last_seen        timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, protocol, port, transport, instance, address_space_id, ip),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
GRANT SELECT, INSERT, UPDATE, DELETE ON ended_announcements TO panoptes_app;

-- The address that a device was known by before it became a part of another one, if nobody knew more of it.
ALTER TABLE device_aliases ADD COLUMN address_space_id text, ADD COLUMN ip inet;

-- For those who ask who had an address at some time.
CREATE INDEX device_decisions_shared ON device_decisions (org_id) WHERE shared IS NOT NULL;

-- +goose Down
DROP INDEX device_decisions_shared;
ALTER TABLE device_aliases DROP COLUMN ip, DROP COLUMN address_space_id;
DROP TABLE ended_announcements;
ALTER TABLE device_decisions DROP COLUMN record, DROP COLUMN shared, DROP COLUMN instead;
REVOKE UPDATE (mac, earlier_macs, opened_at, closed_at, close_reason, last_observed, last_confirmed_alive, sources, lookups) ON binding_history FROM panoptes_app;
