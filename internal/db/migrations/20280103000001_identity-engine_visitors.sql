-- +goose Up

ALTER TABLE devices
    -- A visitor: it has only been seen in networks for visitors, since then. NULL for all others.
    ADD COLUMN visitor_since timestamptz,
    -- When one was seen in another network for the first time, and became a device like the others.
    ADD COLUMN joined_at timestamptz,
    -- Nobody could tell yet in what kind of network it was seen.
    ADD COLUMN unplaced boolean NOT NULL DEFAULT false;
CREATE INDEX devices_visitors ON devices (org_id, last_seen) WHERE visitor_since IS NOT NULL;

-- The network for visitors that the address was last seen in, or empty. An IPv6 address is often in no network that
-- anybody has configured, so nothing else tells.
ALTER TABLE bindings ADD COLUMN visitor_network_id text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE bindings DROP COLUMN visitor_network_id;
ALTER TABLE devices DROP COLUMN unplaced, DROP COLUMN joined_at, DROP COLUMN visitor_since;
