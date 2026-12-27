-- By whom an eye would recognize each of the networks that it sweeps: its gateways, and others who are always there. No eye is told yet.

-- +goose Up
SET LOCAL lock_timeout = '3s';

-- One row for each range, and it doesn't grow with time.
CREATE TABLE eye_networks (
    org_id     text     NOT NULL,
    range_id   text     NOT NULL,
    -- Whose sweeps it's from. If another one gets the range, it begins anew.
    eye_id     text     NOT NULL,
    -- [{"ip", "mac", "first", "last", "sure"}], those that prove by their MAC address which network it is, once they're sure.
    gateways   jsonb    NOT NULL DEFAULT '[]',
    -- [{"ip", "mac"}], 32 at most. Three of them prove it too.
    members    jsonb    NOT NULL DEFAULT '[]',
    -- Who can become a member, 128 at most: [{"ip", "mac", "kind", "first", "last", "of", "seen"}]
    known      jsonb    NOT NULL DEFAULT '[]',
    -- A clock that only goes on from one sweep that counts to the next, and what it said when the members were chosen.
    counted    interval NOT NULL DEFAULT '0',
    chosen     interval NOT NULL DEFAULT '0',
    -- When the last sweep began that counted.
    counted_at timestamptz,
    since      timestamptz NOT NULL,

    -- How well that works, since the range had these addresses. Sweeps in which those answered who prove the network, in which only others
    -- did, in which nobody did, and those from when nothing proved it yet.
    cidr          cidr    NOT NULL,
    own_sweeps    integer NOT NULL DEFAULT 0,
    other_sweeps  integer NOT NULL DEFAULT 0,
    silent_sweeps integer NOT NULL DEFAULT 0,
    early_sweeps  integer NOT NULL DEFAULT 0,
    -- In how many sweeps so many members answered, from none to 32, while a gateway proved that it was the same network.
    with_gateway    integer[] NOT NULL DEFAULT array_fill(0, ARRAY[33]) CHECK (cardinality(with_gateway) = 33),
    -- The same without a gateway, whether the sweep counted or not.
    without_gateway integer[] NOT NULL DEFAULT array_fill(0, ARRAY[33]) CHECK (cardinality(without_gateway) = 33),
    PRIMARY KEY (org_id, range_id),
    FOREIGN KEY (org_id, range_id) REFERENCES ranges ON DELETE CASCADE,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, UPDATE, DELETE ON eye_networks TO panoptes_app;

-- Without this, no device could be deleted.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES ('eye_networks', 'changes', 0, $q$EXISTS (SELECT 1 FROM alone m WHERE position('"' || m.mac::text || '"' IN t.gateways::text || t.members::text || t.known::text) > 0)$q$, $q$gateways = (SELECT coalesce(jsonb_agg(x.it ORDER BY x.n), '[]') FROM jsonb_array_elements(t.gateways) WITH ORDINALITY x (it, n) WHERE (x.it ->> 'mac')::macaddr NOT IN (SELECT mac FROM alone)), members = (SELECT coalesce(jsonb_agg(x.it ORDER BY x.n), '[]') FROM jsonb_array_elements(t.members) WITH ORDINALITY x (it, n) WHERE (x.it ->> 'mac')::macaddr NOT IN (SELECT mac FROM alone)), known = (SELECT coalesce(jsonb_agg(x.it ORDER BY x.n), '[]') FROM jsonb_array_elements(t.known) WITH ORDINALITY x (it, n) WHERE (x.it ->> 'mac')::macaddr NOT IN (SELECT mac FROM alone))$q$)
    ON CONFLICT (table_name, fate) DO UPDATE SET place = EXCLUDED.place, condition = EXCLUDED.condition, changes = EXCLUDED.changes;

-- +goose Down
DELETE FROM device_stores WHERE table_name = 'eye_networks';
DROP TABLE eye_networks;
