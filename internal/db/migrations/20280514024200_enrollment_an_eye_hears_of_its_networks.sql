-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE eye_heartbeats ADD COLUMN elsewhere_told boolean NOT NULL DEFAULT false;

-- What the eye's newest config says about the network, as a hash. '': nothing.
ALTER TABLE eye_networks ADD COLUMN told text NOT NULL DEFAULT '';

-- What an eye says about the networks that it was told of: one row for each, as in its newest heartbeat.
CREATE TABLE eye_network_reports (
    org_id        text        NOT NULL,
    eye_id        text        NOT NULL,
    -- The range's ID. The range can be gone, or another eye's by now.
    network_id    text        NOT NULL,
    interface     text        NOT NULL,
    -- another: others are there, so the eye sends no login through it. not_known: nobody answers, or it's still looking.
    state         text        NOT NULL CHECK (state IN ('own', 'another', 'not_known')),
    since         timestamptz NOT NULL,
    -- How many of the members answer, and who does at the gateways' addresses: [{"ip", "mac"}]
    members_there integer     NOT NULL,
    gateways      jsonb       NOT NULL DEFAULT '[]',
    -- The server previously sent proof for this network to this eye. Reports alone cannot retire a network.
    recognized    boolean     NOT NULL DEFAULT false,
    -- Whether its newest config says that the network isn't its own any more.
    told_over     boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, eye_id, network_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
GRANT SELECT, INSERT, UPDATE, DELETE ON eye_network_reports TO panoptes_app;

-- Without this, no device could be deleted.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES ('eye_network_reports', 'changes', 0, $q$EXISTS (SELECT 1 FROM alone m WHERE position('"' || m.mac::text || '"' IN t.gateways::text) > 0)$q$, $q$gateways = (SELECT coalesce(jsonb_agg(x.it ORDER BY x.n), '[]') FROM jsonb_array_elements(t.gateways) WITH ORDINALITY x (it, n) WHERE (x.it ->> 'mac')::macaddr NOT IN (SELECT mac FROM alone))$q$)
    ON CONFLICT (table_name, fate) DO UPDATE SET place = EXCLUDED.place, condition = EXCLUDED.condition, changes = EXCLUDED.changes;

-- +goose Down
SET LOCAL lock_timeout = '3s';
DELETE FROM device_stores WHERE table_name = 'eye_network_reports';
DROP TABLE eye_network_reports;
ALTER TABLE eye_heartbeats DROP COLUMN elsewhere_told;
ALTER TABLE eye_networks DROP COLUMN told;
