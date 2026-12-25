-- +goose Up

ALTER TABLE infrastructure_neighbors
    -- What it adds over LLDP-MED: class, maker, model, hardware, firmware, software, serial and asset, as far as it says so.
    -- NULL: nothing. See MED in internal/ingest/topology. All of it is its own word.
    ADD COLUMN med jsonb,
    -- What it calls its own port, if that's a MAC address. Many telephones go by their IP address, so mac is NULL for them.
    ADD COLUMN port_mac macaddr;
-- As package topology reads one: with colons, hyphens or dots, and none that's for many or that routers share.
UPDATE infrastructure_neighbors SET port_mac = remote_port::macaddr
    WHERE remote_port ~* '^([0-9a-f]{2}(:[0-9a-f]{2}){5}|[0-9a-f]{2}(-[0-9a-f]{2}){5}|[0-9a-f]{4}(\.[0-9a-f]{4}){2})$';
UPDATE infrastructure_neighbors SET port_mac = NULL
    WHERE port_mac = '00:00:00:00:00:00' OR port_mac::text ~ '^.[13579bdf]' OR port_mac::text ~ '^(00:00:5e:00:0[12]|00:00:0c:07:ac|00:00:0c:9f:f|00:05:73:a0:0|00:07:b4:0[0-3])';
CREATE INDEX infrastructure_neighbors_port_mac ON infrastructure_neighbors (org_id, port_mac) WHERE port_mac IS NOT NULL;

-- It goes with the device by that MAC address too.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('infrastructure_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR t.port_mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0))$q$, $q$$q$)
ON CONFLICT (table_name, fate) DO UPDATE SET condition = EXCLUDED.condition, changes = EXCLUDED.changes;

-- +goose Down
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('infrastructure_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0))$q$, $q$$q$)
ON CONFLICT (table_name, fate) DO UPDATE SET condition = EXCLUDED.condition, changes = EXCLUDED.changes;
ALTER TABLE infrastructure_neighbors DROP COLUMN port_mac, DROP COLUMN med;
