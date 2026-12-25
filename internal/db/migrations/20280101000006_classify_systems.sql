-- +goose Up

-- Requests over DHCP were put together, so a machine with another system kept what the old one had said. Now the last
-- two that differ are kept, each with its own time. internal/classify/devices calls them by what they say, as this does.
UPDATE device_announcements SET name = left(coalesce(said->>'class', '') || ' ' || (said->>'options'), 512) WHERE kind = 'dhcp' AND name = '' AND coalesce(said->>'options', '') <> '';

-- When something is too old to count against what came after it. Nothing else has the device looked at again then.
ALTER TABLE device_types ADD COLUMN recheck_at timestamptz;
CREATE INDEX device_types_recheck ON device_types (recheck_at) WHERE recheck_at IS NOT NULL;

-- Where the clue is: {"space": "…", "ip": "…", "transport": "tcp", "port": 445} for clue = port, a row of active_services,
-- and {"space": "…", "mac": "…", "kind": "dhcp", "name": "…"} for announcement, one of device_announcements.
ALTER TABLE device_facts ADD COLUMN place jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE device_facts DROP COLUMN place;
DROP INDEX device_types_recheck;
ALTER TABLE device_types DROP COLUMN recheck_at;
UPDATE device_announcements o SET name = '' WHERE kind = 'dhcp' AND name <> '' AND NOT EXISTS (SELECT 1 FROM device_announcements n
    WHERE (n.org_id, n.mac, n.address_space_id, n.kind) = (o.org_id, o.mac, o.address_space_id, o.kind) AND n.name <> o.name AND (n.heard_at, n.name) > (o.heard_at, o.name));
DELETE FROM device_announcements WHERE kind = 'dhcp' AND name <> '';
