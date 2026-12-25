-- Backfill infrastructure_snmp.contest_held_at in its own transaction (separate from ALTER TABLE)
-- for switches already withheld for a contested address, or whose address is currently contested
-- even if another reason (such as an exclusion) masks withheld.

-- +goose Up
SET LOCAL lock_timeout = '3s';

UPDATE infrastructure_snmp s
SET contest_held_at = coalesce(s.withheld_since, now())
FROM infrastructure_devices d
WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id
    AND s.contest_held_at IS NULL
    AND (
        s.withheld IN ('contested_address', 'contested_silent_eye')
        OR EXISTS (SELECT 1 FROM bindings b
            WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address
                AND b.closed_at IS NULL AND b.contested)
        OR EXISTS (SELECT 1 FROM addresses n
            WHERE n.org_id = d.org_id AND n.address_space_id = d.address_space_id AND n.ip = d.address
                AND n.contest_until = 'infinity')
    );

-- +goose Down
-- Backfill cannot be undone without dropping holds recorded since the upgrade.
SELECT 1;
