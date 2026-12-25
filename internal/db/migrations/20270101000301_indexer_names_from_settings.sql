-- A device that's polled has a name that somebody gave it in the settings, and one that it gives itself. Until
-- now, only the pages about switches knew those.

-- +goose Up
-- All names of the devices, with two more sources than device_names has: settings, and snmp (sysName). The
-- table has what the identity engine works with, so they aren't in there.
CREATE VIEW all_device_names AS
    SELECT org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen FROM device_names
    UNION ALL
    SELECT org_id, device_id, 'settings', '00:00:00:00:00:00'::macaddr, address_space_id, name, '', created_at, created_at
    FROM infrastructure_devices WHERE device_id IS NOT NULL
    UNION ALL
    SELECT i.org_id, i.device_id, 'snmp', '00:00:00:00:00:00'::macaddr, i.address_space_id, s.system_name, i.infrastructure_device_id,
        coalesce(s.system_at, s.answered_at), coalesce(s.system_at, s.answered_at)
    FROM infrastructure_devices i JOIN infrastructure_state s USING (org_id, infrastructure_device_id) WHERE i.device_id IS NOT NULL AND s.system_name <> '';

GRANT SELECT ON all_device_names TO panoptes_app;

-- Ingest has a device indexed again if this isn't its name. So all of them are, once.
UPDATE infrastructure_state SET indexed_name = '';

-- +goose Down
DROP VIEW all_device_names;
