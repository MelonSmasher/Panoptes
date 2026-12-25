-- +goose Up

-- Who the login of a device is for.
ALTER TABLE infrastructure_snmp
    -- The SNMPv3 engine that has signed what was read at this address and port with this login. It's NULL if nobody has, if
    -- it isn't clear any more what's there, and once the address, the port or the login is another.
    ADD COLUMN engine_id bytea,
    -- An eye goes on with an older config for a while. What it has read under this version or an older one says nothing
    -- about the address and the login that there are now.
    ADD COLUMN engine_after bigint NOT NULL DEFAULT 0,
    -- Whom the eye's newest config lets have the login: only that engine, or only whoever has that MAC address.
    ADD COLUMN told_engine bytea,
    ADD COLUMN told_mac macaddr;
GRANT UPDATE (engine_id, engine_after, told_engine, told_mac) ON infrastructure_snmp TO panoptes_app;

-- What's read already goes on as it is.
UPDATE infrastructure_snmp s SET engine_id = h.engine_id
    FROM infrastructure_hardware h
    WHERE h.org_id = s.org_id AND h.infrastructure_device_id = s.infrastructure_device_id AND h.unclear_since IS NULL AND s.version = 'v3'
        AND h.first_at = (SELECT max(first_at) FROM infrastructure_hardware l WHERE l.org_id = s.org_id AND l.infrastructure_device_id = s.infrastructure_device_id);

-- +goose Down
ALTER TABLE infrastructure_snmp DROP COLUMN engine_id, DROP COLUMN engine_after, DROP COLUMN told_engine, DROP COLUMN told_mac;
