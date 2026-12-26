-- Two switches can share a LAG. Whoever is on it is at the one place that stands for both, and so far, only the switch there was
-- asked who announces itself on it.

-- +goose Up
SET LOCAL lock_timeout = '3s';

-- The LAG of another switch that's one with this one. NULL: it isn't shared.
ALTER TABLE infrastructure_interfaces ADD COLUMN twin_device text, ADD COLUMN twin_port text, ADD CHECK ((twin_device IS NULL) = (twin_port IS NULL));

-- Starts from: function:announced_on_port 4756b03a0bb9
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION announced_on_port(p_org text, p_switch text, p_port text, p_at timestamptz)
RETURNS TABLE (how_many integer, polled text, device_id text, name text, access_point boolean)
LANGUAGE sql STABLE
AS $$
    -- Two switches can share a LAG, and whoever is on it can be heard by either.
    WITH own AS (
        SELECT p_switch AS device, p_port AS port
        UNION ALL SELECT i.twin_device, i.twin_port FROM infrastructure_interfaces i
            WHERE i.org_id = p_org AND i.infrastructure_device_id = p_switch AND i.name = p_port AND i.twin_device IS NOT NULL),
    ports AS (
        SELECT device, port FROM own
        UNION ALL SELECT o.device, i.name FROM own o JOIN infrastructure_interfaces i ON i.org_id = p_org AND i.infrastructure_device_id = o.device AND i.lag = o.port),
    n AS (
        SELECT x.protocol, x.neighbor, x.remote_device_id AS remote, x.system_name, x.mac, x.addresses, x.capabilities, x.last_seen,
            nullif(lower(split_part(x.system_name, '.', 1)), '') AS label
        FROM ports p JOIN infrastructure_neighbors x ON x.org_id = p_org AND x.infrastructure_device_id = p.device AND x.port = p.port
        WHERE CASE WHEN p_at IS NULL THEN x.current
                -- Neighbors are read less often than who's on the ports.
                ELSE x.first_seen <= p_at + interval '1 hour' AND (x.current OR x.last_seen >= p_at - interval '1 hour') END),
    k AS (
        SELECT n.*, coalesce(n.remote, CASE WHEN n.label IS NOT NULL THEN coalesce(max(n.remote) OVER (PARTITION BY n.label), 'name ' || n.label) END, 'id ' || n.neighbor) AS who
        FROM n),
    said AS (
        SELECT greatest(count(DISTINCT who), (SELECT max(c) FROM (SELECT count(DISTINCT coalesce(remote, neighbor)) AS c FROM k GROUP BY protocol) p)) AS how_many,
            max(remote) AS polled, bool_or('wlan_access_point' = ANY (capabilities)) AS says_so,
            (array_agg(system_name ORDER BY (system_name <> '') DESC, protocol DESC, last_seen DESC))[1] AS name, (array_agg(mac ORDER BY last_seen DESC) FILTER (WHERE mac IS NOT NULL))[1] AS mac,
            (array_agg(addresses::text ORDER BY last_seen DESC) FILTER (WHERE addresses <> '{}'))[1]::inet[] AS addresses
        FROM k HAVING count(*) > 0),
    -- An address is no sign of who's closest. So this only counts if it's one, and an access point.
    quiet AS (
        SELECT 1 AS how_many, max(c.key) AS polled, true AS says_so, '' AS name, NULL::macaddr AS mac, NULL::inet[] AS addresses
        FROM own o JOIN infrastructure_state s ON s.org_id = p_org AND s.infrastructure_device_id = o.device, jsonb_each(s.carries) c
        WHERE p_at IS NULL AND c.value ? o.port AND NOT EXISTS (SELECT 1 FROM said)
        HAVING count(DISTINCT c.key) = 1 AND bool_and(is_access_point(p_org, c.key))),
    one AS (SELECT * FROM said UNION ALL SELECT * FROM quiet)
    SELECT one.how_many::integer,
        CASE WHEN one.how_many = 1 THEN one.polled END,
        CASE WHEN one.how_many = 1 THEN coalesce(d.device_id, h.device_id) END,
        CASE WHEN one.how_many = 1 THEN coalesce(d.name, one.name) END,
        CASE WHEN one.how_many = 1 AND one.polled IS NOT NULL THEN coalesce(is_access_point(p_org, one.polled), false)
            ELSE one.says_so OR one.how_many = 1 AND coalesce(h.type = 'WAP', false) END
    FROM one
    LEFT JOIN infrastructure_devices d ON d.org_id = p_org AND d.infrastructure_device_id = one.polled
    -- One that isn't polled is in the inventory by its MAC, or by the address where it's managed: some announce a MAC that
    -- they don't use. Anybody can announce any of that, so it has to be on the port too.
    LEFT JOIN LATERAL (
        SELECT m.device_id, t.type FROM device_macs m JOIN infrastructure_devices w ON w.org_id = p_org AND w.infrastructure_device_id = p_switch
        LEFT JOIN device_types_now t ON t.org_id = m.org_id AND t.device_id = m.device_id
        WHERE one.polled IS NULL AND m.org_id = p_org AND m.address_space_id IN ('', w.address_space_id)
            AND m.mac IN (SELECT one.mac UNION ALL SELECT b.mac FROM bindings b
                WHERE b.org_id = p_org AND b.address_space_id = w.address_space_id AND b.ip = ANY (one.addresses) AND b.closed_at IS NULL AND NOT b.contested)
            AND EXISTS (SELECT 1 FROM own o JOIN locations l ON l.org_id = p_org AND l.mac = m.mac AND l.infrastructure_device_id = o.device AND l.port = o.port)
        ORDER BY m.mac = one.mac DESC NULLS LAST, m.address_space_id DESC, m.mac LIMIT 1) h ON true
$$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION announced_on_port(p_org text, p_switch text, p_port text, p_at timestamptz)
RETURNS TABLE (how_many integer, polled text, device_id text, name text, access_point boolean)
LANGUAGE sql STABLE
AS $$
    WITH n AS (
        SELECT x.protocol, x.neighbor, x.remote_device_id AS remote, x.system_name, x.mac, x.addresses, x.capabilities, x.last_seen,
            nullif(lower(split_part(x.system_name, '.', 1)), '') AS label
        FROM infrastructure_neighbors x
        WHERE x.org_id = p_org AND x.infrastructure_device_id = p_switch
            AND (x.port = p_port OR x.port IN (SELECT i.name FROM infrastructure_interfaces i
                WHERE i.org_id = p_org AND i.infrastructure_device_id = p_switch AND i.lag = p_port))
            AND CASE WHEN p_at IS NULL THEN x.current
                -- Neighbors are read less often than who's on the ports.
                ELSE x.first_seen <= p_at + interval '1 hour' AND (x.current OR x.last_seen >= p_at - interval '1 hour') END),
    k AS (
        SELECT n.*, coalesce(n.remote, CASE WHEN n.label IS NOT NULL THEN coalesce(max(n.remote) OVER (PARTITION BY n.label), 'name ' || n.label) END, 'id ' || n.neighbor) AS who
        FROM n),
    said AS (
        SELECT greatest(count(DISTINCT who), (SELECT max(c) FROM (SELECT count(DISTINCT coalesce(remote, neighbor)) AS c FROM k GROUP BY protocol) p)) AS how_many,
            max(remote) AS polled, bool_or('wlan_access_point' = ANY (capabilities)) AS says_so,
            (array_agg(system_name ORDER BY (system_name <> '') DESC, protocol DESC, last_seen DESC))[1] AS name, (array_agg(mac ORDER BY last_seen DESC) FILTER (WHERE mac IS NOT NULL))[1] AS mac,
            (array_agg(addresses::text ORDER BY last_seen DESC) FILTER (WHERE addresses <> '{}'))[1]::inet[] AS addresses
        FROM k HAVING count(*) > 0),
    -- An address is no sign of who's closest. So this only counts if it's one, and an access point.
    quiet AS (
        SELECT 1 AS how_many, max(c.key) AS polled, true AS says_so, '' AS name, NULL::macaddr AS mac, NULL::inet[] AS addresses
        FROM infrastructure_state s, jsonb_each(s.carries) c
        WHERE p_at IS NULL AND s.org_id = p_org AND s.infrastructure_device_id = p_switch AND c.value ? p_port AND NOT EXISTS (SELECT 1 FROM said)
        HAVING count(*) = 1 AND bool_and(is_access_point(p_org, c.key))),
    one AS (SELECT * FROM said UNION ALL SELECT * FROM quiet)
    SELECT one.how_many::integer,
        CASE WHEN one.how_many = 1 THEN one.polled END,
        CASE WHEN one.how_many = 1 THEN coalesce(d.device_id, h.device_id) END,
        CASE WHEN one.how_many = 1 THEN coalesce(d.name, one.name) END,
        CASE WHEN one.how_many = 1 AND one.polled IS NOT NULL THEN coalesce(is_access_point(p_org, one.polled), false)
            ELSE one.says_so OR one.how_many = 1 AND coalesce(h.type = 'WAP', false) END
    FROM one
    LEFT JOIN infrastructure_devices d ON d.org_id = p_org AND d.infrastructure_device_id = one.polled
    -- One that isn't polled is in the inventory by its MAC, or by the address where it's managed: some announce a MAC that
    -- they don't use. Anybody can announce any of that, so it has to be on the port too.
    LEFT JOIN LATERAL (
        SELECT m.device_id, t.type FROM device_macs m JOIN infrastructure_devices w ON w.org_id = p_org AND w.infrastructure_device_id = p_switch
        LEFT JOIN device_types_now t ON t.org_id = m.org_id AND t.device_id = m.device_id
        WHERE one.polled IS NULL AND m.org_id = p_org AND m.address_space_id IN ('', w.address_space_id)
            AND m.mac IN (SELECT one.mac UNION ALL SELECT b.mac FROM bindings b
                WHERE b.org_id = p_org AND b.address_space_id = w.address_space_id AND b.ip = ANY (one.addresses) AND b.closed_at IS NULL AND NOT b.contested)
            AND EXISTS (SELECT 1 FROM locations l WHERE l.org_id = p_org AND l.mac = m.mac AND l.infrastructure_device_id = p_switch AND l.port = p_port)
        ORDER BY m.mac = one.mac DESC NULLS LAST, m.address_space_id DESC, m.mac LIMIT 1) h ON true
$$;
-- +goose StatementEnd
ALTER TABLE infrastructure_interfaces DROP COLUMN twin_port, DROP COLUMN twin_device;
