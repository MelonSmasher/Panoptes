-- Which access point a device is connected through. A switch has wireless devices on the port that their access
-- point is plugged into, so whoever announces itself there is what they're connected through. Ingest, the indexer
-- and the api have to agree about that, so all of them ask these functions.

-- +goose Up

-- Whether a polled device is an access point. If it's known what kind of device it is, that counts. Until then, and
-- for routers with Wi-Fi, all of its neighbors have to call it one: a single one can be wrong, or lie.
CREATE FUNCTION is_access_point(p_org text, p_polled text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT CASE coalesce(t.type, '') WHEN 'WAP' THEN true WHEN 'switch' THEN false ELSE coalesce((
        SELECT bool_and('wlan_access_point' = ANY (n.capabilities)) FROM infrastructure_neighbors n
        WHERE n.org_id = p_org AND n.remote_device_id = p_polled AND n.current), false) END
    FROM infrastructure_devices d LEFT JOIN device_types_now t ON t.org_id = d.org_id AND t.device_id = d.device_id
    WHERE d.org_id = p_org AND d.infrastructure_device_id = p_polled
$$;

-- Who announces themselves on a port of a polled device, or on the members of a LAG. There's one row, or none if
-- nobody does.
--
-- With more than one, something is in between that says nothing, such as a small switch, and nobody can tell whom a
-- device there is connected through. Then only how_many and access_point are set. The same device can be there twice,
-- by LLDP and by CDP, and on each cable of a LAG.
--
-- polled is its ID as a polled device, or NULL if it isn't one. device_id is its ID in the inventory, or NULL.
-- access_point says that it's an access point, or one of them is. p_at is a time to ask about, or NULL for now.
--
-- An access point that's polled but doesn't announce itself is known by its own address, which the switch has on the
-- port. That's only known for now, not for back then.
CREATE FUNCTION announced_on_port(p_org text, p_switch text, p_port text, p_at timestamptz)
RETURNS TABLE (how_many integer, polled text, device_id text, name text, access_point boolean)
LANGUAGE sql STABLE
AS $$
    WITH n AS (
        SELECT x.protocol, x.neighbor, x.remote_device_id AS remote, x.system_name, x.mac, x.capabilities, x.last_seen,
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
            (array_agg(system_name ORDER BY (system_name <> '') DESC, protocol DESC, last_seen DESC))[1] AS name, (array_agg(mac ORDER BY last_seen DESC) FILTER (WHERE mac IS NOT NULL))[1] AS mac
        FROM k HAVING count(*) > 0),
    -- An address is no sign of who's closest. So this only counts if it's one, and an access point.
    quiet AS (
        SELECT 1 AS how_many, max(c.key) AS polled, true AS says_so, '' AS name, NULL::macaddr AS mac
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
    -- One that isn't polled is in the inventory by its MAC. Anybody can announce any, so it has to be on the port too.
    LEFT JOIN LATERAL (
        SELECT m.device_id, t.type FROM device_macs m JOIN infrastructure_devices w ON w.org_id = p_org AND w.infrastructure_device_id = p_switch
        LEFT JOIN device_types_now t ON t.org_id = m.org_id AND t.device_id = m.device_id
        WHERE one.polled IS NULL AND m.org_id = p_org AND m.mac = one.mac AND m.address_space_id IN ('', w.address_space_id)
            AND EXISTS (SELECT 1 FROM locations l WHERE l.org_id = p_org AND l.mac = m.mac AND l.infrastructure_device_id = p_switch AND l.port = p_port)
        ORDER BY m.address_space_id DESC LIMIT 1) h ON true
$$;

-- The devices that the index has to have again when an access point is called something else, or turns out to be one or
-- not to be one: those on its own ports, and on the ports that it's plugged into.
CREATE FUNCTION connected_through(p_org text, p_device text) RETURNS SETOF text
LANGUAGE sql STABLE
AS $$
    WITH ap AS (SELECT i.infrastructure_device_id AS id FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device),
    ports AS (
        SELECT n.infrastructure_device_id AS switch, n.port FROM infrastructure_neighbors n
            WHERE n.org_id = p_org AND n.current AND (n.remote_device_id IN (SELECT id FROM ap) OR n.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device))
        UNION SELECT s.infrastructure_device_id, p.port FROM ap JOIN infrastructure_state s ON s.org_id = p_org AND s.carries ? ap.id
            CROSS JOIN LATERAL jsonb_array_elements_text(s.carries -> ap.id) p (port)),
    places AS (
        SELECT switch, port FROM ports
        UNION SELECT p.switch, i.lag FROM ports p JOIN infrastructure_interfaces i ON i.org_id = p_org AND i.infrastructure_device_id = p.switch AND i.name = p.port AND i.lag IS NOT NULL)
    SELECT m.device_id FROM places p JOIN locations l ON l.org_id = p_org AND l.infrastructure_device_id = p.switch AND l.port = p.port
        JOIN device_macs m ON m.org_id = p_org AND m.mac = l.mac
    UNION SELECT m.device_id FROM ap JOIN locations l ON l.org_id = p_org AND l.infrastructure_device_id = ap.id JOIN device_macs m ON m.org_id = p_org AND m.mac = l.mac
$$;

GRANT EXECUTE ON FUNCTION is_access_point, announced_on_port, connected_through TO panoptes_app;

-- +goose Down
DROP FUNCTION connected_through;
DROP FUNCTION announced_on_port;
DROP FUNCTION is_access_point;
