-- +goose Up

-- Until when a visitor isn't treated as one, because of an alert about it from before its network was marked: somebody
-- may still be working on that. NULL: there's none.
ALTER TABLE devices ADD COLUMN alerted_until timestamptz;
CREATE INDEX devices_alerted ON devices (org_id, alerted_until) WHERE alerted_until IS NOT NULL;

-- Whether a device is a visitor, for whoever leaves those out. One that means something to people isn't.
CREATE OR REPLACE FUNCTION is_visitor(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND d.visitor_since IS NOT NULL
        AND (d.alerted_until IS NULL OR d.alerted_until <= now())) AND NOT is_kept(p_org, p_device)
$$;

-- The network for visitors that has an address or a network in it, by its own mark, or NULL.
CREATE FUNCTION marked_network(p_org text, p_space text, p_ip inet) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT v.visitor_network_id FROM visitor_networks v
    WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr >>= p_ip AND v.removed_at IS NULL
    ORDER BY masklen(v.cidr) DESC LIMIT 1
$$;

-- What the IPv4 networks beside an IPv6 address say: those on the same interface of an eye, or of a router that's read.
-- People mark the IPv4 network. mixed: some are for visitors and others aren't, so nobody knows. id: all are, and it's
-- one that nobody may be scanned in, if there's one. ordinary: none is, and all are configured. If there's nothing
-- beside it, all three are NULL.
CREATE FUNCTION place_beside(p_org text, p_space text, p_ip inet) RETURNS TABLE (mixed boolean, id text, ordinary boolean)
LANGUAGE sql STABLE
AS $$
    SELECT bool_or(x.part) OR bool_or(x.id IS NOT NULL) AND bool_or(x.id IS NULL),
        CASE WHEN bool_and(x.id IS NOT NULL) THEN (array_agg(x.id ORDER BY x.scan, x.id COLLATE "C"))[1] END,
        bool_and(x.id IS NULL AND NOT x.part AND x.configured)
    FROM (
        SELECT m.id, (SELECT v.scan FROM visitor_networks v WHERE v.org_id = p_org AND v.visitor_network_id = m.id) AS scan,
            EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.removed_at IS NULL AND v.cidr << b.beside) AS part,
            EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = p_org AND r.address_space_id = p_space AND r.cidr >>= set_masklen(b.beside, 32)) AS configured
        FROM (
            SELECT r4.cidr::inet AS beside FROM ranges r6 JOIN ranges r4 ON r4.org_id = r6.org_id AND r4.eye_id = r6.eye_id AND r4.address_space_id = r6.address_space_id AND r4.interface = r6.interface
                WHERE r6.org_id = p_org AND r6.address_space_id = p_space AND r6.kind = 'attached' AND r4.kind = 'attached' AND r6.cidr >>= p_ip AND family(r4.cidr) = 4
            UNION
            SELECT CASE WHEN i.prefix_length BETWEEN 1 AND 32 THEN network(set_masklen(i.ip, i.prefix_length)) ELSE network(i.ip) END FROM infrastructure_addresses n JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id, address_space_id, if_index)
                WHERE n.org_id = p_org AND n.address_space_id = p_space AND family(n.ip) = 6 AND n.prefix_length BETWEEN 1 AND 127 AND NOT n.ip <<= 'fe80::/10'
                    AND network(set_masklen(n.ip, n.prefix_length)) >>= p_ip AND family(i.ip) = 4) b
        CROSS JOIN LATERAL (SELECT marked_network(p_org, p_space, b.beside) AS id) m) x
    WHERE family(p_ip) = 6 AND NOT p_ip <<= 'fe80::/10'
$$;

-- The network for visitors that an address is in now, or NULL. A mark goes for everything in the network, so one mark
-- can cover the guests' VLANs of all buildings, and for the IPv6 networks beside it. network.placeAt in internal/ingest
-- says the same.
CREATE OR REPLACE FUNCTION visitor_network(p_org text, p_space text, p_ip inet) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT coalesce(marked_network(p_org, p_space, p_ip), CASE WHEN family(p_ip) = 6 AND NOT p_ip <<= 'fe80::/10'
        AND EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.removed_at IS NULL)
        THEN (SELECT b.id FROM place_beside(p_org, p_space, p_ip) b WHERE NOT b.mixed) END)
$$;

-- Whether an address is in a network that somebody has configured and that isn't for visitors. If neither this nor
-- visitor_network says anything about it, nobody knows. It's the other half of network.placeAt.
CREATE FUNCTION ordinary_network(p_org text, p_space text, p_ip inet) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT visitor_network(p_org, p_space, p_ip) IS NULL
        AND NOT coalesce((SELECT b.mixed FROM place_beside(p_org, p_space, p_ip) b), false)
        AND (coalesce((SELECT b.ordinary FROM place_beside(p_org, p_space, p_ip) b), false)
            OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = p_org AND r.address_space_id = p_space AND r.cidr >>= p_ip))
$$;
GRANT EXECUTE ON FUNCTION marked_network, place_beside, ordinary_network TO panoptes_app;

-- +goose Down
DROP FUNCTION ordinary_network;
CREATE OR REPLACE FUNCTION visitor_network(p_org text, p_space text, p_ip inet) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT coalesce(
        (SELECT v.visitor_network_id FROM visitor_networks v
            WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr >>= p_ip AND v.removed_at IS NULL
            ORDER BY masklen(v.cidr) DESC LIMIT 1),
        CASE WHEN family(p_ip) = 6 AND NOT p_ip <<= 'fe80::/10'
                AND EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.removed_at IS NULL) THEN (
            SELECT CASE WHEN bool_and(x.id IS NOT NULL) THEN min(x.id COLLATE "C") END FROM (
                SELECT (SELECT v.visitor_network_id FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr >>= b.beside AND v.removed_at IS NULL
                    ORDER BY masklen(v.cidr) DESC LIMIT 1) AS id
                FROM (
                    SELECT r4.cidr::inet AS beside FROM ranges r6 JOIN ranges r4 ON r4.org_id = r6.org_id AND r4.eye_id = r6.eye_id AND r4.address_space_id = r6.address_space_id AND r4.interface = r6.interface
                        WHERE r6.org_id = p_org AND r6.address_space_id = p_space AND r6.kind = 'attached' AND r4.kind = 'attached' AND r6.cidr >>= p_ip AND family(r4.cidr) = 4
                    UNION ALL
                    SELECT i.ip FROM infrastructure_addresses n JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id, address_space_id, if_index)
                        WHERE n.org_id = p_org AND n.address_space_id = p_space AND family(n.ip) = 6 AND n.prefix_length BETWEEN 1 AND 127 AND NOT n.ip <<= 'fe80::/10'
                            AND network(set_masklen(n.ip, n.prefix_length)) >>= p_ip AND family(i.ip) = 4) b) x) END)
$$;
DROP FUNCTION place_beside;
DROP FUNCTION marked_network;
CREATE OR REPLACE FUNCTION is_visitor(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND d.visitor_since IS NOT NULL) AND NOT is_kept(p_org, p_device)
$$;
DROP INDEX devices_alerted;
ALTER TABLE devices DROP COLUMN alerted_until;
