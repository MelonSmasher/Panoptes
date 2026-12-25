-- +goose Up

-- The network for visitors that an address is in now, or NULL. A mark goes for everything in the network, so one mark
-- can cover the guests' VLANs of all buildings.
--
-- People mark the IPv4 network. Its hosts have IPv6 addresses too, and those are in it if the IPv4 networks beside them
-- are: those on the same interface of an eye, or of a router that's read. If some of them are and others aren't, it's
-- not known. network.placeAt in internal/ingest says the same.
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

-- +goose Down
CREATE OR REPLACE FUNCTION visitor_network(p_org text, p_space text, p_ip inet) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT v.visitor_network_id FROM visitor_networks v
    WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr >>= p_ip AND v.removed_at IS NULL
    ORDER BY masklen(v.cidr) DESC LIMIT 1
$$;
