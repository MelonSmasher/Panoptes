-- +goose Up

-- Whether anybody may ask what the hosts of a network are called. In a network for visitors, nobody does, unless an
-- administrator wants that. If only a part of the network is for visitors, that goes for all of it.
--
-- People mark the IPv4 network. An IPv6 network is for visitors as well if an IPv4 network beside it is: one on the same
-- interface of an eye, or of a router that's read. visitor_network finds them in the same way, but it wants all of them
-- to be marked. Here one is enough, since not asking is the safe side.
CREATE OR REPLACE FUNCTION may_ask_names(p_org text, p_space text, p_network cidr) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.removed_at IS NULL AND NOT v.ask_names
            AND (v.cidr && p_network OR family(p_network) = 6 AND family(v.cidr) = 4 AND (
                EXISTS (SELECT 1 FROM ranges r6 JOIN ranges r4 ON r4.org_id = r6.org_id AND r4.eye_id = r6.eye_id AND r4.address_space_id = r6.address_space_id AND r4.interface = r6.interface
                    WHERE r6.org_id = p_org AND r6.address_space_id = p_space AND r6.kind = 'attached' AND r4.kind = 'attached' AND r6.cidr && p_network AND r4.cidr && v.cidr)
                OR EXISTS (SELECT 1 FROM infrastructure_addresses n JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id, address_space_id, if_index)
                    WHERE n.org_id = p_org AND n.address_space_id = p_space AND family(n.ip) = 6 AND n.prefix_length BETWEEN 1 AND 127
                        AND network(set_masklen(n.ip, n.prefix_length)) && p_network
                        AND family(i.ip) = 4 AND network(set_masklen(i.ip, coalesce(nullif(i.prefix_length, 0), 32))) && v.cidr))))
$$;

-- +goose Down
CREATE OR REPLACE FUNCTION may_ask_names(p_org text, p_space text, p_network cidr) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT NOT EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr && p_network
        AND v.removed_at IS NULL AND NOT v.ask_names)
$$;
