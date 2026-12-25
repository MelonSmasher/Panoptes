-- +goose Up

-- Whether anybody may ask what the hosts of a network are called. In a network for visitors, nobody does, unless an
-- administrator wants that. If only a part of the network is for visitors, that goes for all of it.
CREATE FUNCTION may_ask_names(p_org text, p_space text, p_network cidr) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT NOT EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr && p_network
        AND v.removed_at IS NULL AND NOT v.ask_names)
$$;
GRANT EXECUTE ON FUNCTION may_ask_names TO panoptes_app;

CREATE OR REPLACE VIEW range_schedules WITH (security_invoker = true) AS
SELECT r.org_id, r.range_id, r.eye_id, r.interface, m.method, m.every
FROM ranges r CROSS JOIN LATERAL (VALUES
    ('arp_sweep',      CASE WHEN r.kind = 'attached' AND family(r.cidr) = 4 THEN r.sweep_every END),
    ('arp_refresh',    CASE WHEN r.kind = 'attached' AND family(r.cidr) = 4 THEN r.arp_refresh_every END),
    ('ip_sweep',       CASE WHEN r.kind = 'routed' THEN r.sweep_every END),
    ('ipv6_probe',     CASE WHEN r.kind = 'attached' THEN r.ipv6_probe_every END),
    ('neighbor_table', CASE WHEN r.kind = 'attached' THEN r.neighbor_table_every END),
    ('reverse_dns',    CASE WHEN r.reverse_dns AND may_ask_names(r.org_id, r.address_space_id, r.cidr) THEN interval '1 day' END)
) AS m (method, every)
WHERE m.every IS NOT NULL;

-- +goose Down
CREATE OR REPLACE VIEW range_schedules WITH (security_invoker = true) AS
SELECT r.org_id, r.range_id, r.eye_id, r.interface, m.method, m.every
FROM ranges r CROSS JOIN LATERAL (VALUES
    ('arp_sweep',      CASE WHEN r.kind = 'attached' AND family(r.cidr) = 4 THEN r.sweep_every END),
    ('arp_refresh',    CASE WHEN r.kind = 'attached' AND family(r.cidr) = 4 THEN r.arp_refresh_every END),
    ('ip_sweep',       CASE WHEN r.kind = 'routed' THEN r.sweep_every END),
    ('ipv6_probe',     CASE WHEN r.kind = 'attached' THEN r.ipv6_probe_every END),
    ('neighbor_table', CASE WHEN r.kind = 'attached' THEN r.neighbor_table_every END),
    ('reverse_dns',    CASE WHEN r.reverse_dns THEN interval '1 day' END)
) AS m (method, every)
WHERE m.every IS NOT NULL;
DROP FUNCTION may_ask_names;
