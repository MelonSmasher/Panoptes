-- +goose Up

-- As before, but only by the addresses that a router is believed to have: a switch that lists an
-- address in every network would have everybody wait for its readings.
CREATE OR REPLACE VIEW range_routers WITH (security_invoker = true) AS
WITH cache AS (
    SELECT org_id, infrastructure_device_id, '' AS context, address_space_id FROM infrastructure_devices WHERE poller_eye_id IS NOT NULL
    UNION ALL SELECT d.org_id, d.infrastructure_device_id, 'vrf ' || v.vrf, v.address_space_id
        FROM infrastructure_devices d JOIN infrastructure_vrfs v USING (org_id, infrastructure_device_id) WHERE d.poller_eye_id IS NOT NULL)
SELECT DISTINCT r.org_id, r.range_id, c.infrastructure_device_id, c.context,
    (SELECT max(p.polled_at) FROM router_polls p
        WHERE p.org_id = c.org_id AND p.infrastructure_device_id = c.infrastructure_device_id AND p.context = c.context) AS polled_at
FROM ranges r JOIN cache c USING (org_id, address_space_id)
JOIN infrastructure_devices d ON d.org_id = c.org_id AND d.infrastructure_device_id = c.infrastructure_device_id
JOIN infrastructure_addresses a ON a.org_id = r.org_id AND a.infrastructure_device_id = c.infrastructure_device_id AND a.address_space_id = r.address_space_id
    AND a.prefix_length > 0 AND family(a.ip) = family(r.cidr) AND network(set_masklen(a.ip, a.prefix_length)) && r.cidr
    AND (a.address_space_id = d.address_space_id AND a.ip = d.address OR EXISTS (SELECT 1 FROM addresses o
        WHERE o.org_id = a.org_id AND o.address_space_id = a.address_space_id AND o.ip = a.ip AND o.router_device_id = d.device_id))
WHERE r.kind = 'routed';

-- +goose Down
CREATE OR REPLACE VIEW range_routers WITH (security_invoker = true) AS
WITH cache AS (
    SELECT org_id, infrastructure_device_id, '' AS context, address_space_id FROM infrastructure_devices WHERE poller_eye_id IS NOT NULL
    UNION ALL SELECT d.org_id, d.infrastructure_device_id, 'vrf ' || v.vrf, v.address_space_id
        FROM infrastructure_devices d JOIN infrastructure_vrfs v USING (org_id, infrastructure_device_id) WHERE d.poller_eye_id IS NOT NULL)
SELECT DISTINCT r.org_id, r.range_id, c.infrastructure_device_id, c.context,
    (SELECT max(p.polled_at) FROM router_polls p
        WHERE p.org_id = c.org_id AND p.infrastructure_device_id = c.infrastructure_device_id AND p.context = c.context) AS polled_at
FROM ranges r JOIN cache c USING (org_id, address_space_id)
JOIN infrastructure_addresses a ON a.org_id = r.org_id AND a.infrastructure_device_id = c.infrastructure_device_id AND a.address_space_id = r.address_space_id
    AND a.prefix_length > 0 AND family(a.ip) = family(r.cidr) AND network(set_masklen(a.ip, a.prefix_length)) && r.cidr
WHERE r.kind = 'routed';
