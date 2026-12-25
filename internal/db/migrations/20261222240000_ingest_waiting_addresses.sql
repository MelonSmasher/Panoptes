-- +goose Up

-- Which routers' caches have the hosts of each routed range: those of the polled routers with an
-- address in it, for the address space that it's in. polled_at is the last time that the cache
-- was read in full, or NULL.
CREATE VIEW range_routers WITH (security_invoker = true) AS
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

-- The addresses where somebody answers, and nobody can say yet who it is. There's no device for
-- them, so they'd be nowhere to be seen. That's over within minutes, unless a router that would
-- know can't be read: then it takes until `until` at most, and the address becomes a device
-- without a MAC. An address whose holder is known isn't in here.
CREATE VIEW waiting_addresses WITH (security_invoker = true) AS
SELECT a.org_id, a.address_space_id, a.ip, a.claim_since AS since, a.claim_last AS last_answered, a.claim_hold_until AS until,
    -- The polled routers that would know, and haven't been read since it answered.
    ARRAY(SELECT DISTINCT w.infrastructure_device_id FROM ranges r JOIN range_routers w USING (org_id, range_id)
        WHERE r.org_id = a.org_id AND r.address_space_id = a.address_space_id AND a.ip <<= r.cidr AND coalesce(w.polled_at, '-infinity') < a.claim_since
        ORDER BY 1) AS routers
FROM addresses a
WHERE a.claim_since IS NOT NULL AND NOT EXISTS (SELECT 1 FROM bindings b
    WHERE b.org_id = a.org_id AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.closed_at IS NULL);

GRANT SELECT ON range_routers, waiting_addresses TO panoptes_app;

-- +goose Down
DROP VIEW waiting_addresses;
DROP VIEW range_routers;
