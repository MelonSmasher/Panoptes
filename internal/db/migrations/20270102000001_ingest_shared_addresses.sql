-- Which devices use an address together right now. The ones with two or more such addresses in common are mostly one
-- machine with two network cards in one network.

-- +goose Up
CREATE VIEW shared_addresses AS
    SELECT b.org_id, b.address_space_id, b.ip, b.device_id AS holder_device_id, o.device_id AS other_device_id,
        min(o.opened_at) AS since, max(o.last_held) AS last_seen
    FROM bindings b JOIN bindings o ON o.org_id = b.org_id AND o.address_space_id = b.address_space_id AND o.ip = b.ip
        AND o.close_reason = 'contested' AND o.device_id <> b.device_id AND o.last_held > b.last_held - interval '1 day'
    WHERE b.closed_at IS NULL AND b.contested AND b.device_id IS NOT NULL
    GROUP BY b.org_id, b.address_space_id, b.ip, b.device_id, o.device_id;
GRANT SELECT ON shared_addresses TO panoptes_app;

-- +goose Down
DROP VIEW shared_addresses;
