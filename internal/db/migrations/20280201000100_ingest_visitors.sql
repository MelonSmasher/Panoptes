-- +goose Up

-- Networks that are for visitors, such as the guests' Wi-Fi. A mark is on a network and not on the range of one eye:
-- it goes for whoever looks at it.
CREATE TABLE visitor_networks (
    org_id             text        NOT NULL REFERENCES organizations,
    visitor_network_id text        NOT NULL CHECK (visitor_network_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    address_space_id   text        NOT NULL,
    cidr               cidr        NOT NULL,
    -- Its VLANs. A switch reports hosts by VLAN, before anybody knows their address.
    vlans              integer[]   NOT NULL DEFAULT '{}' CHECK (0 < ALL (vlans) AND 4095 > ALL (vlans)),
    -- Whether visitors are scanned there, and whether anybody asks what they're called.
    scan               boolean     NOT NULL DEFAULT false,
    ask_names          boolean     NOT NULL DEFAULT false,
    -- When somebody marked it. This stays, whatever is changed later: a device that was first seen before that has a
    -- history that nobody has agreed to lose.
    marked_at          timestamptz NOT NULL,
    -- When ingest has gone through the devices that were there already. NULL: it hasn't.
    reviewed_at        timestamptz,
    -- It isn't for visitors any more. Ingest makes ordinary devices of those that were seen there, and deletes the row.
    removed_at         timestamptz,
    PRIMARY KEY (org_id, visitor_network_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE UNIQUE INDEX visitor_networks_one ON visitor_networks (org_id, address_space_id, cidr) WHERE removed_at IS NULL;

-- The network for visitors that an address is in now, or NULL. A mark goes for everything in the network, so one mark
-- can cover the guests' VLANs of all buildings.
CREATE FUNCTION visitor_network(p_org text, p_space text, p_ip inet) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT v.visitor_network_id FROM visitor_networks v
    WHERE v.org_id = p_org AND v.address_space_id = p_space AND v.cidr >>= p_ip AND v.removed_at IS NULL
    ORDER BY masklen(v.cidr) DESC LIMIT 1
$$;

-- Whether a device is a visitor, for whoever leaves those out. One that means something to people isn't.
CREATE FUNCTION is_visitor(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND d.visitor_since IS NOT NULL) AND NOT is_kept(p_org, p_device)
$$;

GRANT SELECT, INSERT, UPDATE, DELETE ON visitor_networks TO panoptes_app;
GRANT EXECUTE ON FUNCTION visitor_network, is_visitor TO panoptes_app;

-- +goose Down
DROP FUNCTION is_visitor;
DROP FUNCTION visitor_network;
DROP TABLE visitor_networks;
