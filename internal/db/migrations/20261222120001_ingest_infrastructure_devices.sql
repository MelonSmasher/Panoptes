-- +goose Up

-- The switches, routers and access points that are polled over SNMP. An administrator adds
-- them. How to poll one, with which credentials, is kept beside this table and not in it.
CREATE TABLE infrastructure_devices (
    org_id                   text        NOT NULL REFERENCES organizations,
    -- The ID that the eye's config and its snapshots call it by.
    infrastructure_device_id text        NOT NULL CHECK (infrastructure_device_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    name                     text        NOT NULL CHECK (name <> ''),
    -- Where its SNMP agent answers.
    address                  inet        NOT NULL CHECK (masklen(address) = CASE family(address) WHEN 4 THEN 32 ELSE 128 END),
    -- Hosts that are plugged into it belong to this site, and its global routing table is this
    -- address space.
    site_id                  text        NOT NULL,
    address_space_id         text        NOT NULL,
    -- The one eye that polls it. NULL: nobody does.
    poller_eye_id            text,
    -- Its place in the inventory, where it's a device like any other. Ingest fills this in when
    -- the first snapshot arrives.
    device_id                text,
    created_at               timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, infrastructure_device_id),
    UNIQUE (org_id, name),
    UNIQUE (org_id, address_space_id, address),
    UNIQUE (org_id, device_id),
    FOREIGN KEY (org_id, site_id) REFERENCES sites,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, poller_eye_id) REFERENCES eyes,
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);

-- Which address space each VRF of a router is, besides the global one. Whatever a router says
-- about a VRF that isn't in here is left out.
CREATE TABLE infrastructure_vrfs (
    org_id                   text NOT NULL,
    infrastructure_device_id text NOT NULL,
    vrf                      text NOT NULL CHECK (vrf <> ''), -- its name on the router
    address_space_id         text NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, vrf),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);

-- What an administrator says about a port, over what the topology says. Normally the hosts in
-- a switch's forwarding table are only believed to be plugged in there on ports that don't
-- lead to another polled switch.
CREATE TABLE port_overrides (
    org_id                   text NOT NULL,
    infrastructure_device_id text NOT NULL,
    port                     text NOT NULL CHECK (port <> ''), -- the interface's name on the device
    -- edge: hosts are plugged in here, whatever else is. uplink: they aren't, whatever it looks
    -- like.
    treat_as                 text NOT NULL CHECK (treat_as IN ('edge', 'uplink')),
    PRIMARY KEY (org_id, infrastructure_device_id, port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

GRANT SELECT, INSERT, DELETE, UPDATE (name, address, site_id, address_space_id, poller_eye_id, device_id)
    ON infrastructure_devices TO panoptes_app;
GRANT SELECT, INSERT, DELETE, UPDATE (address_space_id) ON infrastructure_vrfs TO panoptes_app;
GRANT SELECT, INSERT, DELETE, UPDATE (treat_as) ON port_overrides TO panoptes_app;

-- +goose Down
DROP TABLE port_overrides;
DROP TABLE infrastructure_vrfs;
DROP TABLE infrastructure_devices;
