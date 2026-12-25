-- +goose Up

-- How the poller of an infrastructure device reads it. A device without a row here isn't
-- polled, whatever its poller is.
CREATE TABLE infrastructure_snmp (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    port                     integer     NOT NULL DEFAULT 161 CHECK (port BETWEEN 1 AND 65535),
    -- Which tables it keeps things in. auto: the eye finds out.
    profile                  text        NOT NULL DEFAULT 'auto' CHECK (profile IN ('auto', 'standard', 'cisco-ios', 'extreme-exos')),
    -- A panoptes.enroll.v1.SnmpCredentials, encrypted with the installation's key for secrets.
    credentials              bytea       NOT NULL,
    -- What may be shown of it. The user and the protocols are only there for v3.
    version                  text        NOT NULL CHECK (version IN ('v2c', 'v3')),
    username                 text        NOT NULL DEFAULT '',
    auth_protocol            text        NOT NULL DEFAULT '',
    priv_protocol            text        NOT NULL DEFAULT '',
    -- How often to read it. NULL: the eye decides, by how the device is doing.
    -- Its interfaces and neighbors.
    topology_every           interval    CHECK (topology_every BETWEEN '1 minute' AND '30 days'),
    -- Its forwarding table.
    fdb_every                interval    CHECK (fdb_every BETWEEN '1 minute' AND '30 days'),
    -- Its ARP and IPv6 neighbor caches.
    neighbors_every          interval    CHECK (neighbors_every BETWEEN '1 minute' AND '30 days'),
    PRIMARY KEY (org_id, infrastructure_device_id),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK ((version = 'v3') = (username <> ''))
);

GRANT SELECT, INSERT, DELETE, UPDATE (port, profile, credentials, version, username, auth_protocol, priv_protocol,
    topology_every, fdb_every, neighbors_every) ON infrastructure_snmp TO panoptes_app;

ALTER TABLE infrastructure_vrfs
    -- What the router calls the VRF's SNMP context. Empty: the same as the VRF.
    ADD COLUMN snmp_context   text NOT NULL DEFAULT '',
    -- The community string that the router ties to the context, encrypted like the credentials.
    -- NULL: the device's own, with @ and the context after it.
    ADD COLUMN snmp_community bytea;
GRANT UPDATE (snmp_context, snmp_community) ON infrastructure_vrfs TO panoptes_app;

-- For the config of an eye.
CREATE INDEX infrastructure_devices_by_poller ON infrastructure_devices (org_id, poller_eye_id) WHERE poller_eye_id IS NOT NULL;

-- +goose Down
DROP INDEX infrastructure_devices_by_poller;
ALTER TABLE infrastructure_vrfs DROP COLUMN snmp_community, DROP COLUMN snmp_context;
DROP TABLE infrastructure_snmp;
