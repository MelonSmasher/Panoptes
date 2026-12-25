-- +goose Up

-- Machines that speak for others. What they say about others isn't evidence of them.
CREATE TABLE responders (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    -- proxy_arp: one MAC answers ARP for many addresses.
    -- reflector: it repeats what it hears in other networks over mDNS or SSDP.
    kind             text        NOT NULL CHECK (kind IN ('proxy_arp', 'reflector')),
    mac              macaddr     NOT NULL,
    -- Where it was noticed: the eye, and the range for a proxy or else the interface.
    eye_id           text        NOT NULL,
    target           text        NOT NULL,
    -- How many addresses it answered for the last time.
    addresses        integer     NOT NULL DEFAULT 1,
    since            timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, kind, mac),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);

-- What eyes heard lately about services. The mDNS records of one service can come in several
-- packets, so each packet is read together with what came before it. A goodbye is kept too, so
-- that an announcement from before it that arrives later doesn't bring the service back.
CREATE TABLE passive_records (
    org_id           text        NOT NULL,
    eye_id           text        NOT NULL,
    interface        text        NOT NULL,
    address_space_id text        NOT NULL,
    protocol         text        NOT NULL CHECK (protocol IN ('mdns', 'upnp')),
    -- The mDNS name, or the instance that a goodbye was for, in lower case.
    name             text        NOT NULL,
    -- The type of a DNS record. 0: a goodbye.
    type             integer     NOT NULL,
    -- The address, for the types that a name can have several of. Empty for the others.
    address          bytea       NOT NULL DEFAULT '',
    -- The host that an SRV record names, in lower case.
    host             text,
    record           bytea       NOT NULL DEFAULT '', -- a panoptes.envelope.v1.MdnsRecord
    heard_at         timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id, interface, protocol, name, type, address),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);
CREATE INDEX passive_records_host ON passive_records (org_id, eye_id, interface, host) WHERE host IS NOT NULL;
CREATE INDEX passive_records_goodbye ON passive_records (org_id, address_space_id, protocol, name) WHERE type = 0;
CREATE INDEX passive_records_expiry ON passive_records (org_id, expires_at);

-- The segments that DHCP servers were heard on. While one is learning, every server heard
-- there goes on its allowlist. That ends once one of them has been heard often enough.
CREATE TABLE dhcp_segments (
    org_id     text        NOT NULL,
    eye_id     text        NOT NULL,
    interface  text        NOT NULL,
    learning   boolean     NOT NULL DEFAULT true,
    learned_at timestamptz,
    PRIMARY KEY (org_id, eye_id, interface),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (learning = (learned_at IS NULL))
);

-- Every DHCP server heard on each segment, and whether it's supposed to be there.
CREATE TABLE dhcp_servers (
    org_id     text        NOT NULL,
    eye_id     text        NOT NULL,
    interface  text        NOT NULL,
    -- An address (DHCP option 54), or a DUID in hexadecimal (DHCPv6).
    server     text        NOT NULL CHECK (server <> ''),
    allowed    boolean     NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    times_seen bigint      NOT NULL DEFAULT 1,
    -- When dhcp.rogue_server was last sent about it.
    alerted_at timestamptz,
    PRIMARY KEY (org_id, eye_id, interface, server),
    FOREIGN KEY (org_id, eye_id, interface) REFERENCES dhcp_segments
);

GRANT SELECT, INSERT, UPDATE, DELETE ON responders, passive_records, dhcp_segments, dhcp_servers TO panoptes_app;

-- +goose Down
DROP TABLE dhcp_servers;
DROP TABLE dhcp_segments;
DROP TABLE passive_records;
DROP TABLE responders;
