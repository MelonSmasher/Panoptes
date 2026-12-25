-- +goose Up

-- What the polled switches and routers say, and where that puts everyone else's devices.
-- Ingest writes all of this, from what eyes read over SNMP. Everything that hangs on
-- infrastructure_devices goes away with its row, and is worked out again when it comes back.

-- The newest complete snapshot of each table that a device has, as it arrived. When a switch
-- is wired differently, or its interfaces get other numbers, what it said is read again.
CREATE TABLE infrastructure_snapshots (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    method                   text        NOT NULL, -- such as snmp_fdb
    -- Some devices have a table for each VLAN or VRF: 'vlan 30', 'vrf guest'. '' for the only
    -- one there is.
    context                  text        NOT NULL DEFAULT '',
    eye_id                   text        NOT NULL,
    snapshot_id              text        NOT NULL,
    started_at               timestamptz NOT NULL,
    received_at              timestamptz NOT NULL, -- by the message bus
    -- It can't be made sense of before the device's interfaces have been read again.
    pending                  boolean     NOT NULL DEFAULT false,
    snapshot                 bytea       NOT NULL, -- a whole panoptes.envelope.v1.SnapshotChunk
    PRIMARY KEY (org_id, infrastructure_device_id, method, context),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- What a device says about itself, and how far ingest is with it. There's no row before it
-- has answered.
CREATE TABLE infrastructure_state (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    system_name              text        NOT NULL DEFAULT '', -- sysName, and so on
    description              text        NOT NULL DEFAULT '',
    location                 text        NOT NULL DEFAULT '',
    contact                  text        NOT NULL DEFAULT '',
    object_id                text        NOT NULL DEFAULT '',
    -- When each table was last read in full. Hosts are only looked for on a switch once its
    -- interfaces and its neighbors are known.
    system_at                timestamptz,
    interfaces_at            timestamptz,
    addresses_at             timestamptz,
    neighbors_at             timestamptz,
    forwarding_at            timestamptz,
    -- The newest of them all.
    answered_at              timestamptz NOT NULL,
    -- The switches that it shares LAGs with, as it knows them: [{"name": "…", "ip": "…"}]
    mlag_peers               jsonb       NOT NULL DEFAULT '[]',
    -- Hosts that turned up on it until then were there when it was first read, and aren't news.
    baseline_until           timestamptz,
    -- The name that the search index has for it.
    indexed_name             text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, infrastructure_device_id),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
) WITH (fillfactor = 70);

-- Its interfaces: ports, LAGs, VLAN interfaces and whatever else it lists.
CREATE TABLE infrastructure_interfaces (
    org_id                   text     NOT NULL,
    infrastructure_device_id text     NOT NULL,
    -- What everything else here calls it by. if_index can change when the device restarts.
    name                     text     NOT NULL CHECK (name <> ''),
    if_index                 bigint   NOT NULL,
    description              text     NOT NULL DEFAULT '',
    alias                    text     NOT NULL DEFAULT '', -- typed in by the device's administrator
    if_type                  bigint   NOT NULL,            -- an IANAifType number
    -- A cable goes in here. The others are LAGs, VLANs, tunnels and the like.
    physical                 boolean  NOT NULL,
    mac                      macaddr,
    admin_status             text     NOT NULL DEFAULT '', -- up, down, testing; '' if it doesn't say
    oper_status              text     NOT NULL DEFAULT '', -- up, down, lower_layer_down, …
    speed_bps                numeric  NOT NULL DEFAULT 0,
    mtu                      bigint   NOT NULL DEFAULT 0,
    -- The LAG that it's a member of, by name.
    lag                      text,
    -- The number of a LAG that it shares with another switch, which has the same number for it.
    mlag_id                  bigint,
    -- The VLAN that untagged frames join, and those that it carries.
    pvid                     integer,
    tagged_vlans             integer[] NOT NULL DEFAULT '{}',
    untagged_vlans           integer[] NOT NULL DEFAULT '{}',
    -- edge: hosts in the forwarding table are plugged in here, as far as anyone knows. uplink:
    -- they're somewhere behind another switch that's polled. unknown: it can't be told yet.
    role                     text      NOT NULL DEFAULT 'unknown' CHECK (role IN ('edge', 'uplink', 'unknown')),
    -- override: an administrator says so, in port_overrides. neighbor: a polled switch announces
    -- itself there. address: a polled switch's own MAC is in the table there. waiting: it's
    -- unknown because something hasn't been read yet. '': nothing says that it's an uplink.
    role_reason              text      NOT NULL DEFAULT 'waiting' CHECK (role_reason IN ('', 'override', 'neighbor', 'address', 'waiting')),
    -- The polled device that it leads to, if that's the reason.
    leads_to                 text,
    PRIMARY KEY (org_id, infrastructure_device_id, name),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, leads_to) REFERENCES infrastructure_devices ON DELETE SET NULL (leads_to)
);
CREATE INDEX infrastructure_interfaces_mac ON infrastructure_interfaces (org_id, mac) WHERE mac IS NOT NULL;
CREATE INDEX infrastructure_interfaces_leads_to ON infrastructure_interfaces (org_id, leads_to) WHERE leads_to IS NOT NULL;

CREATE TABLE infrastructure_vlans (
    org_id                   text    NOT NULL,
    infrastructure_device_id text    NOT NULL,
    vlan                     integer NOT NULL CHECK (vlan BETWEEN 1 AND 4094),
    name                     text    NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, infrastructure_device_id, vlan),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- The addresses on its own interfaces.
CREATE TABLE infrastructure_addresses (
    org_id                   text    NOT NULL,
    infrastructure_device_id text    NOT NULL,
    address_space_id         text    NOT NULL,
    ip                       inet    NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    if_index                 bigint  NOT NULL,
    prefix_length            integer CHECK (prefix_length BETWEEN 0 AND 128), -- NULL: it doesn't say
    PRIMARY KEY (org_id, infrastructure_device_id, address_space_id, ip),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE INDEX infrastructure_addresses_ip ON infrastructure_addresses (org_id, address_space_id, ip);

-- Who announces themselves on its ports, over LLDP or CDP. Those that have gone quiet stay for
-- a while. All of it is text that other machines sent: it's never to be trusted as markup.
CREATE TABLE infrastructure_neighbors (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    port                     text        NOT NULL,
    protocol                 text        NOT NULL CHECK (protocol IN ('lldp', 'cdp')),
    -- What the neighbor goes by: its chassis's MAC, for most.
    neighbor                 text        NOT NULL,
    remote_port              text        NOT NULL,
    remote_port_description  text        NOT NULL DEFAULT '',
    mac                      macaddr,
    system_name              text        NOT NULL DEFAULT '',
    description              text        NOT NULL DEFAULT '',
    capabilities             text[]      NOT NULL DEFAULT '{}', -- bridge, router, telephone, wlan_access_point, …
    addresses                inet[]      NOT NULL DEFAULT '{}', -- to manage it at
    first_seen               timestamptz NOT NULL,
    last_seen                timestamptz NOT NULL,
    -- It was there the last time that anyone looked.
    current                  boolean     NOT NULL,
    -- The device it is, if that's one that's polled, and which of its interfaces.
    remote_device_id         text,
    remote_interface         text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    FOREIGN KEY (org_id, remote_device_id) REFERENCES infrastructure_devices ON DELETE SET NULL (remote_device_id),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX infrastructure_neighbors_remote ON infrastructure_neighbors (org_id, remote_device_id) WHERE remote_device_id IS NOT NULL;

-- When a switch's forwarding tables were read, and which MAC addresses they had on which port,
-- from which reading to which. Nothing is written for one that's still there: its last_at is
-- NULL, which stands for the newest reading of the table. These go back two days.
CREATE TABLE forwarding_polls (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL DEFAULT '', -- as in infrastructure_snapshots
    polled_at                timestamptz NOT NULL,
    received_at              timestamptz NOT NULL,
    PRIMARY KEY (org_id, infrastructure_device_id, context, polled_at),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);
CREATE INDEX forwarding_polls_time ON forwarding_polls (org_id, polled_at);
CREATE TABLE forwarding_runs (
    org_id                   text        NOT NULL,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL DEFAULT '',
    mac                      macaddr     NOT NULL,
    vlan                     integer     NOT NULL CHECK (vlan BETWEEN 0 AND 4094), -- 0: it doesn't say
    port                     text        NOT NULL, -- can be a member of a LAG
    first_at                 timestamptz NOT NULL,
    last_at                  timestamptz,
    PRIMARY KEY (org_id, infrastructure_device_id, context, mac, vlan, port, first_at),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE,
    CHECK (last_at >= first_at)
);
CREATE INDEX forwarding_runs_mac ON forwarding_runs (org_id, mac);
CREATE INDEX forwarding_runs_port ON forwarding_runs (org_id, infrastructure_device_id, port);

-- Where each MAC address is plugged in: one place in each VLAN that it's in. It stays after
-- the host has gone quiet, until it turns up somewhere else.
CREATE TABLE locations (
    org_id                   text        NOT NULL,
    mac                      macaddr     NOT NULL,
    -- 0 if it isn't known. Then it's the only location the address has.
    vlan                     integer     NOT NULL CHECK (vlan BETWEEN 0 AND 4094),
    infrastructure_device_id text        NOT NULL,
    -- The switch as a device in the inventory. It's still there when nobody polls it any more.
    switch_device_id         text        NOT NULL,
    port                     text        NOT NULL, -- never a member of a LAG: the LAG itself
    -- When it was first found there since it was last somewhere else.
    since                    timestamptz NOT NULL,
    -- The newest reading that had it there. While `current`, that's the switch's newest, and
    -- this can be behind: see infrastructure_state.forwarding_at.
    last_seen                timestamptz NOT NULL,
    current                  boolean     NOT NULL,
    PRIMARY KEY (org_id, mac, vlan),
    FOREIGN KEY (org_id, switch_device_id) REFERENCES devices,
    CHECK (last_seen >= since)
) WITH (fillfactor = 70);
CREATE INDEX locations_port ON locations (org_id, infrastructure_device_id, port);
CREATE INDEX locations_switch ON locations (org_id, switch_device_id);

CREATE TABLE location_history (
    org_id                   text        NOT NULL,
    mac                      macaddr     NOT NULL,
    vlan                     integer     NOT NULL,
    infrastructure_device_id text        NOT NULL,
    switch_device_id         text        NOT NULL,
    port                     text        NOT NULL,
    since                    timestamptz NOT NULL,
    last_seen                timestamptz NOT NULL,
    ended_at                 timestamptz NOT NULL,
    -- moved: it was found on another port, or left the VLAN. rewired: the port turned out to
    -- lead to another switch. removed: the switch isn't polled any more. retired: nobody has
    -- seen the device for long. infrastructure: the address is a polled device's own.
    end_reason               text        NOT NULL CHECK (end_reason IN ('moved', 'rewired', 'removed', 'retired', 'infrastructure')),
    PRIMARY KEY (org_id, mac, vlan, infrastructure_device_id, port, ended_at)
) PARTITION BY RANGE (ended_at);
CREATE INDEX location_history_port ON location_history (org_id, infrastructure_device_id, port, mac);
CREATE TABLE location_history_default PARTITION OF location_history DEFAULT;

-- For taking a router's addresses away from it.
CREATE INDEX addresses_router ON addresses (org_id, router_device_id) WHERE router_device_id IS NOT NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON infrastructure_snapshots, infrastructure_state, infrastructure_interfaces,
    infrastructure_vlans, infrastructure_addresses, infrastructure_neighbors, forwarding_polls, forwarding_runs, locations TO panoptes_app;
GRANT SELECT, INSERT ON location_history TO panoptes_app;

-- +goose Down
DROP INDEX addresses_router;
DROP TABLE location_history;
DROP TABLE locations;
DROP TABLE forwarding_runs;
DROP TABLE forwarding_polls;
DROP TABLE infrastructure_neighbors;
DROP TABLE infrastructure_addresses;
DROP TABLE infrastructure_vlans;
DROP TABLE infrastructure_interfaces;
DROP TABLE infrastructure_state;
DROP TABLE infrastructure_snapshots;
