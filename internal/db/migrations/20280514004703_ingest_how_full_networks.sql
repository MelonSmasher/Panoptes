-- +goose Up

-- The networks that each DHCP server gives out addresses in, as it said last (see docs/dhcp-leases.md).
CREATE TABLE dhcp_scopes (
    org_id    text        NOT NULL,
    server_id text        NOT NULL,
    network   cidr        NOT NULL,
    -- What it gives out, from the first address to the last. Some in between can be left out.
    first_ip  inet        NOT NULL,
    last_ip   inet        NOT NULL,
    -- false: it's switched off there.
    active    boolean     NOT NULL,
    -- A failover pair: each of the two counts for the whole network. Without one, each server only counts what it gives out itself.
    paired    boolean     NOT NULL,
    in_use    integer     NOT NULL CHECK (in_use >= 0),
    free      integer     NOT NULL CHECK (free >= 0),
    reserved  integer     NOT NULL CHECK (reserved >= 0),
    -- When it said so, by our clock.
    read_at   timestamptz NOT NULL,
    PRIMARY KEY (org_id, server_id, network),
    FOREIGN KEY (org_id, server_id) REFERENCES lease_servers ON DELETE CASCADE
);

-- Every network once, however many servers give out addresses there. Those that are switched off don't count.
CREATE VIEW dhcp_networks WITH (security_invoker = true) AS
    SELECT org_id, address_space_id, network, min(first_ip) FILTER (WHERE counts) AS first_ip, max(last_ip) FILTER (WHERE counts) AS last_ip,
        sum(in_use) FILTER (WHERE counts) AS in_use, sum(free) FILTER (WHERE counts) AS free, sum(reserved) FILTER (WHERE counts) AS reserved,
        max(read_at) AS read_at, array_agg(server_id ORDER BY server_id) AS servers
    FROM (SELECT c.*, s.address_space_id, NOT bool_or(c.paired) OVER (PARTITION BY c.org_id, s.address_space_id, c.network)
            -- Of a pair, whoever was heard last.
            OR 1 = row_number() OVER (PARTITION BY c.org_id, s.address_space_id, c.network ORDER BY c.paired DESC, c.read_at DESC, c.server_id) AS counts
        FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id) WHERE c.active AND s.removed_at IS NULL) x
    GROUP BY org_id, address_space_id, network;

-- The most that was in use on each day, in UTC, and what was free then.
CREATE TABLE dhcp_scope_days (
    org_id           text    NOT NULL,
    address_space_id text    NOT NULL,
    network          cidr    NOT NULL,
    day              date    NOT NULL,
    in_use           integer NOT NULL,
    free             integer NOT NULL,
    PRIMARY KEY (org_id, address_space_id, network, day),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);

-- The networks that people were told are nearly full, until they have room again.
CREATE TABLE dhcp_scopes_full (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    network          cidr        NOT NULL,
    since            timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, network),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON dhcp_scopes, dhcp_scope_days, dhcp_scopes_full TO panoptes_app;
GRANT SELECT ON dhcp_networks TO panoptes_app;

-- Whoever hears of an eye that's offline hears of this too, over the same channels, until they choose otherwise. If nobody does,
-- every channel gets it. It goes for all sites, because a network needn't be at one.
INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites)
    SELECT c.org_id, 'dhcp_full', c.channel_id, true FROM notification_channels c
    WHERE c.deleted_at IS NULL AND (EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.org_id = c.org_id AND s.channel_id = c.channel_id AND s.trigger = 'eye_offline')
        OR NOT EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.org_id = c.org_id AND s.trigger = 'eye_offline'))
    ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM notification_subscriptions WHERE trigger = 'dhcp_full';
DROP TABLE dhcp_scopes_full, dhcp_scope_days;
DROP VIEW dhcp_networks;
DROP TABLE dhcp_scopes;
