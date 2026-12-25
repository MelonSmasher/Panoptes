-- +goose Up

-- How each range is collected, and how often. NULL in an interval means never. What a kind of
-- range doesn't have, such as an ARP refresh of a routed one, is ignored: the view below says
-- what really runs.
ALTER TABLE ranges
    -- ARP sweeps of an attached range, IP sweeps of a routed one.
    ADD COLUMN sweep_every          interval  DEFAULT '30 minutes' CHECK (sweep_every BETWEEN '1 minute' AND '30 days'),
    -- Unicast ARP requests to the hosts that are known there.
    ADD COLUMN arp_refresh_every    interval  DEFAULT '5 minutes' CHECK (arp_refresh_every BETWEEN '1 minute' AND '30 days'),
    -- These are about the range's interface. If it has several ranges, the shortest counts.
    ADD COLUMN ipv6_probe_every     interval  DEFAULT '30 minutes' CHECK (ipv6_probe_every BETWEEN '1 minute' AND '30 days'),
    ADD COLUMN neighbor_table_every interval  DEFAULT '5 minutes' CHECK (neighbor_table_every BETWEEN '1 minute' AND '30 days'),
    -- What to listen for there, and how often to send the light queries that make hosts talk.
    ADD COLUMN listen               text[]    NOT NULL DEFAULT '{arp,dhcp,dhcpv6,mdns,ssdp,netbios,ndp,lldp,cdp}'
        CHECK (listen <@ '{arp,dhcp,dhcpv6,mdns,ssdp,netbios,ndp,lldp,cdp}'),
    ADD COLUMN ask_every            interval  DEFAULT '15 minutes' CHECK (ask_every BETWEEN '1 minute' AND '30 days'),
    -- Look up the names of its addresses: new ones after each sweep, and known ones daily.
    ADD COLUMN reverse_dns          boolean   NOT NULL DEFAULT true,
    -- The DNS servers that know them. Empty: the eye host's own.
    ADD COLUMN resolvers            inet[]    NOT NULL DEFAULT '{}' CHECK (cardinality(resolvers) <= 8),
    -- What a routed range is tried on, in this order, after an echo request. Empty: nothing.
    ADD COLUMN tcp_ports            integer[] NOT NULL DEFAULT '{22,80,443,445,3389,8080}'
        CHECK (cardinality(tcp_ports) <= 32 AND 1 <= ALL (tcp_ports) AND 65535 >= ALL (tcp_ports)),
    -- The most that one run may send to it. NULL: only the limits that it shares.
    ADD COLUMN packets_per_second   integer   CHECK (packets_per_second > 0);

GRANT UPDATE (sweep_every, arp_refresh_every, ipv6_probe_every, neighbor_table_every, listen, ask_every,
    reverse_dns, resolvers, tcp_ports, packets_per_second) ON ranges TO panoptes_app;

-- The most that the IP sweeps of all of an eye's routed ranges send together.
ALTER TABLE eyes ADD COLUMN routed_packets_per_second integer NOT NULL DEFAULT 1000
    CHECK (routed_packets_per_second BETWEEN 1 AND 100000);
GRANT UPDATE (routed_packets_per_second) ON eyes TO panoptes_app;

-- Which methods run on which range, and how often. Eyes are told what's in here, and ingest
-- judges by it what silence means. ipv6_probe and neighbor_table run once for each interface.
CREATE VIEW range_schedules WITH (security_invoker = true) AS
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
GRANT SELECT ON range_schedules TO panoptes_app;

-- Public address space that belongs to the organization. Routed ranges can only be in it, or
-- in private or shared address space, so that a typing mistake isn't swept on the internet.
CREATE TABLE owned_networks (
    org_id     text        NOT NULL REFERENCES organizations,
    cidr       cidr        NOT NULL,
    note       text        NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, cidr)
);
GRANT SELECT, INSERT, DELETE, UPDATE (note) ON owned_networks TO panoptes_app;

-- +goose Down
DROP TABLE owned_networks;
DROP VIEW range_schedules;
ALTER TABLE eyes DROP COLUMN routed_packets_per_second;
ALTER TABLE ranges
    DROP COLUMN sweep_every, DROP COLUMN arp_refresh_every, DROP COLUMN ipv6_probe_every,
    DROP COLUMN neighbor_table_every, DROP COLUMN listen, DROP COLUMN ask_every, DROP COLUMN reverse_dns,
    DROP COLUMN resolvers, DROP COLUMN tcp_ports, DROP COLUMN packets_per_second;
