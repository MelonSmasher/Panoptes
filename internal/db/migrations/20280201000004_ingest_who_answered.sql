-- Which addresses answered which eye, and which ones each router had, day by day. address_signs only has the
-- last day of each address, whoever it was that noticed. So nobody could tell later whether a router
-- knows somebody who never answers an eye, which is how an eye that's kept from others gives itself away.

-- +goose Up

-- 256 addresses in a row, whatever range they're in. Bit 0 is the first of them: get_bit(hosts, 7) is for .7. There's only
-- a row if there was somebody. So a router that was read on a day (router_days) and has no row knew nobody there.
CREATE TABLE eye_answers (
    org_id           text     NOT NULL,
    address_space_id text     NOT NULL,
    net              cidr     NOT NULL CHECK (family(net) = 4 AND masklen(net) = 24),
    eye_id           text     NOT NULL,
    -- An answer to one of the eye's questions, by its method. heard: a packet, or the eye's own computer knew it.
    -- spoken_for: something answered that answers for others as well.
    how              text     NOT NULL CHECK (how IN ('arp_sweep', 'arp_refresh', 'ip_sweep', 'heard', 'spoken_for')),
    day              date     NOT NULL, -- in UTC. An answer to a sweep is on the day that the sweep began, as in range_days.
    hosts            bit(256) NOT NULL,
    PRIMARY KEY (org_id, address_space_id, net, eye_id, how, day),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);

CREATE TABLE router_answers (
    org_id                   text     NOT NULL,
    address_space_id         text     NOT NULL,
    net                      cidr     NOT NULL CHECK (family(net) = 4 AND masklen(net) = 24),
    infrastructure_device_id text     NOT NULL,
    context                  text     NOT NULL DEFAULT '',
    -- learned: from the network. entered: by hand, so it says nothing about who's there. own: the router's.
    -- Some routers have their own addresses in their caches as if they had been entered. Those are in both.
    how                      text     NOT NULL CHECK (how IN ('learned', 'entered', 'own')),
    day                      date     NOT NULL,
    hosts                    bit(256) NOT NULL,
    PRIMARY KEY (org_id, address_space_id, net, infrastructure_device_id, context, how, day),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- Those of the hours whose answers are all in the tables above. In the others, somebody who isn't there may
-- have answered all the same.
ALTER TABLE range_days ADD COLUMN named integer NOT NULL DEFAULT 0 CHECK (named & ~hours = 0);
ALTER TABLE router_days ADD COLUMN named integer NOT NULL DEFAULT 0 CHECK (named & ~hours = 0);

-- An eye can be moved to another network that has the same addresses. Then the days before say nothing about this one.
-- That can be told from where it was, as site/interface, from the MAC addresses of its gateways, and best of all from a
-- sample of the MAC addresses that answered. It's the 16 smallest of their hashes, so two days with the same devices have
-- nearly the same sample, and two networks have nothing in common.
ALTER TABLE range_days ADD COLUMN places text[] NOT NULL DEFAULT '{}';
ALTER TABLE range_days ADD COLUMN gateways macaddr[] NOT NULL DEFAULT '{}';
ALTER TABLE range_days ADD COLUMN sample integer[] NOT NULL DEFAULT '{}';

-- Somebody asked DHCP for the address, or was given it. So it's in DHCP's part, or was.
ALTER TABLE address_signs ADD COLUMN dhcp_on date;
-- A router had an entry for it that somebody had made by hand, and whose MAC address that is. It counts as listed as well.
ALTER TABLE address_signs ADD COLUMN entered_on date;
ALTER TABLE address_signs ADD COLUMN entered_mac macaddr;
ALTER TABLE address_signs DROP CONSTRAINT address_signs_check;
ALTER TABLE address_signs ADD CONSTRAINT address_signs_some CHECK (num_nonnulls(seen_on, spoken_for_on, listed_on, dhcp_on, entered_on) > 0);

-- Who asked by ARP who has an address, and when last. Others go on asking for a server that was switched off before
-- anybody looked. It has up to 5 of them for each address, and up to 21 addresses for each of them: whoever has that many
-- goes through all addresses, and says nothing about any.
CREATE TABLE address_askers (
    org_id           text    NOT NULL,
    address_space_id text    NOT NULL,
    ip               inet    NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    mac              macaddr NOT NULL,
    asked_on         date    NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, mac)
);
CREATE INDEX address_askers_mac ON address_askers (org_id, address_space_id, mac);

-- The routers that a DHCP server gives to its clients on an eye's interface. All of them have to be read before
-- anybody can say what routers know about the network.
CREATE TABLE dhcp_gateways (
    org_id    text NOT NULL,
    eye_id    text NOT NULL,
    interface text NOT NULL,
    ip        inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    named_on  date NOT NULL, -- the last day
    PRIMARY KEY (org_id, eye_id, interface, ip),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);

GRANT SELECT, INSERT, UPDATE, DELETE ON eye_answers, router_answers, address_askers, dhcp_gateways TO panoptes_app;

-- What's still known, which isn't all: of each binding, when each eye noticed it first and last, by each method. Runs don't
-- say who answered. So no hour of these days is in "named".
INSERT INTO eye_answers (org_id, address_space_id, net, eye_id, how, day, hosts)
SELECT s.org_id, s.address_space_id, set_masklen(s.ip, 24)::cidr, s.eye_id, s.how, (s.at AT TIME ZONE 'UTC')::date,
    bit_or(set_bit(0::bit(256), split_part(host(s.ip), '.', 4)::integer, 1))
FROM (
    SELECT b.org_id, b.address_space_id, b.ip, x ->> 'reporter' AS eye_id, t.at::timestamptz AS at,
        CASE WHEN x ->> 'method' IN ('arp_sweep', 'arp_refresh', 'ip_sweep') THEN x ->> 'method' ELSE 'heard' END AS how
    FROM (SELECT org_id, address_space_id, ip, sources FROM bindings UNION ALL SELECT org_id, address_space_id, ip, sources FROM binding_history) b
    CROSS JOIN LATERAL jsonb_array_elements(b.sources) x CROSS JOIN LATERAL (VALUES (x ->> 'first'), (x ->> 'last')) t (at)
    UNION ALL
    SELECT org_id, address_space_id, ip, reporter, answered_at, CASE WHEN method IN ('arp_sweep', 'arp_refresh', 'ip_sweep') THEN method ELSE 'heard' END FROM address_answers
) s
WHERE family(s.ip) = 4 AND s.at > now() - interval '400 days' AND EXISTS (SELECT 1 FROM eyes e WHERE e.org_id = s.org_id AND e.eye_id = s.eye_id)
    AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = s.org_id AND r.address_space_id = s.address_space_id AND r.cidr >>= s.ip)
GROUP BY 1, 2, 3, 4, 5, 6;

-- A listing says from when to when the router had it, so it was there on every day in between on which the cache was read.
INSERT INTO router_answers (org_id, address_space_id, net, infrastructure_device_id, context, how, day, hosts)
SELECT l.org_id, l.address_space_id, set_masklen(l.ip, 24)::cidr, l.infrastructure_device_id, l.context, 'learned', (p.polled_at AT TIME ZONE 'UTC')::date,
    bit_or(set_bit(0::bit(256), split_part(host(l.ip), '.', 4)::integer, 1))
FROM router_listings l
JOIN router_polls p ON p.org_id = l.org_id AND p.infrastructure_device_id = l.infrastructure_device_id AND p.context = l.context
    AND p.polled_at >= l.first_at AND (l.last_at IS NULL OR p.polled_at <= l.last_at)
WHERE family(l.ip) = 4 AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = l.org_id AND r.address_space_id = l.address_space_id AND r.cidr >>= l.ip)
GROUP BY 1, 2, 3, 4, 5, 7;

-- +goose Down
DROP TABLE dhcp_gateways;
DROP TABLE address_askers;
DELETE FROM address_signs WHERE num_nonnulls(seen_on, spoken_for_on, listed_on) = 0;
ALTER TABLE address_signs DROP CONSTRAINT address_signs_some;
ALTER TABLE address_signs ADD CONSTRAINT address_signs_check CHECK (num_nonnulls(seen_on, spoken_for_on, listed_on) > 0);
ALTER TABLE address_signs DROP COLUMN entered_mac;
ALTER TABLE address_signs DROP COLUMN entered_on;
ALTER TABLE address_signs DROP COLUMN dhcp_on;
ALTER TABLE range_days DROP COLUMN places;
ALTER TABLE range_days DROP COLUMN sample;
ALTER TABLE range_days DROP COLUMN gateways;
ALTER TABLE router_days DROP COLUMN named;
ALTER TABLE range_days DROP COLUMN named;
DROP TABLE router_answers;
DROP TABLE eye_answers;
