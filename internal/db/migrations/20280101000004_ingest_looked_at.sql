-- How well each range was looked at, day by day, and when there was last a sign of anybody at each address.
-- Runs and the listings of routers only stay for two weeks, and devices expire. Without this, nobody could
-- say of an address that nobody was there for a month, and it can't be made up later.

-- +goose Up

-- A row for each day on which an eye covered all of a range by some method. It goes by the network and not by the
-- range: one that's made larger has no days yet. An address was looked at if the network has it, and "skipped" doesn't.
CREATE TABLE range_days (
    org_id           text    NOT NULL,
    address_space_id text    NOT NULL,
    cidr             cidr    NOT NULL,
    eye_id           text    NOT NULL,
    method           text    NOT NULL CHECK (method IN ('arp_sweep', 'ip_sweep')),
    day              date    NOT NULL, -- in UTC, as are the hours
    -- The hours in which a complete run began: bit 0 is from midnight to one o'clock. So the longest time without one
    -- can be told, and a run that's delivered twice or late changes nothing.
    hours            integer NOT NULL CHECK (hours BETWEEN 1 AND 16777215),
    -- Those of them in which something answered for others there, so that silence and answers say less.
    spoken_for       integer NOT NULL DEFAULT 0 CHECK (spoken_for & ~hours = 0),
    -- Those of them in which a run got no answer from anybody but the eye's gateway. The eye may be kept from the others.
    alone            integer NOT NULL DEFAULT 0 CHECK (alone & ~hours = 0),
    -- How many others answered, in the run that got the most. It stops at 1000.
    answered         integer NOT NULL CHECK (answered >= 0),
    -- What any of these runs left out. It counts as not looked at for all of the day.
    skipped          cidr[]  NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, address_space_id, cidr, eye_id, method, day),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);

-- The same for the ARP and neighbor caches of polled routers. A cache goes by its router and context, as in router_polls.
CREATE TABLE router_days (
    org_id                   text    NOT NULL,
    infrastructure_device_id text    NOT NULL,
    context                  text    NOT NULL DEFAULT '',
    day                      date    NOT NULL,
    hours                    integer NOT NULL CHECK (hours BETWEEN 1 AND 16777215),
    PRIMARY KEY (org_id, infrastructure_device_id, context, day),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- The last days, in UTC, with a sign of anybody at an IPv4 address in one of the ranges, whoever it was, and
-- whatever became of the device.
CREATE TABLE address_signs (
    org_id           text NOT NULL,
    address_space_id text NOT NULL,
    ip               inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    -- Somebody answered there, or was heard with it.
    seen_on          date,
    -- Something answered for it that answers for others as well. That can be in place of somebody, or of nobody.
    spoken_for_on    date,
    -- A router had it in its cache.
    listed_on        date,
    PRIMARY KEY (org_id, address_space_id, ip),
    CHECK (num_nonnulls(seen_on, spoken_for_on, listed_on) > 0)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON range_days, router_days, address_signs TO panoptes_app;

-- What's still known. ARP sweeps have what they left out for two weeks. Of other runs, that's gone after eight days,
-- and then they don't count. Who answered isn't known any more, only how many.
INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, spoken_for, alone, answered, skipped)
SELECT r.org_id, r.address_space_id, r.cidr, r.eye_id, r.method, (r.counted_from AT TIME ZONE 'UTC')::date, bit_or(h.hour),
    bit_or(CASE WHEN r.blanket_responder OR EXISTS (SELECT 1 FROM responders p WHERE p.org_id = r.org_id AND p.address_space_id = r.address_space_id
        AND p.kind = 'proxy_arp' AND p.target = r.target AND p.since <= r.counted_until) THEN h.hour ELSE 0 END),
    bit_or(CASE WHEN r.rows <= 1 THEN h.hour ELSE 0 END), least(max(r.rows), 1000),
    coalesce(array_agg(DISTINCT s.skipped) FILTER (WHERE s.skipped IS NOT NULL), '{}')
FROM collection_runs r LEFT JOIN arp_sweeps a ON r.method = 'arp_sweep' AND a.org_id = r.org_id AND a.snapshot_id = r.snapshot_id AND a.range_id = r.target
CROSS JOIN LATERAL (SELECT 1 << extract(hour FROM r.counted_from AT TIME ZONE 'UTC')::integer AS hour) h
LEFT JOIN LATERAL unnest(coalesce(a.skipped, r.skipped)) s (skipped) ON true
WHERE r.complete AND (a.snapshot_id IS NOT NULL OR NOT r.lists_dropped) AND r.target_kind = 'range' AND r.method IN ('arp_sweep', 'ip_sweep')
    AND r.address_space_id IS NOT NULL AND r.cidr IS NOT NULL
GROUP BY 1, 2, 3, 4, 5, 6;

INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours)
SELECT org_id, infrastructure_device_id, context, (polled_at AT TIME ZONE 'UTC')::date, bit_or(1 << extract(hour FROM polled_at AT TIME ZONE 'UTC')::integer)
FROM router_polls GROUP BY 1, 2, 3, 4;

INSERT INTO address_signs (org_id, address_space_id, ip, seen_on, listed_on)
SELECT s.org_id, s.address_space_id, s.ip, (max(s.seen) AT TIME ZONE 'UTC')::date, (max(s.listed) AT TIME ZONE 'UTC')::date
FROM (
    SELECT org_id, address_space_id, ip, last_observed AS seen, NULL::timestamptz AS listed FROM bindings
    UNION ALL SELECT org_id, address_space_id, ip, last_observed, NULL FROM binding_history
    UNION ALL SELECT org_id, address_space_id, ip, answered_at, NULL FROM address_probes
    UNION ALL SELECT org_id, address_space_id, ip, answered_at, NULL FROM address_answers
    UNION ALL SELECT org_id, address_space_id, ip, last_seen, NULL FROM virtual_gateways
    UNION ALL SELECT l.org_id, l.address_space_id, l.ip, NULL, coalesce(l.last_at, (SELECT max(p.polled_at) FROM router_polls p
        WHERE p.org_id = l.org_id AND p.infrastructure_device_id = l.infrastructure_device_id AND p.context = l.context), l.first_at) FROM router_listings l
) s
WHERE family(s.ip) = 4 AND coalesce(s.seen, s.listed) > now() - interval '97 days'
    AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = s.org_id AND r.address_space_id = s.address_space_id AND r.cidr >>= s.ip)
GROUP BY 1, 2, 3;

-- +goose Down
DROP TABLE address_signs;
DROP TABLE router_days;
DROP TABLE range_days;
