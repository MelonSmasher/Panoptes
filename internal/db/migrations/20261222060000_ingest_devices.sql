-- +goose Up

-- The inventory: which devices there are, and which addresses they have or had. Ingest
-- works it out from what the eyes report, by the rules in internal/identity, and writes it
-- through internal/ingest/inventory. That package's comment says how to read these tables.
--
-- A jsonb column holds what only those rules read: nobody else should need to look inside,
-- except for bindings.sources.

-- One row per device, kept for good: a device that was merged or retired only changes its
-- status, because history, tags and old links still refer to it.
CREATE TABLE devices (
    org_id               text        NOT NULL REFERENCES organizations,
    device_id            text        NOT NULL CHECK (device_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    -- Goes up with every change to something the search index shows, together with an index
    -- trigger in the same transaction. Whoever changes a tag or a note does that too.
    version              bigint      NOT NULL CHECK (version > 0),
    -- mac: known by its MAC addresses. provisional: known only by an address that answered.
    -- infrastructure: polled, and has tables of its own.
    kind                 text        NOT NULL CHECK (kind IN ('mac', 'provisional', 'infrastructure')),
    status               text        NOT NULL CHECK (status IN ('active', 'stale', 'retired', 'merged')),
    status_at            timestamptz NOT NULL,
    -- Every MAC it has is one that its owner made up, as phones do.
    randomized           boolean     NOT NULL,
    -- Where the newest evidence of it was found, and when.
    site_id              text,
    site_at              timestamptz,
    first_seen           timestamptz NOT NULL,
    last_seen            timestamptz NOT NULL,
    -- When it last answered by itself. NULL: never, as far as anyone knows.
    last_confirmed_alive timestamptz,
    -- last_seen as of the last index trigger.
    indexed_last_seen    timestamptz NOT NULL,
    -- A provisional device that went quiet for so long that its address could have changed
    -- hands. No rule merges or promotes it.
    claim_broken         boolean     NOT NULL DEFAULT false,
    -- MACs that are in several address spaces at the same time, such as cloned ones.
    conflicts            jsonb       NOT NULL DEFAULT '[]',
    -- The device that this one is part of now.
    merged_into          text,
    -- What users say about it. Its tags are in device_tags, and its name is in device_names.
    known                boolean     NOT NULL DEFAULT false,
    notes                text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE SET NULL (site_id),
    FOREIGN KEY (org_id, merged_into) REFERENCES devices,
    CHECK ((status = 'merged') = (merged_into IS NOT NULL)),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX devices_last_seen ON devices (org_id, status, last_seen);
CREATE INDEX devices_merged_into ON devices (org_id, merged_into) WHERE merged_into IS NOT NULL;
CREATE INDEX devices_site ON devices (org_id, site_id) WHERE site_id IS NOT NULL;

-- The MAC addresses that devices own. Each belongs to one device, unless a user split a
-- cloned one by address space.
CREATE TABLE device_macs (
    org_id           text    NOT NULL,
    mac              macaddr NOT NULL,
    -- '': everywhere, except in the address spaces that have a row of their own.
    address_space_id text    NOT NULL DEFAULT '',
    device_id        text    NOT NULL,
    -- Who the MAC's block is registered to. '': nobody known, or a made-up MAC.
    vendor           text    NOT NULL DEFAULT '',
    -- What's known of the MAC in each address space.
    presence         jsonb   NOT NULL DEFAULT '[]',
    PRIMARY KEY (org_id, mac, address_space_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
CREATE INDEX device_macs_device ON device_macs (org_id, device_id);

-- The current name from each source, for each MAC of a device. Its primary name is the
-- newest from the best source that has one, in the order user, dhcp, mdns, netbios, rdns.
CREATE TABLE device_names (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    source           text        NOT NULL CHECK (source IN ('user', 'dhcp', 'mdns', 'netbios', 'rdns')),
    -- The MAC that the name came with, and where. All zeros and '' for names that belong to
    -- the device as a whole.
    mac              macaddr     NOT NULL DEFAULT '00:00:00:00:00:00',
    address_space_id text        NOT NULL DEFAULT '',
    name             text        NOT NULL CHECK (name <> ''),
    -- The eye that reported it, or '' for a name that a user set.
    reporter         text        NOT NULL DEFAULT '',
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    -- When the source last gave a different name.
    other_last_seen  timestamptz,
    PRIMARY KEY (org_id, device_id, source, mac, address_space_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);

CREATE TABLE device_tags (
    org_id     text        NOT NULL,
    device_id  text        NOT NULL,
    tag        text        NOT NULL CHECK (tag <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, device_id, tag),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
CREATE INDEX device_tags_tag ON device_tags (org_id, tag);

-- Where to look for a device that was merged into another. It's always one step: the new
-- device is never itself an old one.
CREATE TABLE device_aliases (
    org_id        text        NOT NULL,
    old_device_id text        NOT NULL,
    new_device_id text        NOT NULL,
    merged_at     timestamptz NOT NULL,
    PRIMARY KEY (org_id, old_device_id),
    FOREIGN KEY (org_id, old_device_id) REFERENCES devices,
    FOREIGN KEY (org_id, new_device_id) REFERENCES devices,
    CHECK (old_device_id <> new_device_id)
);
CREATE INDEX device_aliases_new ON device_aliases (org_id, new_device_id);

-- What each device says about itself when it asks for an address. It belongs to the MAC, so
-- that it stays with it when devices are merged or split. The name it gives is in
-- device_names, with the source dhcp.
CREATE TABLE dhcp_clients (
    org_id           text        NOT NULL,
    mac              macaddr     NOT NULL,
    address_space_id text        NOT NULL,
    vendor_class     text,                 -- option 60
    vendor_class_at  timestamptz,
    fingerprint      text,                 -- option 55, in the order it was sent: 1,3,6,15
    fingerprint_at   timestamptz,
    PRIMARY KEY (org_id, mac, address_space_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    CHECK ((vendor_class IS NULL) = (vendor_class_at IS NULL)),
    CHECK ((fingerprint IS NULL) = (fingerprint_at IS NULL))
);

-- The record of each address that something was seen at.
CREATE TABLE addresses (
    org_id                text        NOT NULL,
    address_space_id      text        NOT NULL,
    ip                    inet        NOT NULL,
    -- The last generation handed out here. It only ever goes up.
    generation            bigint      NOT NULL DEFAULT 0,
    -- The polled device that has this address on one of its own interfaces.
    router_device_id      text,
    -- A pending claim: something answers here, and nobody knows its MAC yet.
    claim_since           timestamptz,
    claim_last            timestamptz,
    claim_hold_until      timestamptz,
    claim_baseline        boolean     NOT NULL DEFAULT false,
    provisional_device_id text,
    -- The times when several hosts used the address, as long as they still matter, and when
    -- the last one ended: 'infinity' while it runs.
    contests              jsonb       NOT NULL DEFAULT '[]',
    contest_until         timestamptz,
    -- Reverse DNS lookups that no binding covers yet, those from inside a contest, and which
    -- ones have been applied.
    waiting_lookups       jsonb       NOT NULL DEFAULT '[]',
    apart_lookups         jsonb       NOT NULL DEFAULT '[]',
    applied_lookups       jsonb       NOT NULL DEFAULT '[]',
    PRIMARY KEY (org_id, address_space_id, ip),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, router_device_id) REFERENCES devices,
    FOREIGN KEY (org_id, provisional_device_id) REFERENCES devices,
    CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    CHECK (num_nulls(claim_since, claim_last, claim_hold_until) IN (0, 3)),
    CHECK (claim_since IS NULL OR provisional_device_id IS NULL)
);
CREATE INDEX addresses_claims ON addresses (org_id, claim_hold_until) WHERE claim_since IS NOT NULL;
CREATE INDEX addresses_contests ON addresses (org_id, contest_until) WHERE contest_until IS NOT NULL;
CREATE INDEX addresses_provisional ON addresses (org_id, provisional_device_id) WHERE provisional_device_id IS NOT NULL;

-- Who had an address, and from when to when. This table has the open bindings, and the
-- closed ones that evidence could still concern or that were the last of their kind: the
-- last at an address, or a device's last. The others move to binding_history.
CREATE TABLE bindings (
    org_id               text        NOT NULL,
    binding_id           text        NOT NULL,
    address_space_id     text        NOT NULL,
    ip                   inet        NOT NULL,
    -- NULL: it's a provisional device's, so nobody knows the MAC.
    mac                  macaddr,
    -- Other MACs that the same device used the address with.
    earlier_macs         macaddr[]   NOT NULL DEFAULT '{}',
    -- NULL: a virtual gateway address, which isn't a device's, or what's left of a provisional
    -- device from before it was merged.
    device_id            text,
    -- Enrichment results count only while the generation they were asked for is the open
    -- binding's. 0: it was over before it was known.
    generation           bigint      NOT NULL,
    opened_at            timestamptz NOT NULL,
    closed_at            timestamptz,          -- NULL: it's open
    close_reason         text,
    -- Several hosts are using the address right now, and this is the one it's credited to.
    contested            boolean     NOT NULL DEFAULT false,
    last_bound           timestamptz,          -- the newest evidence with the address and a MAC
    last_observed        timestamptz NOT NULL, -- the newest of any kind
    last_confirmed_alive timestamptz,          -- the newest direct answer
    -- The last evidence that its holder had the address.
    last_held            timestamptz NOT NULL GENERATED ALWAYS AS (coalesce(CASE WHEN mac IS NOT NULL THEN last_bound END, last_observed)) STORED,
    -- How often the slowest of its sources runs.
    source_interval      interval    NOT NULL,
    seen                 jsonb       NOT NULL DEFAULT '[]',
    -- Which method reported it, through which eye or switch, and when:
    -- [{"method": "arp_sweep", "reporter": "…", "first": "…", "last": "…"}]
    sources              jsonb       NOT NULL DEFAULT '[]',
    -- Each eye's newest reverse DNS lookup.
    lookups              jsonb       NOT NULL DEFAULT '[]',
    -- The time up to which evidence could still concern it. NULL while it's open.
    relevant_until       timestamptz,
    PRIMARY KEY (org_id, binding_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    CHECK (closed_at >= opened_at),
    CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
    CHECK ((closed_at IS NULL) = (relevant_until IS NULL)),
    CHECK (closed_at IS NULL OR NOT contested)
);
-- Who holds an address: at most one binding there is open.
CREATE UNIQUE INDEX bindings_open ON bindings (org_id, address_space_id, ip) WHERE closed_at IS NULL;
CREATE INDEX bindings_address ON bindings (org_id, address_space_id, ip, closed_at);
CREATE INDEX bindings_device ON bindings (org_id, device_id, closed_at);
CREATE INDEX bindings_archive ON bindings (org_id, relevant_until) WHERE closed_at IS NOT NULL;

-- Answers without a MAC, kept for as long as it isn't known whose they were.
CREATE TABLE address_answers (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    answered_at      timestamptz NOT NULL,
    method           text        NOT NULL,
    reporter         text        NOT NULL,
    site_id          text        NOT NULL DEFAULT '',
    source_interval  interval    NOT NULL,
    baseline         boolean     NOT NULL,
    hold_until       timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, answered_at, method, reporter)
) PARTITION BY RANGE (answered_at);
CREATE TABLE address_answers_default PARTITION OF address_answers DEFAULT;

-- Every use of an IPv4 address by a MAC, for as long as it takes to tell whether two hosts
-- share the address.
CREATE TABLE sightings (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    seen_at          timestamptz NOT NULL,
    mac              macaddr     NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, seen_at, mac)
) PARTITION BY RANGE (seen_at);
CREATE TABLE sightings_default PARTITION OF sightings DEFAULT;

-- The complete ARP sweeps of the last days, and the newest of each range.
CREATE TABLE arp_sweeps (
    org_id           text        NOT NULL,
    snapshot_id      text        NOT NULL,
    range_id         text        NOT NULL,
    address_space_id text        NOT NULL,
    cidr             cidr        NOT NULL,
    skipped          cidr[]      NOT NULL DEFAULT '{}',
    started_at       timestamptz NOT NULL,
    finished_at      timestamptz NOT NULL,
    PRIMARY KEY (org_id, snapshot_id)
);
CREATE INDEX arp_sweeps_space ON arp_sweeps (org_id, address_space_id, finished_at);
CREATE INDEX arp_sweeps_range ON arp_sweeps (org_id, range_id, started_at);

-- Which addresses an ARP sweep was scheduled for, and when. A change to a range, its
-- schedule, its eye or its exclusions ends one row and starts another.
CREATE TABLE arp_coverage (
    org_id           text        NOT NULL,
    range_id         text        NOT NULL,
    covered_from     timestamptz NOT NULL,
    covered_until    timestamptz,          -- NULL: it still is
    address_space_id text        NOT NULL,
    cidr             cidr        NOT NULL,
    skipped          cidr[]      NOT NULL DEFAULT '{}',
    sweep_interval   interval    NOT NULL,
    PRIMARY KEY (org_id, range_id, covered_from),
    CHECK (covered_until >= covered_from)
);
CREATE UNIQUE INDEX arp_coverage_current ON arp_coverage (org_id, range_id) WHERE covered_until IS NULL;
CREATE INDEX arp_coverage_space ON arp_coverage (org_id, address_space_id, covered_until);

-- What eyes hear devices offer: mDNS services, UPnP announcements and NetBIOS names. Probing
-- never changes these rows.
CREATE TABLE passive_services (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    protocol         text        NOT NULL CHECK (protocol IN ('mdns', 'upnp', 'netbios')),
    transport        text        NOT NULL CHECK (transport IN ('tcp', 'udp')),
    port             integer     NOT NULL CHECK (port BETWEEN 0 AND 65535),
    -- What tells several on one port apart: the mDNS service instance, or the USN of a UPnP
    -- announcement. '' for NetBIOS.
    instance         text        NOT NULL,
    -- The address it was announced for, whose holder at the time was this device.
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    -- The banner, for free-text search.
    data             text        NOT NULL,
    -- The search fields of the protocol, without its name in front: {"service": "_ipp._tcp",
    -- "name": "Front Desk Printer"}. Anything else in there is only for display.
    fields           jsonb       NOT NULL DEFAULT '{}',
    reporter         text        NOT NULL, -- the eye that heard it last
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    expires_at       timestamptz,          -- NULL: it doesn't end by itself
    PRIMARY KEY (org_id, device_id, protocol, port, transport, instance),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);
CREATE INDEX passive_services_expiry ON passive_services (org_id, expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX passive_services_instance ON passive_services (org_id, address_space_id, protocol, instance);

-- History, for the timeline. The rows never change.

CREATE TABLE binding_history (
    org_id               text        NOT NULL,
    binding_id           text        NOT NULL,
    address_space_id     text        NOT NULL,
    ip                   inet        NOT NULL,
    mac                  macaddr,
    earlier_macs         macaddr[]   NOT NULL,
    device_id            text,
    opened_at            timestamptz NOT NULL,
    closed_at            timestamptz NOT NULL,
    close_reason         text        NOT NULL,
    last_observed        timestamptz NOT NULL,
    last_confirmed_alive timestamptz,
    sources              jsonb       NOT NULL,
    lookups              jsonb       NOT NULL,
    PRIMARY KEY (org_id, binding_id, closed_at)
) PARTITION BY RANGE (closed_at);
CREATE INDEX binding_history_address ON binding_history (org_id, address_space_id, ip, closed_at);
CREATE INDEX binding_history_device ON binding_history (org_id, device_id, closed_at);
CREATE TABLE binding_history_default PARTITION OF binding_history DEFAULT;

-- Names that a source replaced or took back.
CREATE TABLE device_name_history (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    source           text        NOT NULL,
    mac              macaddr     NOT NULL,
    address_space_id text        NOT NULL,
    name             text        NOT NULL,
    reporter         text        NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, source, mac, address_space_id, name, last_seen)
) PARTITION BY RANGE (last_seen);
CREATE TABLE device_name_history_default PARTITION OF device_name_history DEFAULT;

CREATE TABLE passive_service_history (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    protocol         text        NOT NULL,
    transport        text        NOT NULL,
    port             integer     NOT NULL,
    instance         text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    data             text        NOT NULL,
    fields           jsonb       NOT NULL,
    reporter         text        NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    ended_at         timestamptz NOT NULL,
    end_reason       text        NOT NULL CHECK (end_reason IN ('goodbye', 'unanswered', 'expired')),
    PRIMARY KEY (org_id, device_id, protocol, port, transport, instance, ended_at)
) PARTITION BY RANGE (ended_at);
CREATE TABLE passive_service_history_default PARTITION OF passive_service_history DEFAULT;

-- The events log: every event, written with the change behind it and with its outbox row.
-- event is the panoptes.events.v1.Event as published. The columns are for finding it.
CREATE TABLE events (
    org_id      text        NOT NULL,
    event_id    text        NOT NULL,
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    type        text        NOT NULL CHECK (type <> ''), -- such as device.ip_changed
    -- The device it was about at the time. If that's been merged since, device_aliases says
    -- into which.
    device_id   text,
    baseline    boolean     NOT NULL DEFAULT false,
    event       bytea       NOT NULL,
    PRIMARY KEY (org_id, event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX events_time ON events (org_id, occurred_at);
CREATE INDEX events_device ON events (org_id, device_id, occurred_at);
CREATE TABLE events_default PARTITION OF events DEFAULT;

-- maintain_partitions keeps the partitions of one of the tables above, or of any other in
-- this schema that's partitioned by one timestamptz column and has a default partition: it
-- makes those for the current day or month and the next few, and drops those that ended more
-- than `keep` ago. It returns how many it made and dropped.
--
-- It runs as the table owner, because the application may not create or drop tables. It
-- doesn't wait long for a lock: whatever it doesn't get done can wait for the next time,
-- because it works ahead, and a row without a partition goes into the default one.
-- +goose StatementBegin
CREATE FUNCTION maintain_partitions(parent text, step text, keep interval) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '3s'
AS $$
DECLARE
    root     oid;
    key      name;
    width    interval;
    ahead    integer;
    suffix   text;
    lo       timestamptz;
    hi       timestamptz;
    child    text;
    changed  integer := 0;
BEGIN
    SELECT c.oid, a.attname INTO root, key
    FROM pg_class c
    JOIN pg_partitioned_table p ON p.partrelid = c.oid AND p.partstrat = 'r' AND p.partnatts = 1 AND p.partdefid <> 0
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = p.partattrs[0] AND a.atttypid = 'timestamptz'::regtype
    WHERE c.relnamespace = 'public'::regnamespace AND c.relname = parent
        AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user);
    IF root IS NULL THEN
        RAISE EXCEPTION 'maintain_partitions: % is not a table it can work on', parent;
    END IF;
    CASE step
        WHEN 'day' THEN width := '1 day'; ahead := 7; suffix := 'YYYYMMDD';
        WHEN 'month' THEN width := '1 month'; ahead := 2; suffix := 'YYYYMM';
        ELSE RAISE EXCEPTION 'maintain_partitions: step is day or month, not %', step;
    END CASE;
    -- A mistake here would throw history away.
    IF keep IS NULL OR keep < '7 days' THEN
        RAISE EXCEPTION 'maintain_partitions: keep at least 7 days, not %', keep;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('maintain_partitions ' || parent, 0));

    FOR n IN 0..ahead LOOP
        lo := date_trunc(step, now()) + n * width;
        hi := lo + width;
        child := parent || '_p' || to_char(lo, suffix);
        CONTINUE WHEN to_regclass(format('public.%I', child)) IS NOT NULL;
        -- Attaching a table takes a weaker lock on the parent than creating a partition does.
        EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', parent || '_default');
        EXECUTE format('CREATE TABLE public.%I (LIKE public.%I INCLUDING ALL)', child, parent);
        EXECUTE format('WITH moved AS (DELETE FROM public.%I WHERE %I >= %L AND %I < %L RETURNING *) INSERT INTO public.%I SELECT * FROM moved',
            parent || '_default', key, lo, key, hi, child);
        EXECUTE format('ALTER TABLE public.%I ATTACH PARTITION public.%I FOR VALUES FROM (%L) TO (%L)', parent, child, lo, hi);
        changed := changed + 1;
    END LOOP;

    FOR child IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = root AND starts_with(c.relname, parent || '_p')
            AND substr(c.relname, length(parent) + 3) ~ '^[0-9]+$'
    LOOP
        IF to_timestamp(substr(child, length(parent) + 3), suffix) + width <= now() - keep THEN
            EXECUTE format('DROP TABLE public.%I', child);
            changed := changed + 1;
        END IF;
    END LOOP;
    EXECUTE format('DELETE FROM public.%I WHERE %I < %L', parent || '_default', key, now() - keep);
    RETURN changed;
END
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION maintain_partitions FROM PUBLIC;
GRANT EXECUTE ON FUNCTION maintain_partitions TO panoptes_app;

GRANT SELECT, INSERT, UPDATE ON devices, device_aliases, dhcp_clients TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON device_macs, device_names, device_tags, addresses, bindings,
    arp_sweeps, arp_coverage, passive_services TO panoptes_app;
GRANT SELECT, INSERT, DELETE ON address_answers, sightings TO panoptes_app;
GRANT SELECT, INSERT ON binding_history, device_name_history, passive_service_history, events TO panoptes_app;

-- +goose Down
DROP FUNCTION maintain_partitions;
DROP TABLE events;
DROP TABLE passive_service_history;
DROP TABLE device_name_history;
DROP TABLE binding_history;
DROP TABLE passive_services;
DROP TABLE arp_coverage;
DROP TABLE arp_sweeps;
DROP TABLE sightings;
DROP TABLE address_answers;
DROP TABLE bindings;
DROP TABLE addresses;
DROP TABLE dhcp_clients;
DROP TABLE device_aliases;
DROP TABLE device_tags;
DROP TABLE device_names;
DROP TABLE device_macs;
DROP TABLE devices;
