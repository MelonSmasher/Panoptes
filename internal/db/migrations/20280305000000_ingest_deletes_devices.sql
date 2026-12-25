-- +goose Up

-- Deleting a device for real. Only the function delete_device can do that: one device each time, after it has looked for itself
-- whether that one may go, and not without leaving a note that the application can't remove. The application still can't
-- take anything else out of the history. internal/ingest/deletion says how it all works.
--
-- That keeps mistakes from doing harm. Against somebody who has taken over the application, it does less: they could make
-- themselves an administrator, or say that nobody has seen a device for years. They can still only delete whole devices, one
-- by one, and each leaves its note.

-- What becomes of the rows t of each table: t.org_id is always $1, and the condition says which ones. Only migrations write
-- this. delete_device runs what's in it with the owner's rights, so nobody else may ever write to it.
CREATE TABLE device_stores (
    table_name text    NOT NULL,
    -- goes: the rows are deleted. changes: they're about something else, and lose what they say about the device. A table can
    -- have rows of both kinds.
    fate       text    NOT NULL CHECK (fate IN ('goes', 'changes')),
    -- The higher ones come later: others are found by them, or triggers write to them.
    place      integer NOT NULL,
    condition  text    NOT NULL,
    -- What an UPDATE sets, for those that change.
    changes    text    NOT NULL CHECK ((changes = '') = (fate = 'goes')),
    PRIMARY KEY (table_name, fate)
);
GRANT SELECT ON device_stores TO panoptes_app;

-- Whether devices can be deleted at all, by themselves or by administrators, and how long they stay after they were last
-- seen. Both are off until somebody turns them on, and so they are without a row. The checks are there so
-- that a mistake in the settings can't make last week's devices go.
CREATE TABLE deletion_settings (
    org_id          text        PRIMARY KEY REFERENCES organizations,
    by_age          boolean     NOT NULL DEFAULT false,
    by_hand         boolean     NOT NULL DEFAULT false,
    kept_days       integer     NOT NULL DEFAULT 730 CHECK (kept_days >= 180),
    randomized_days integer     NOT NULL DEFAULT 180 CHECK (randomized_days >= 90),
    set_at          timestamptz NOT NULL
);
GRANT SELECT, INSERT, UPDATE, DELETE ON deletion_settings TO panoptes_app;

-- On which days somebody was watching at a site, by the hours in which all eyes there were heard of: bit 0 is from midnight to one
-- o'clock, in UTC. How long nobody has seen a device only counts on such days. Otherwise, everybody would go after an eye was
-- broken for months, before it has had a look. Each eye can have networks that no other one sees, so one that's broken stops
-- this for its site until it's repaired or revoked. Nobody knows this of the time before, so that doesn't count.
CREATE TABLE watched_days (
    org_id  text    NOT NULL,
    site_id text    NOT NULL,
    day     date    NOT NULL,
    hours   integer NOT NULL CHECK (hours BETWEEN 1 AND 16777215),
    PRIMARY KEY (org_id, site_id, day),
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON watched_days TO panoptes_app;

-- Two devices of which one has had something that's the other's now: somebody has split one, or a rule has given a MAC address to
-- the other. A backup from before that has it all in one device. So if one of them is deleted, a restore brings that back, and
-- nobody may delete it again without asking: the other one's history would go too. Each pair is here both ways.
CREATE TABLE parted_devices (
    org_id          text NOT NULL,
    device_id       text NOT NULL,
    -- A dash: it's not known who. A dash with a digest behind it: they're deleted.
    other_device_id text NOT NULL,
    PRIMARY KEY (org_id, device_id, other_device_id)
);
CREATE INDEX parted_devices_other ON parted_devices (org_id, other_device_id);
GRANT SELECT, INSERT ON parted_devices TO panoptes_app;
INSERT INTO parted_devices (org_id, device_id, other_device_id)
    SELECT DISTINCT x.org_id, y.a, y.b FROM (
        SELECT org_id, device_id AS a, other_device_id AS b FROM device_decisions WHERE kind = 'split' AND undone_at IS NULL
        UNION SELECT f.org_id, i.device_id, m.device_id FROM infrastructure_former_macs f JOIN infrastructure_devices i USING (org_id, infrastructure_device_id) JOIN device_macs m ON m.org_id = f.org_id AND m.mac = f.mac AND m.device_id <> i.device_id
    ) x CROSS JOIN LATERAL (VALUES (x.a, x.b), (x.b, x.a)) y (a, b);

-- That a device was deleted: its ID and nothing else of it. The search index goes by the version. The application can only
-- note down that it has written the ID down elsewhere too.
CREATE TABLE deleted_devices (
    org_id      text        NOT NULL,
    device_id   text        NOT NULL,
    version     bigint      NOT NULL,
    -- When it was first and last seen, for as long as something is left to do about it. The events of others that name it are from
    -- that time.
    seen_from   timestamptz,
    seen_until  timestamptz,
    -- It was a network device once, so the moves of others can name it.
    was_gear    boolean     NOT NULL DEFAULT false,
    -- Set for one that was a part of another device.
    part_of     text,
    -- age: nobody had seen it for long. hand: somebody said so. again: a restore had brought it back.
    how         text        NOT NULL CHECK (how IN ('age', 'hand', 'again')),
    deleted_by  text,
    deleted_at  timestamptz NOT NULL,
    -- How many rows went or changed, by table.
    took        jsonb       NOT NULL DEFAULT '{}',
    -- When what others had still been writing about it was looked for, an hour later, and once more after a week: a role that
    -- was behind can write something that late. NULL: not yet.
    swept_at    timestamptz,
    swept_again_at timestamptz,
    -- When its ID was written down outside of the database. NULL: not yet, or it needn't be.
    recorded_at timestamptz,
    -- A backup from before can have it as one with a device that stays, so a restore can bring it back (would_return). parted: it
    -- couldn't be told from the backup, so its ID is never written down.
    returns     boolean     NOT NULL DEFAULT false,
    parted      boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, device_id)
);
CREATE INDEX deleted_devices_age ON deleted_devices (org_id, deleted_at);
CREATE INDEX deleted_devices_parts ON deleted_devices (org_id, part_of) WHERE part_of IS NOT NULL;
CREATE INDEX deleted_devices_unswept ON deleted_devices (org_id, deleted_at) WHERE swept_again_at IS NULL;
CREATE INDEX deleted_devices_unrecorded ON deleted_devices (org_id, deleted_at) WHERE recorded_at IS NULL AND how = 'hand' AND NOT parted;
GRANT SELECT, UPDATE (recorded_at) ON deleted_devices TO panoptes_app;

-- Which MAC addresses were deleted lately, as hashes with a key. An eye's outbox can be a week behind, and what it saw
-- before the deletion mustn't bring the device back. Nobody can read either of these: deleted_among answers for MAC
-- addresses that somebody has already.
CREATE TABLE deletion_keys (
    org_id text  PRIMARY KEY,
    key    bytea NOT NULL CHECK (octet_length(key) = 32)
);
CREATE TABLE deleted_macs (
    org_id     text        NOT NULL,
    hash       bytea       NOT NULL,
    deleted_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, hash)
);

-- +goose StatementBegin
CREATE FUNCTION deletion_hash(p_key bytea, p_mac macaddr) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp
AS $$ SELECT sha256(p_key || decode(replace(p_mac::text, ':', ''), 'hex')) $$;

-- Which of these MAC addresses were deleted within the last 7 days, and when.
CREATE FUNCTION deleted_among(p_org text, p_macs macaddr[]) RETURNS TABLE (mac macaddr, deleted_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m, d.deleted_at FROM (SELECT DISTINCT unnest(p_macs) AS m) x JOIN public.deletion_keys k ON k.org_id = p_org
        JOIN public.deleted_macs d ON d.org_id = p_org AND d.hash = public.deletion_hash(k.key, m) AND d.deleted_at > now() - interval '7 days'
$$;

-- A device with all that became a part of it, in order.
CREATE FUNCTION device_parts(p_org text, p_device text) RETURNS text[]
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT ARRAY(SELECT p_device UNION SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device
        UNION SELECT x.device_id FROM devices x WHERE x.org_id = p_org AND x.merged_into = p_device ORDER BY 1)
$$;

-- Whether one of these devices has had something that's another one's now, or the other way round.
CREATE FUNCTION is_parted(p_org text, p_parts text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$ SELECT EXISTS (SELECT 1 FROM parted_devices p WHERE p.org_id = p_org AND p.device_id = ANY (p_parts) AND p.other_device_id <> ALL (p_parts)) $$;

-- Whether a restore can bring these devices back though somebody has deleted them, because a backup can have one of them as one with
-- a device that stays. After a merge that was undone, that only goes for backups from in between, and those can be told. And after a
-- restore, there can be backups that are newer than the one that was restored. What happened to a device until then is only known
-- there.
CREATE FUNCTION would_return(p_org text, p_parts text[]) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT is_parted(p_org, p_parts) OR EXISTS (SELECT 1 FROM device_decisions d WHERE d.org_id = p_org AND d.kind = 'merge' AND d.undone_at IS NOT NULL
        AND (d.device_id = ANY (p_parts)) <> (d.other_device_id = ANY (p_parts)))
        OR EXISTS (SELECT 1 FROM devices x JOIN restores r ON r.org_id = x.org_id AND x.first_seen <= r.restored_at WHERE x.org_id = p_org AND x.device_id = ANY (p_parts))
$$;

CREATE FUNCTION note_parted(p_org text, p_a text, p_b text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, public, pg_temp
AS $$
    INSERT INTO parted_devices (org_id, device_id, other_device_id) SELECT p_org, x.a, x.b FROM (VALUES (p_a, p_b), (p_b, p_a)) x (a, b)
        WHERE x.a <> '-' ON CONFLICT DO NOTHING
$$;

-- Notes down that a MAC address has left a device, whoever has decided that. It runs at the end of the transaction, when everything
-- else about the two is as it should be. A merge and its undo aren't meant: after a restore, one of the two is a part of the other,
-- and that can be told from there.
CREATE FUNCTION mac_left() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    b     text;
    found boolean := false;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = OLD.org_id AND d.device_id = OLD.device_id) THEN
        RETURN NULL; -- it was deleted
    END IF;
    -- If the row is gone, the MAC address can have others by now, in single address spaces.
    FOR b IN SELECT DISTINCT m.device_id FROM device_macs m WHERE m.org_id = OLD.org_id AND m.mac = OLD.mac AND (TG_OP = 'DELETE' OR m.address_space_id = OLD.address_space_id) LOOP
        found := true;
        CONTINUE WHEN b = OLD.device_id OR OLD.device_id = ANY (device_parts(OLD.org_id, b))
            OR EXISTS (SELECT 1 FROM device_decisions x WHERE x.org_id = OLD.org_id AND x.kind = 'merge' AND x.undone_at IS NOT NULL AND (x.device_id, x.other_device_id) IN ((OLD.device_id, b), (b, OLD.device_id)));
        PERFORM note_parted(OLD.org_id, OLD.device_id, b);
    END LOOP;
    IF NOT found THEN
        PERFORM note_parted(OLD.org_id, OLD.device_id, '-');
    END IF;
    RETURN NULL;
END
$$;

-- What's split off can be an address without a MAC address.
CREATE FUNCTION split_off() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$ BEGIN PERFORM note_parted(NEW.org_id, NEW.device_id, NEW.other_device_id); RETURN NULL; END $$;

-- Whether an alert keeps a device, or one that's a part of it: people may still be working on it, or it's on its way.
CREATE FUNCTION is_alerted(p_org text, p_device text, p_at timestamptz) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM alert_rule_matches m WHERE m.org_id = p_org AND m.device_id = ANY (device_parts(p_org, p_device)) AND m.gone_at IS NULL)
        OR EXISTS (SELECT 1 FROM alert_digest_items i WHERE i.org_id = p_org AND i.alert_id IS NULL AND i.content -> 'device' ->> 'id' = ANY (device_parts(p_org, p_device)))
        OR EXISTS (SELECT 1 FROM alerts a WHERE a.org_id = p_org AND a.content -> 'event' -> 'device' ->> 'id' = ANY (device_parts(p_org, p_device)) AND (a.created_at > p_at - interval '30 days'
            OR EXISTS (SELECT 1 FROM alert_deliveries y WHERE y.org_id = a.org_id AND y.alert_id = a.alert_id AND y.state = 'waiting')))
$$;

-- The addresses that these devices have or had last, and those that a router says they have.
CREATE FUNCTION addresses_of(p_org text, p_devices text[]) RETURNS TABLE (address_space_id text, ip inet)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT b.address_space_id, b.ip FROM bindings b WHERE b.org_id = p_org AND b.device_id = ANY (p_devices)
    UNION SELECT a.address_space_id, a.ip FROM addresses a WHERE a.org_id = p_org AND (a.provisional_device_id = ANY (p_devices) OR a.router_device_id = ANY (p_devices))
$$;

-- A message without what was deleted: wherever one of these is in it, there's something of the same length. An ID becomes
-- dashes, and a MAC address, which has 6 bytes, zeros. So the rest of the message stays as it is.
CREATE FUNCTION blanked(p_message bytea, p_gone bytea[]) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    gone bytea;
    here integer;
BEGIN
    FOREACH gone IN ARRAY p_gone LOOP
        LOOP
            here := position(gone IN p_message);
            EXIT WHEN here = 0;
            p_message := overlay(p_message PLACING CASE WHEN octet_length(gone) = 6 THEN '\x000000000000'::bytea ELSE convert_to(repeat('-', octet_length(gone)), 'UTF8') END FROM here);
            -- A host in a conflict has its ID as field 1, and right behind it the MAC address as field 2.
            here := here + octet_length(gone);
            IF octet_length(gone) <> 6 AND substring(p_message FROM here FOR 2) = '\x1206'::bytea THEN
                p_message := overlay(p_message PLACING '\x000000000000'::bytea FROM here + 2);
            END IF;
        END LOOP;
    END LOOP;
    RETURN p_message;
END
$$;

-- On how many days somebody was watching at a site since then, for at least six hours each. A device without a site goes by all of
-- them.
CREATE FUNCTION watched_since(p_org text, p_site text, p_since timestamptz) RETURNS integer
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT count(DISTINCT w.day)::integer FROM watched_days w WHERE w.org_id = p_org AND (p_site IS NULL OR w.site_id = p_site)
        AND w.day > (p_since AT TIME ZONE 'UTC')::date AND bit_count(w.hours::bit(24)) >= 6
$$;

-- Goes through device_stores for these devices and MAC addresses, and returns how many rows went or changed. It asks nobody
-- whether that's right, so only the functions below may call it.
CREATE FUNCTION delete_rows(p_org text, p_parts text[], p_macs macaddr[], p_spaces text[], p_alone macaddr[], p_until timestamptz) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    s    record;
    n    bigint;
    took jsonb := '{}';
BEGIN
    FOR s IN SELECT * FROM device_stores ORDER BY place, table_name, fate LOOP
        EXECUTE 'WITH parts AS (SELECT unnest($2) AS device_id), macs AS (SELECT * FROM unnest($3, $4) m (mac, address_space_id)), alone AS (SELECT unnest($5) AS mac), span AS (SELECT $6 AS until) '
            || CASE WHEN s.fate = 'goes' THEN format('DELETE FROM %I t', s.table_name) ELSE format('UPDATE %I t SET ', s.table_name) || s.changes END
            || ' WHERE t.org_id = $1 AND ' || s.condition
            USING p_org, p_parts, p_macs, p_spaces, p_alone, p_until;
        GET DIAGNOSTICS n = ROW_COUNT;
        IF n > 0 THEN
            took := took || jsonb_build_object(s.table_name, coalesce((took ->> s.table_name)::bigint, 0) + n);
        END IF;
    END LOOP;
    RETURN took;
END
$$;

-- Deletes one device, with what became a part of it and everything that's known about them. It returns '' if it did, or why
-- it didn't:
--
--   unknown     there's no such device, or it's a part of another one now
--   changed     what's a part of it isn't what p_parts says: somebody has merged or split it since
--   settings    it's a network device in the settings. It has to be removed there first
--   in_use      it was one, and hosts still count as plugged in there. That's over in a few minutes
--   off         nobody has turned on that devices are deleted by themselves, or by administrators
--   not_hidden  by age: lists still have it, or did a week ago
--   not_old     by age: it was seen since, or nobody was watching for some of that time
--   unwatched   by age: nobody looks there any more, so nobody knows whether it's gone
--   kept        by age: it means something to people (is_kept)
--   alerted     by age: an alert is about it (is_alerted)
--   not_admin   by hand: the user isn't an administrator, or can't sign in
--   not_before  again: there was no restore of a backup from before p_at
--
-- p_at is when it was deleted the first time, if this is again. p_parts are the devices that became a part of it, as far as
-- whoever wants it gone knows, in any order. NULL: whichever there are.
--
-- If it and somebody else wait for each other, one of the two fails with a deadlock, and can be tried again.
CREATE FUNCTION delete_device(p_org text, p_device text, p_how text, p_by text DEFAULT NULL, p_at timestamptz DEFAULT NULL, p_parts text[] DEFAULT NULL) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    parts   text[];
    macs    macaddr[];
    spaces  text[];
    alone   macaddr[];
    d       devices%ROWTYPE;
    rules   deletion_settings%ROWTYPE;
    days    integer;
    held    text[];
    jobs    text[];
    sums    jsonb;
    parted  boolean;
    back    boolean;
BEGIN
    IF p_how NOT IN ('age', 'hand', 'again') THEN
        RAISE EXCEPTION 'delete_device: how is age, hand or again, not %', p_how;
    END IF;
    -- One at a time in an organization. Ingest asks for this lock at its very end, to know whether what it has read still holds. It
    -- only waits for it before it holds anything else, and so does this, so nobody can wait for each other because of it.
    PERFORM pg_advisory_xact_lock(hashtextextended('deleting ' || p_org, 0));
    -- First the scans, then the addresses and then the devices, each in their order, as those do who write about them. So nobody
    -- can write a scan's result, give one of them an address, merge or split it meanwhile. While this waits for a lock, any of
    -- that can have happened: a merge can have added a device, its undo can have set one free that's nobody's part any more, and
    -- there can be another address or scan. So it goes on until it holds all of what's there now.
    LOOP
        parts := device_parts(p_org, p_device);
        held := ARRAY(SELECT format('%s %s', t.address_space_id, t.ip) FROM addresses_of(p_org, parts) t ORDER BY 1);
        jobs := ARRAY(SELECT j.job_id FROM enrichment_jobs j WHERE j.org_id = p_org AND j.device_id = ANY (parts));
        PERFORM FROM enrichment_jobs j WHERE j.org_id = p_org AND j.device_id = ANY (parts) ORDER BY j.job_id COLLATE "C" FOR UPDATE;
        PERFORM FROM addresses t WHERE t.org_id = p_org AND (t.address_space_id, t.ip) IN (SELECT x.address_space_id, x.ip FROM addresses_of(p_org, parts) x) ORDER BY t.address_space_id COLLATE "C", t.ip FOR UPDATE;
        PERFORM FROM devices t WHERE t.org_id = p_org AND t.device_id = ANY (parts) ORDER BY t.device_id COLLATE "C" FOR UPDATE;
        EXIT WHEN device_parts(p_org, p_device) = parts AND held @> ARRAY(SELECT format('%s %s', t.address_space_id, t.ip) FROM addresses_of(p_org, parts) t)
            AND jobs @> ARRAY(SELECT j.job_id FROM enrichment_jobs j WHERE j.org_id = p_org AND j.device_id = ANY (parts));
    END LOOP;

    SELECT * INTO d FROM devices x WHERE x.org_id = p_org AND x.device_id = p_device;
    IF NOT FOUND OR d.status = 'merged' THEN
        RETURN 'unknown';
    END IF;
    IF EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = ANY (parts)) THEN
        RETURN 'settings';
    END IF;
    IF EXISTS (SELECT 1 FROM locations l WHERE l.org_id = p_org AND l.switch_device_id = ANY (parts)) THEN
        RETURN 'in_use';
    END IF;
    CASE p_how
        WHEN 'age' THEN
            SELECT * INTO rules FROM deletion_settings x WHERE x.org_id = p_org AND x.by_age;
            IF NOT FOUND THEN RETURN 'off'; END IF;
            days := CASE WHEN d.randomized THEN least(rules.randomized_days, rules.kept_days) ELSE rules.kept_days END;
            IF d.status <> 'retired' OR d.status_at > now() - interval '7 days' THEN RETURN 'not_hidden'; END IF;
            IF cardinality(d.unwatched_by) > 0 THEN RETURN 'unwatched'; END IF;
            IF d.last_seen > now() - make_interval(days => days) OR watched_since(p_org, d.site_id, d.last_seen) < days THEN RETURN 'not_old'; END IF;
            IF is_kept(p_org, p_device) THEN RETURN 'kept'; END IF;
            IF is_alerted(p_org, p_device, now()) THEN RETURN 'alerted'; END IF;
        WHEN 'hand' THEN
            IF NOT EXISTS (SELECT 1 FROM deletion_settings x WHERE x.org_id = p_org AND x.by_hand) THEN RETURN 'off'; END IF;
            IF NOT EXISTS (SELECT 1 FROM users u WHERE u.org_id = p_org AND u.user_id = p_by AND u.role = 'admin' AND u.disabled_at IS NULL) THEN RETURN 'not_admin'; END IF;
        WHEN 'again' THEN
            IF NOT coalesce(EXISTS (SELECT 1 FROM restores r WHERE r.org_id = p_org AND r.backup_from <= p_at AND r.restored_at >= p_at), false) THEN RETURN 'not_before'; END IF;
    END CASE;
    IF p_parts IS NOT NULL AND ARRAY(SELECT unnest(p_parts) UNION SELECT p_device ORDER BY 1) <> parts THEN
        RETURN 'changed';
    END IF;

    SELECT coalesce(array_agg(m.mac ORDER BY m.mac, m.address_space_id), '{}'), coalesce(array_agg(m.address_space_id ORDER BY m.mac, m.address_space_id), '{}'),
            coalesce(array_agg(DISTINCT m.mac) FILTER (WHERE NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = p_org AND o.mac = m.mac AND o.device_id <> ALL (parts))), '{}')
        INTO macs, spaces, alone FROM device_macs m WHERE m.org_id = p_org AND m.device_id = ANY (parts);

    parted := is_parted(p_org, parts);
    back := would_return(p_org, parts);
    INSERT INTO deleted_devices (org_id, device_id, version, seen_from, seen_until, was_gear, part_of, how, deleted_by, deleted_at, returns, parted)
        SELECT p_org, x.device_id, x.version + 1, x.first_seen, x.last_seen,
                x.kind = 'infrastructure' OR EXISTS (SELECT 1 FROM location_history h WHERE h.org_id = p_org AND h.switch_device_id = x.device_id), CASE WHEN x.device_id <> p_device THEN p_device END, p_how, p_by, now(), back, parted FROM devices x WHERE x.org_id = p_org AND x.device_id = ANY (parts)
        ON CONFLICT (org_id, device_id) DO UPDATE SET version = greatest(deleted_devices.version, EXCLUDED.version), seen_from = EXCLUDED.seen_from, seen_until = EXCLUDED.seen_until, was_gear = EXCLUDED.was_gear, part_of = EXCLUDED.part_of, how = EXCLUDED.how, deleted_at = EXCLUDED.deleted_at, returns = EXCLUDED.returns, parted = EXCLUDED.parted, swept_at = NULL, swept_again_at = NULL;
    INSERT INTO deletion_keys (org_id, key) VALUES (p_org, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())) ON CONFLICT DO NOTHING;
    INSERT INTO deleted_macs (org_id, hash, deleted_at) SELECT p_org, deletion_hash(k.key, m), now() FROM deletion_keys k, unnest(alone) m WHERE k.org_id = p_org
        ON CONFLICT (org_id, hash) DO UPDATE SET deleted_at = EXCLUDED.deleted_at;

    sums := delete_rows(p_org, parts, macs, spaces, alone, d.last_seen + interval '1 day');
    -- A few kinds of events have a MAC address without the device's ID, so that's the last moment to find them. There are few.
    UPDATE events e SET event = blanked(e.event, ARRAY(SELECT decode(replace(m::text, ':', ''), 'hex') FROM unnest(alone) m))
        WHERE e.org_id = p_org AND e.type IN ('eye.overrun', 'gateway.new', 'switch.claims_host')
            AND EXISTS (SELECT 1 FROM unnest(alone) m WHERE position(decode(replace(m::text, ':', ''), 'hex') IN e.event) > 0);

    UPDATE deleted_devices x SET took = sums WHERE x.org_id = p_org AND x.device_id = p_device;
    RETURN '';
END
$$;

-- What's left to do about devices an hour after they were deleted, and again a week after that, without holding up anybody. It takes 200 at a time, and
-- returns how many it has dealt with.
--
-- Whoever was working on something about one when it was deleted, may have written it down afterwards. And events of others name
-- it: conflicts, and moves if it was a switch. They stay, and forget who it was.
CREATE FUNCTION delete_leftovers(p_org text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    late  text[];
    bytes bytea[];
    gear  boolean;
    lo    timestamptz;
    hi    timestamptz;
BEGIN
    DELETE FROM deleted_macs x WHERE x.org_id = p_org AND x.deleted_at < now() - interval '8 days';
    late := ARRAY(SELECT x.device_id FROM deleted_devices x WHERE x.org_id = p_org AND x.swept_again_at IS NULL
            AND (x.swept_at IS NULL AND x.deleted_at < now() - interval '1 hour' OR x.deleted_at < now() - interval '7 days')
        ORDER BY x.deleted_at LIMIT 200 FOR UPDATE SKIP LOCKED);
    IF cardinality(late) = 0 THEN
        RETURN 0;
    END IF;
    PERFORM delete_rows(p_org, late, '{}', '{}', '{}', '-infinity');
    bytes := ARRAY(SELECT convert_to(x, 'UTF8') FROM unnest(late) x);
    -- A rule can match a device that nobody has seen for long, and somebody can merge it, until it's deleted.
    SELECT bool_or(x.was_gear), min(x.seen_from) - interval '1 day', greatest(max(x.seen_until) + interval '8 days', max(x.deleted_at) + interval '1 day') INTO gear, lo, hi FROM deleted_devices x WHERE x.org_id = p_org AND x.device_id = ANY (late);
    UPDATE events e SET event = blanked(e.event, bytes) WHERE e.org_id = p_org AND e.occurred_at BETWEEN lo AND hi
        AND (e.type IN ('device.ip_conflict', 'eye.disagreement', 'switch.claims_host', 'rule.matched', 'device.merged')
            OR gear AND e.type IN ('device.moved', 'device.vlan_changed', 'device.new_on_port', 'gateway.new'))
        AND EXISTS (SELECT 1 FROM unnest(bytes) x WHERE position(x IN e.event) > 0);
    UPDATE deleted_devices x SET swept_at = now(), swept_again_at = CASE WHEN x.deleted_at < now() - interval '7 days' THEN now() END,
            seen_from = CASE WHEN x.deleted_at >= now() - interval '7 days' THEN x.seen_from END, seen_until = CASE WHEN x.deleted_at >= now() - interval '7 days' THEN x.seen_until END WHERE x.org_id = p_org AND x.device_id = ANY (late);
    RETURN cardinality(late);
END
$$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER mac_moved AFTER UPDATE OF device_id ON device_macs DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (OLD.device_id IS DISTINCT FROM NEW.device_id) EXECUTE FUNCTION mac_left();
CREATE CONSTRAINT TRIGGER mac_gone AFTER DELETE ON device_macs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION mac_left();
CREATE TRIGGER split_off AFTER INSERT ON device_decisions FOR EACH ROW WHEN (NEW.kind = 'split') EXECUTE FUNCTION split_off();

REVOKE ALL ON FUNCTION addresses_of, blanked, deletion_hash, deleted_among, delete_rows, delete_device, delete_leftovers FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deleted_among, delete_device, delete_leftovers TO panoptes_app;
GRANT EXECUTE ON FUNCTION is_alerted, watched_since, device_parts, is_parted, would_return, note_parted TO panoptes_app;

INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('active_service_history', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('active_services', 'goes', 1, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('address_askers', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('address_disputes', 'goes', 0, $q$(t.device_id IN (SELECT device_id FROM parts) OR t.other_device_id IN (SELECT device_id FROM parts))$q$, $q$$q$),
    ('address_signs', 'changes', 0, $q$(t.entered_mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.entered_mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$entered_mac = NULL$q$),
    ('addresses', 'changes', 0, $q$(t.router_device_id IN (SELECT device_id FROM parts) OR t.provisional_device_id IN (SELECT device_id FROM parts) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.contests::text) > 0))$q$, $q$router_device_id = CASE WHEN t.router_device_id IN (SELECT device_id FROM parts) THEN NULL ELSE t.router_device_id END,
		provisional_device_id = CASE WHEN t.provisional_device_id IN (SELECT device_id FROM parts) THEN NULL ELSE t.provisional_device_id END,
		contests = (SELECT coalesce(jsonb_agg(c.it ORDER BY c.n), '[]') FROM jsonb_array_elements(t.contests) WITH ORDINALITY c (it, n) WHERE NOT EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN c.it::text) > 0))$q$),
    ('alert_deliveries', 'goes', 0, $q$t.alert_id IN (SELECT a.alert_id FROM alerts a WHERE a.org_id = $1
		AND a.content -> 'event' -> 'device' ->> 'id' IN (SELECT device_id FROM parts))$q$, $q$$q$),
    ('alert_digest_items', 'goes', 0, $q$EXISTS (SELECT 1 FROM parts p WHERE p.device_id = t.content -> 'device' ->> 'id')$q$, $q$$q$),
    ('alert_rule_matches', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('alerts', 'goes', 1, $q$EXISTS (SELECT 1 FROM parts p WHERE p.device_id = t.content -> 'event' -> 'device' ->> 'id')$q$, $q$$q$),
    ('binding_history', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('bindings', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('classify_queue', 'goes', 2, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_aliases', 'goes', 0, $q$(t.old_device_id IN (SELECT device_id FROM parts) OR t.new_device_id IN (SELECT device_id FROM parts))$q$, $q$$q$),
    ('device_announcements', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('device_batch_changes', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_days', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_decisions', 'goes', 0, $q$(t.device_id IN (SELECT device_id FROM parts) OR t.other_device_id IN (SELECT device_id FROM parts))$q$, $q$$q$),
    ('device_edits', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_fact_choices', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_facts', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_macs', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_name_history', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_names', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_older_days', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_tags', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_type_choices', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('device_types', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('devices', 'goes', 3, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('dhcp_askers', 'goes', 0, $q$((t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id)))) OR (t.source_mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.source_mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id)))))$q$, $q$$q$),
    ('dhcp_clients', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('dhcp_servers', 'changes', 0, $q$t.named_by IN (SELECT mac FROM alone)$q$, $q$named_by = NULL$q$),
    ('doubted_closings', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('ended_announcements', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('enrichment_jobs', 'goes', 1, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('enrichment_runs', 'goes', 0, $q$t.job_id IN (SELECT j.job_id FROM enrichment_jobs j WHERE j.org_id = $1 AND j.device_id IN (SELECT device_id FROM parts))$q$, $q$$q$),
    ('enrichment_schedule', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('enrichment_settings', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('enrichment_uploads', 'changes', 0, $q$t.job_id IN (SELECT j.job_id FROM enrichment_jobs j WHERE j.org_id = $1 AND j.device_id IN (SELECT device_id FROM parts))$q$, $q$expires_at = '-infinity', uploaded_at = '-infinity', taken_at = '-infinity'$q$),
    ('events', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('eye_disagreements', 'changes', 0, $q$EXISTS (SELECT 1 FROM parts p WHERE p.device_id = ANY (t.device_ids))$q$, $q$device_ids = ARRAY(SELECT d FROM unnest(t.device_ids) WITH ORDINALITY u (d, n) WHERE d NOT IN (SELECT device_id FROM parts) ORDER BY n)$q$),
    ('eye_gateways', 'changes', 0, $q$(t.device_id IN (SELECT device_id FROM parts) OR t.mac IN (SELECT mac FROM alone) OR t.next_mac IN (SELECT mac FROM alone))$q$, $q$mac = CASE WHEN (t.device_id IN (SELECT device_id FROM parts) OR t.mac IN (SELECT mac FROM alone)) THEN NULL ELSE t.mac END, device_id = CASE WHEN (t.device_id IN (SELECT device_id FROM parts) OR t.mac IN (SELECT mac FROM alone)) THEN NULL ELSE t.device_id END,
		next_mac = CASE WHEN t.next_mac IN (SELECT mac FROM alone) THEN NULL ELSE t.next_mac END, next_since = CASE WHEN t.next_mac IN (SELECT mac FROM alone) THEN NULL ELSE t.next_since END$q$),
    ('eye_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR t.sender IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0))$q$, $q$$q$),
    ('forwarding_runs', 'goes', 0, $q$t.mac IN (SELECT mac FROM alone)$q$, $q$$q$),
    ('infrastructure_claims', 'goes', 0, $q$t.mac IN (SELECT mac FROM alone)$q$, $q$$q$),
    ('infrastructure_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0))$q$, $q$$q$),
    ('interface_sightings', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('location_history', 'changes', 0, $q$t.switch_device_id IN (SELECT device_id FROM parts)$q$, $q$switch_device_id = ''$q$),
    ('location_history', 'goes', 0, $q$t.mac IN (SELECT mac FROM alone)$q$, $q$$q$),
    ('locations', 'goes', 0, $q$t.mac IN (SELECT mac FROM alone)$q$, $q$$q$),
    ('overheard', 'goes', 0, $q$(EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.subject) > 0) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.said) > 0))$q$, $q$$q$),
    ('own_ports', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('parted_devices', 'changes', 0, $q$t.other_device_id IN (SELECT device_id FROM parts)$q$, $q$other_device_id = '-' || md5(t.other_device_id)$q$),
    ('parted_devices', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('passive_records', 'goes', 0, $q$(t.src_mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.src_mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('passive_service_history', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('passive_services', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('probable_makers', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('questions_asked', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('responders', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('router_listings', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$, $q$$q$),
    ('search_gaps', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('sightings', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id)))) AND t.seen_at <= (SELECT until FROM span)$q$, $q$$q$),
    ('tag_rule_exceptions', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('tag_rule_matches', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('tried_ports', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('unsettled_addresses', 'changes', 0, $q$t.announced_device_id IN (SELECT device_id FROM parts)$q$, $q$announced_device_id = NULL$q$),
    ('vuln_device_cves', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('vuln_device_products', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('vuln_matches', 'goes', 0, $q$EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = t.address_space_id AND s.ip = t.ip
		AND s.transport = t.transport AND s.port = t.port AND s.device_id IN (SELECT device_id FROM parts))$q$, $q$$q$),
    ('vuln_news', 'goes', 2, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('vuln_queue', 'goes', 2, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('vuln_spent', 'goes', 2, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
    ('vuln_suppressions', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$);

-- These tables are being built elsewhere at the same time. If one of them is there already, it belongs here too. If it comes later, its own
-- migration says so: see the README.
INSERT INTO device_stores (table_name, fate, place, condition, changes)
    SELECT x.name, 'goes', 0, x.condition, '' FROM (VALUES
        ('camera_looks', $q$t.device_id IN (SELECT device_id FROM parts)$q$),
        ('picture_choices', $q$t.device_id IN (SELECT device_id FROM parts)$q$),
        ('port_questions', $q$t.device_id IN (SELECT device_id FROM parts)$q$),
        ('screen_looks', $q$t.device_id IN (SELECT device_id FROM parts)$q$),
        ('web_pages', $q$t.device_id IN (SELECT device_id FROM parts)$q$),
        ('hidden_hosts', $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$),
        ('router_reached', $q$(t.mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.mac AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))$q$)
    ) x (name, condition) WHERE to_regclass('public.' || x.name) IS NOT NULL;

-- +goose Down
DROP TRIGGER mac_moved ON device_macs;
DROP TRIGGER mac_gone ON device_macs;
DROP TRIGGER split_off ON device_decisions;
DROP FUNCTION mac_left, split_off, note_parted, would_return, is_parted, delete_leftovers, delete_device, delete_rows, watched_since, blanked, addresses_of, is_alerted, device_parts, deleted_among, deletion_hash;
DROP TABLE parted_devices, watched_days, deleted_macs, deletion_keys, deleted_devices, deletion_settings, device_stores;
