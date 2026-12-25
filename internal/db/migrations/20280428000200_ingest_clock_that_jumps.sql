-- +goose Up
-- Starts from: function:rotate_signin_receipts 0ae1f2b77787
-- Starts from: function:network_watched cdedc28b5793
-- Starts from: function:delete_device_checked 11bc89d009c6
-- Starts from: function:delete_leftovers 42115c4a90fd
-- Starts from: function:deleted_among 681336d60a39
-- Starts from: function:maintain_partitions 4f47d3a1abef

-- If the clock jumps ahead, history seems to be too old, and what's dropped is gone for good. New rows can't show that it's wrong: they have
-- the wrong time at once. So this is the last day, in UTC, on which there was no doubt about the clock, and what has been seen since. What's
-- old is judged by that day, and it doesn't move while there's doubt. There's one row, and only the functions below write it.
CREATE TABLE clock_state (
    one      boolean PRIMARY KEY DEFAULT true CHECK (one),
    -- NULL: there was none yet, and nothing is old.
    trusted  date,
    -- The day on which somebody looked last.
    last     date,
    -- On how many days somebody has looked since the doubt began, and how many days were missing. NULL: there's no doubt.
    watched  integer CHECK (watched > 0),
    skipped  integer NOT NULL DEFAULT 0,
    -- Days aren't enough: a person has to say that the date is right.
    person   boolean NOT NULL DEFAULT false,
    -- When people were told of that last.
    told_at  timestamptz
);
GRANT SELECT, UPDATE (told_at) ON clock_state TO panoptes_app;

-- Days that were missing before a day, though that alone was no reason for doubt. Many of them are.
CREATE TABLE clock_gaps (
    day    date    PRIMARY KEY,
    missed integer NOT NULL CHECK (missed > 0)
);
GRANT SELECT ON clock_gaps TO panoptes_app;

-- What's there already was judged by the clock alone. If it has jumped before, it shows: Panoptes seems not to have been running in the
-- last days. Then a person has to look, unless there's nothing yet that could be too old.
SET LOCAL lock_timeout = '10s';
INSERT INTO clock_state (person) SELECT EXISTS (SELECT 1 FROM organizations WHERE created_at NOT BETWEEN now() - interval '8 days' AND now())
    AND NOT EXISTS (SELECT 1 FROM eye_reception WHERE heard_since <= now() - interval '8 days' AND heard_until BETWEEN now() - interval '2 days' AND now())
    -- By when they began, so that this only reads the last weeks.
    AND (SELECT count(DISTINCT (received_at AT TIME ZONE 'UTC')::date) FROM collection_runs WHERE started_at BETWEEN now() - interval '20 days' AND now() + interval '1 day' AND received_at BETWEEN now() - interval '10 days' AND now()) < 8;
SET LOCAL lock_timeout = DEFAULT;

-- Looks at the clock. Only the first time on a day does anything.
--
-- A few weeks without Panoptes are nothing special, so eight days on which it was running are enough to end the doubt. If more than 60 days
-- are missing, or it's a day before the last trusted one, a person has to say that the date is right.
-- +goose StatementBegin
CREATE FUNCTION clock_seen(p_now timestamptz) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $$
DECLARE
    today date := p_now::date;
    s     public.clock_state;
    gap   integer;
BEGIN
    IF EXISTS (SELECT 1 FROM public.clock_state c WHERE c.last IN (today, today + 1)) THEN
        RETURN;
    END IF;
    SELECT * INTO STRICT s FROM public.clock_state FOR UPDATE;
    IF s.last IN (today, today + 1) THEN
        RETURN;
    END IF;
    IF s.last > today AND s.trusted IS NOT NULL THEN
        -- It went back. If it was ahead, this can be right again. So what was seen since doesn't count, and it's compared with what was trusted.
        s.watched := NULL;
        s.skipped := 0;
        s.person := today < s.trusted - 1;
        s.last := s.trusted;
    ELSIF s.last > today THEN
        s.watched := NULL; -- it begins anew
        s.skipped := 0;
    END IF;
    gap := greatest(coalesce(today - s.last - 1, 0), 0);
    IF s.watched IS NULL AND s.trusted IS NOT NULL AND NOT s.person THEN
        -- Small jumps add up.
        s.skipped := gap + (SELECT coalesce(sum(g.missed), 0) FROM public.clock_gaps g WHERE g.day > today - 30);
        IF s.skipped <= 2 THEN
            INSERT INTO public.clock_gaps (day, missed) SELECT today, gap WHERE gap > 0 ON CONFLICT DO NOTHING;
            UPDATE public.clock_state SET trusted = greatest(trusted, today), last = greatest(trusted, today), watched = NULL, skipped = 0, person = false, told_at = NULL;
            RETURN;
        END IF;
    ELSE
        s.skipped := s.skipped + gap;
    END IF;
    s.watched := coalesce(s.watched, 0) + 1;
    s.person := s.person OR s.skipped > 60;
    IF s.watched >= 8 AND NOT s.person THEN
        PERFORM public.clock_right(today);
    ELSE
        UPDATE public.clock_state SET last = today, watched = s.watched, skipped = s.skipped, person = s.person, told_at = CASE WHEN person THEN told_at END;
    END IF;
END
$$;

-- There's no doubt any more.
CREATE FUNCTION clock_right(p_day date) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM public.clock_gaps;
    UPDATE public.clock_state SET trusted = p_day, last = p_day, watched = NULL, skipped = 0, person = false, told_at = NULL;
$$;

-- Somebody says that this is today's date, wherever on Earth they are. It returns whether the clock says so too.
CREATE FUNCTION confirm_clock(p_day date) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $$
BEGIN
    IF p_day IS NULL OR p_day NOT BETWEEN (now() - interval '12 hours')::date AND (now() + interval '14 hours')::date THEN
        RETURN false;
    END IF;
    PERFORM public.clock_right(now()::date);
    RETURN true;
END
$$;
-- +goose StatementEnd

-- Whoever is about to have something old deleted calls this first, in a statement of its own, so that nobody waits for it who holds anything.
CREATE FUNCTION observe_clock() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT public.clock_seen(now()) $$;

-- The time to go by for whether something is old enough to be deleted: now, but never later than the last trusted day.
CREATE FUNCTION trusted_at(p_now timestamptz) RETURNS timestamptz
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $$ SELECT least(p_now, coalesce((SELECT (c.trusted + 1)::timestamptz FROM public.clock_state c), '1970-01-01')) $$;
CREATE FUNCTION trusted_now() RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT public.trusted_at(now()) $$;

-- The version before calls maintain_partitions as ever. All that's different for it is that some months stay for longer.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION maintain_partitions(parent text, step text, keep interval) RETURNS integer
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
    today    timestamptz;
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
    -- The application calls this, and mustn't be able to clear the log of what was done with it. A month
    -- can have 28 days, so this compares the days that they lead to.
    IF parent = 'audit_log' AND (step <> 'month' OR now() - keep > now() - interval '2 years') THEN
        RAISE EXCEPTION 'maintain_partitions: % is kept for at least 2 years, by month', parent;
    END IF;
    -- What's old goes by this, and what's made goes by now().
    today := public.trusted_now();
    PERFORM pg_advisory_xact_lock(hashtextextended('maintain_partitions ' || parent, 0));

    FOR n IN 0..ahead LOOP
        lo := date_trunc(step, now()) + n * width;
        hi := lo + width;
        child := parent || '_p' || to_char(lo, suffix);
        CONTINUE WHEN to_regclass(format('public.%I', child)) IS NOT NULL;
        -- The parent first, and with it every partition. A query that already has the list of
        -- partitions, and waits for the default one, would miss the rows that move.
        EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', parent);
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
        IF to_timestamp(substr(child, length(parent) + 3), suffix) + width <= today - keep THEN
            EXECUTE format('DROP TABLE public.%I', child);
            changed := changed + 1;
        END IF;
    END LOOP;
    EXECUTE format('DELETE FROM public.%I WHERE %I < %L', parent || '_default', key, today - keep);
    RETURN changed;
END
$$;
-- +goose StatementEnd

-- These went by the clock alone too: receipts of sign-ins, old devices, and which MAC addresses were deleted lately.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.rotate_signin_receipts() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '3s'
AS $$
DECLARE
    child text;
    lo bigint;
    first_day date := current_date - 7;
    -- What's made goes by the clock, and what's dropped by the last day without doubt about it.
    last_day date := least(first_day, (public.trusted_now() AT TIME ZONE 'UTC')::date - 7);
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('rotate_signin_receipts',0));
    FOR n IN 0..9 LOOP
        child := 'signin_receipts_p' || to_char(first_day+n,'YYYYMMDD');
        CONTINUE WHEN to_regclass(format('public.%I',child)) IS NOT NULL;
        lo := (first_day+n - date '1970-01-01')::bigint * 864000000000;
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.signin_receipts FOR VALUES FROM (%s) TO (%s)',child,lo,lo+864000000000);
    END LOOP;
    FOR child IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
        WHERE i.inhparent='public.signin_receipts'::regclass
          AND c.relnamespace='public'::regnamespace AND c.relname ~ '^signin_receipts_p[0-9]{8}$'
          AND c.relname::text COLLATE "C" < 'signin_receipts_p' || to_char(last_day,'YYYYMMDD')
        ORDER BY c.relname LIMIT 10
    LOOP
        EXECUTE format('DROP TABLE public.%I',child);
    END LOOP;
END
$$;
CREATE OR REPLACE FUNCTION delete_device_checked(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[], p_revision text DEFAULT NULL) RETURNS text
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
    -- The installation switch may need the same device and its choices.
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('pictures ' || p_org, 0));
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
            IF d.status <> 'retired' OR d.status_at > public.trusted_now() - interval '7 days' THEN RETURN 'not_hidden'; END IF;
            IF cardinality(d.unwatched_by) > 0 THEN RETURN 'unwatched'; END IF;
            IF d.last_seen > public.trusted_now() - make_interval(days => days) OR coalesce(watched_since(p_org, d.site_id, d.last_seen, d.device_id), 0) < days THEN RETURN 'not_old'; END IF;
            IF is_kept(p_org, p_device) THEN RETURN 'kept'; END IF;
            IF is_alerted(p_org, p_device, public.trusted_now()) THEN RETURN 'alerted'; END IF;
        WHEN 'hand' THEN
            IF NOT EXISTS (SELECT 1 FROM deletion_settings x WHERE x.org_id = p_org AND x.by_hand) THEN RETURN 'off'; END IF;
            IF NOT EXISTS (SELECT 1 FROM users u WHERE u.org_id = p_org AND u.user_id = p_by AND u.role = 'admin' AND u.disabled_at IS NULL) THEN RETURN 'not_admin'; END IF;
        WHEN 'again' THEN
            -- Only outside owners already accounted for by this restore can be present.
            -- Earlier orders in the same replay may have anonymized one of them.
            IF is_parted(p_org, parts) AND EXISTS (
                SELECT FROM parted_devices p WHERE p.org_id=p_org AND p.device_id=ANY(parts)
                  AND p.other_device_id <> '-undone' AND p.other_device_id <> ALL(parts)
                  AND NOT EXISTS (SELECT FROM unnest(p_links) id WHERE p.other_device_id IN (id,'-'||md5(id)))
            ) THEN RETURN 'changed'; END IF;
            IF NOT coalesce(EXISTS (SELECT 1 FROM restores r WHERE r.org_id = p_org AND r.backup_from <= p_at AND r.restored_at >= p_at AND r.replayed_at IS NULL), false) THEN RETURN 'not_before'; END IF;
    END CASE;
    IF p_parts IS NOT NULL AND ARRAY(SELECT unnest(p_parts) UNION SELECT p_device ORDER BY 1) <> parts THEN
        RETURN 'changed';
    END IF;

    IF p_revision IS NOT NULL AND p_revision <> deletion_revision(p_org, p_device) THEN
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
    -- A default-space clone owns every space without a more specific owner.
    -- For shared MACs enumerate just the affected spaces, leaving other
    -- owners free to report older evidence. Unshared MACs stay global.
    INSERT INTO deleted_macs (org_id,hash,deleted_at)
    SELECT DISTINCT p_org, CASE WHEN s.space='' THEN deletion_hash(k.key,m.mac)
        ELSE sha256(deletion_hash(k.key,m.mac) || convert_to(s.space,'UTF8')) END, now()
    FROM deletion_keys k CROSS JOIN unnest(macs,spaces) m(mac,space)
    CROSS JOIN LATERAL (
        SELECT '' AS space WHERE m.mac=ANY(alone)
        UNION ALL SELECT a.address_space_id FROM address_spaces a
        WHERE a.org_id=p_org AND m.mac<>ALL(alone)
            AND (m.space=a.address_space_id OR m.space='' AND NOT EXISTS (
                SELECT FROM device_macs x WHERE x.org_id=p_org AND x.mac=m.mac AND x.address_space_id=a.address_space_id))
    ) s WHERE k.org_id=p_org
    ON CONFLICT (org_id,hash) DO UPDATE SET deleted_at=least(now(),greatest(deleted_macs.deleted_at,EXCLUDED.deleted_at));

    sums := delete_rows(p_org, parts, macs, spaces, alone, d.last_seen + interval '1 day');
    -- A few kinds of events have a MAC address without the device's ID, so that's the last moment to find them. There are few.
    UPDATE events e SET event = blanked(e.event, ARRAY(SELECT decode(replace(m::text, ':', ''), 'hex') FROM unnest(alone) m))
        WHERE e.org_id = p_org AND e.type IN ('eye.overrun', 'gateway.new', 'switch.claims_host')
            AND EXISTS (SELECT 1 FROM unnest(alone) m WHERE position(decode(replace(m::text, ':', ''), 'hex') IN e.event) > 0);

    UPDATE deleted_devices x SET took = sums WHERE x.org_id = p_org AND x.device_id = p_device;
    RETURN '';
END
$$;
-- Whoever replaces this one next starts from here, and not from the one before: it keeps hashes for 12 days, everything that's compared with an age
-- goes by trusted_now(), and each kind of event that names somebody else is in its list (soon 'switch.on_port', too).
CREATE OR REPLACE FUNCTION delete_leftovers(p_org text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    late  text[];
    bytes bytea[];
    gear  boolean;
    lo    timestamptz;
    hi    timestamptz;
BEGIN
    DELETE FROM deleted_macs x WHERE x.org_id = p_org AND x.deleted_at < public.trusted_now() - interval '12 days';
    late := ARRAY(SELECT x.device_id FROM deleted_devices x WHERE x.org_id = p_org AND x.swept_again_at IS NULL
            AND (x.swept_at IS NULL AND x.deleted_at < public.trusted_now() - interval '1 hour' OR x.deleted_at < public.trusted_now() - interval '7 days')
        ORDER BY x.deleted_at LIMIT 200 FOR UPDATE SKIP LOCKED);
    IF cardinality(late) = 0 THEN
        RETURN 0;
    END IF;
    PERFORM delete_rows(p_org, late, '{}', '{}', '{}', '-infinity');
    bytes := ARRAY(SELECT convert_to(x, 'UTF8') FROM unnest(late) x);
    -- A rule can match a device that nobody has seen for long, and somebody can merge it, until it's deleted.
    SELECT bool_or(x.was_gear), min(x.seen_from) - interval '1 day', greatest(max(x.seen_until) + interval '12 days', max(x.deleted_at) + interval '1 day') INTO gear, lo, hi FROM deleted_devices x WHERE x.org_id = p_org AND x.device_id = ANY (late);
    UPDATE events e SET event = blanked(e.event, bytes) WHERE e.org_id = p_org AND e.occurred_at BETWEEN lo AND hi
        AND (e.type IN ('device.ip_conflict', 'eye.disagreement', 'switch.claims_host', 'rule.matched', 'device.merged')
            OR gear AND e.type IN ('device.moved', 'device.vlan_changed', 'device.new_on_port', 'gateway.new'))
        AND EXISTS (SELECT 1 FROM unnest(bytes) x WHERE position(x IN e.event) > 0);
    UPDATE deleted_devices x SET swept_at = now(), swept_again_at = CASE WHEN x.deleted_at < public.trusted_now() - interval '7 days' THEN now() END,
            seen_from = CASE WHEN x.deleted_at >= public.trusted_now() - interval '7 days' THEN x.seen_from END, seen_until = CASE WHEN x.deleted_at >= public.trusted_now() - interval '7 days' THEN x.seen_until END WHERE x.org_id = p_org AND x.device_id = ANY (late);
    RETURN cardinality(late);
END
$$;
CREATE OR REPLACE FUNCTION deleted_among(p_org text, p_macs macaddr[]) RETURNS TABLE (mac macaddr, deleted_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m, d.deleted_at FROM (SELECT DISTINCT unnest(p_macs) AS m) x JOIN public.deletion_keys k ON k.org_id = p_org
        JOIN public.deleted_macs d ON d.org_id = p_org AND d.hash = public.deletion_hash(k.key, m) AND d.deleted_at > public.trusted_now() - interval '11 days'
$$;
CREATE OR REPLACE FUNCTION deleted_among(p_org text,p_macs macaddr[],p_space text)
RETURNS TABLE(mac macaddr,deleted_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m,max(d.deleted_at) FROM (SELECT DISTINCT unnest(p_macs) AS m) x
    JOIN public.deletion_keys k ON k.org_id=p_org
    JOIN public.deleted_macs d ON d.org_id=p_org AND d.hash IN (
        public.deletion_hash(k.key,m),sha256(public.deletion_hash(k.key,m)||convert_to(p_space,'UTF8')))
    WHERE d.deleted_at > public.trusted_now()-interval '11 days' GROUP BY m
$$;
-- +goose StatementEnd

-- The time to go by for what can be made good later, such as hiding a device, and for whether a day counts: in the first days, when nothing is
-- trusted yet and nothing speaks against the clock, it's the clock's. While there's doubt it's trusted_at.
CREATE FUNCTION trusted_at_first(p_now timestamptz) RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN trusted IS NULL AND NOT person AND skipped <= 2 THEN p_now ELSE public.trusted_at(p_now) END FROM public.clock_state
$$;
GRANT EXECUTE ON FUNCTION trusted_now, trusted_at_first, observe_clock, confirm_clock TO panoptes_app;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.network_watched() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    v_day  date;
    v_have integer;
    -- A day on which somebody was watching lets a device be deleted later. So none counts that only a clock that has jumped
    -- speaks of. The first days of an installation do, though nothing is trusted yet.
    v_until timestamptz := public.trusted_at_first(clock_timestamp());
BEGIN
    IF TG_TABLE_NAME = 'arp_sweeps' THEN
        INSERT INTO public.network_watches(org_id,site_id,day,address_space_id,network,skipped)
        SELECT NEW.org_id,r.site_id,(NEW.finished_at AT TIME ZONE 'UTC')::date,NEW.address_space_id,NEW.cidr,NEW.skipped
        FROM public.ranges r WHERE r.org_id=NEW.org_id AND r.range_id=NEW.range_id
            AND r.address_space_id=NEW.address_space_id AND r.cidr=NEW.cidr
            AND NEW.finished_at <= v_until
        ORDER BY 1,2,3,4,5
        ON CONFLICT DO NOTHING;
    ELSIF TG_TABLE_NAME = 'router_polls' THEN
        IF NEW.polled_at > v_until THEN
            RETURN NULL;
        END IF;
        v_day := (NEW.polled_at AT TIME ZONE 'UTC')::date;
        -- Cap at 1,024 rows per router and UTC day across all polls so a compromised eye or
        -- router cannot fill network_watches.
        SELECT count(*)::integer INTO v_have
        FROM public.network_watches w
        WHERE w.org_id = NEW.org_id AND w.router_id = NEW.infrastructure_device_id AND w.day = v_day;
        IF v_have >= 1024 THEN
            RETURN NULL;
        END IF;
        INSERT INTO public.network_watches(org_id,site_id,day,address_space_id,network,router_id)
        SELECT NEW.org_id,i.site_id,v_day,a.address_space_id,network(set_masklen(a.ip,a.prefix_length)),NEW.infrastructure_device_id
        FROM public.infrastructure_devices i JOIN public.infrastructure_addresses a USING (org_id,infrastructure_device_id)
        LEFT JOIN public.infrastructure_vrfs v ON v.org_id=i.org_id AND v.infrastructure_device_id=i.infrastructure_device_id AND 'vrf '||v.vrf=NEW.context
        WHERE i.org_id=NEW.org_id AND i.infrastructure_device_id=NEW.infrastructure_device_id
            AND a.address_space_id=CASE WHEN NEW.context='' THEN i.address_space_id ELSE v.address_space_id END
            AND a.prefix_length BETWEEN CASE family(a.ip) WHEN 4 THEN 16 ELSE 48 END AND CASE family(a.ip) WHEN 4 THEN 32 ELSE 128 END
            AND NOT EXISTS (
                SELECT 1 FROM public.network_watches w
                WHERE w.org_id = NEW.org_id AND w.site_id = i.site_id AND w.day = v_day
                    AND w.address_space_id = a.address_space_id
                    AND w.network = network(set_masklen(a.ip,a.prefix_length))
                    AND w.switch_id IS NULL
            )
        GROUP BY i.site_id,a.address_space_id,network(set_masklen(a.ip,a.prefix_length))
        ORDER BY 1,2,3,4,5
        LIMIT 1024 - v_have
        ON CONFLICT DO NOTHING;
    ELSIF NEW.context='' THEN
        INSERT INTO public.network_watches(org_id,site_id,day,address_space_id,switch_id)
        SELECT NEW.org_id,i.site_id,(NEW.polled_at AT TIME ZONE 'UTC')::date,i.address_space_id,i.infrastructure_device_id
        FROM public.infrastructure_devices i WHERE i.org_id=NEW.org_id AND i.infrastructure_device_id=NEW.infrastructure_device_id
            AND NEW.polled_at <= v_until
        ORDER BY 1,2,3,4,5
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.network_watched() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    v_day  date;
    v_have integer;
BEGIN
    IF TG_TABLE_NAME = 'arp_sweeps' THEN
        INSERT INTO public.network_watches(org_id,site_id,day,address_space_id,network,skipped)
        SELECT NEW.org_id,r.site_id,(NEW.finished_at AT TIME ZONE 'UTC')::date,NEW.address_space_id,NEW.cidr,NEW.skipped
        FROM public.ranges r WHERE r.org_id=NEW.org_id AND r.range_id=NEW.range_id
            AND r.address_space_id=NEW.address_space_id AND r.cidr=NEW.cidr
            AND NEW.finished_at <= clock_timestamp()
        ORDER BY 1,2,3,4,5
        ON CONFLICT DO NOTHING;
    ELSIF TG_TABLE_NAME = 'router_polls' THEN
        -- Once the trusted clock lands, compare against trusted_now() instead of clock_timestamp().
        IF NEW.polled_at > clock_timestamp() THEN
            RETURN NULL;
        END IF;
        v_day := (NEW.polled_at AT TIME ZONE 'UTC')::date;
        -- Cap at 1,024 rows per router and UTC day across all polls so a compromised eye or
        -- router cannot fill network_watches.
        SELECT count(*)::integer INTO v_have
        FROM public.network_watches w
        WHERE w.org_id = NEW.org_id AND w.router_id = NEW.infrastructure_device_id AND w.day = v_day;
        IF v_have >= 1024 THEN
            RETURN NULL;
        END IF;
        INSERT INTO public.network_watches(org_id,site_id,day,address_space_id,network,router_id)
        SELECT NEW.org_id,i.site_id,v_day,a.address_space_id,network(set_masklen(a.ip,a.prefix_length)),NEW.infrastructure_device_id
        FROM public.infrastructure_devices i JOIN public.infrastructure_addresses a USING (org_id,infrastructure_device_id)
        LEFT JOIN public.infrastructure_vrfs v ON v.org_id=i.org_id AND v.infrastructure_device_id=i.infrastructure_device_id AND 'vrf '||v.vrf=NEW.context
        WHERE i.org_id=NEW.org_id AND i.infrastructure_device_id=NEW.infrastructure_device_id
            AND a.address_space_id=CASE WHEN NEW.context='' THEN i.address_space_id ELSE v.address_space_id END
            AND a.prefix_length BETWEEN CASE family(a.ip) WHEN 4 THEN 16 ELSE 48 END AND CASE family(a.ip) WHEN 4 THEN 32 ELSE 128 END
            AND NOT EXISTS (
                SELECT 1 FROM public.network_watches w
                WHERE w.org_id = NEW.org_id AND w.site_id = i.site_id AND w.day = v_day
                    AND w.address_space_id = a.address_space_id
                    AND w.network = network(set_masklen(a.ip,a.prefix_length))
                    AND w.switch_id IS NULL
            )
        GROUP BY i.site_id,a.address_space_id,network(set_masklen(a.ip,a.prefix_length))
        ORDER BY 1,2,3,4,5
        LIMIT 1024 - v_have
        ON CONFLICT DO NOTHING;
    ELSIF NEW.context='' THEN
        INSERT INTO public.network_watches(org_id,site_id,day,address_space_id,switch_id)
        SELECT NEW.org_id,i.site_id,(NEW.polled_at AT TIME ZONE 'UTC')::date,i.address_space_id,i.infrastructure_device_id
        FROM public.infrastructure_devices i WHERE i.org_id=NEW.org_id AND i.infrastructure_device_id=NEW.infrastructure_device_id
            AND NEW.polled_at <= clock_timestamp()
        ORDER BY 1,2,3,4,5
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION maintain_partitions(parent text, step text, keep interval) RETURNS integer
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
    -- The application calls this, and mustn't be able to clear the log of what was done with it. A month
    -- can have 28 days, so this compares the days that they lead to.
    IF parent = 'audit_log' AND (step <> 'month' OR now() - keep > now() - interval '2 years') THEN
        RAISE EXCEPTION 'maintain_partitions: % is kept for at least 2 years, by month', parent;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('maintain_partitions ' || parent, 0));

    FOR n IN 0..ahead LOOP
        lo := date_trunc(step, now()) + n * width;
        hi := lo + width;
        child := parent || '_p' || to_char(lo, suffix);
        CONTINUE WHEN to_regclass(format('public.%I', child)) IS NOT NULL;
        -- The parent first, and with it every partition. A query that already has the list of
        -- partitions, and waits for the default one, would miss the rows that move.
        EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', parent);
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
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.rotate_signin_receipts() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '3s'
AS $$
DECLARE
    child text;
    lo bigint;
    first_day date := current_date - 7;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('rotate_signin_receipts',0));
    FOR n IN 0..9 LOOP
        child := 'signin_receipts_p' || to_char(first_day+n,'YYYYMMDD');
        CONTINUE WHEN to_regclass(format('public.%I',child)) IS NOT NULL;
        lo := (first_day+n - date '1970-01-01')::bigint * 864000000000;
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.signin_receipts FOR VALUES FROM (%s) TO (%s)',child,lo,lo+864000000000);
    END LOOP;
    FOR child IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
        WHERE i.inhparent='public.signin_receipts'::regclass
          AND c.relnamespace='public'::regnamespace AND c.relname ~ '^signin_receipts_p[0-9]{8}$'
          AND c.relname::text COLLATE "C" < 'signin_receipts_p' || to_char(first_day,'YYYYMMDD')
        ORDER BY c.relname LIMIT 10
    LOOP
        EXECUTE format('DROP TABLE public.%I',child);
    END LOOP;
END
$$;
CREATE OR REPLACE FUNCTION delete_device_checked(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[], p_revision text DEFAULT NULL) RETURNS text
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
    -- The installation switch may need the same device and its choices.
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('pictures ' || p_org, 0));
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
            IF d.last_seen > now() - make_interval(days => days) OR coalesce(watched_since(p_org, d.site_id, d.last_seen, d.device_id), 0) < days THEN RETURN 'not_old'; END IF;
            IF is_kept(p_org, p_device) THEN RETURN 'kept'; END IF;
            IF is_alerted(p_org, p_device, now()) THEN RETURN 'alerted'; END IF;
        WHEN 'hand' THEN
            IF NOT EXISTS (SELECT 1 FROM deletion_settings x WHERE x.org_id = p_org AND x.by_hand) THEN RETURN 'off'; END IF;
            IF NOT EXISTS (SELECT 1 FROM users u WHERE u.org_id = p_org AND u.user_id = p_by AND u.role = 'admin' AND u.disabled_at IS NULL) THEN RETURN 'not_admin'; END IF;
        WHEN 'again' THEN
            -- Only outside owners already accounted for by this restore can be present.
            -- Earlier orders in the same replay may have anonymized one of them.
            IF is_parted(p_org, parts) AND EXISTS (
                SELECT FROM parted_devices p WHERE p.org_id=p_org AND p.device_id=ANY(parts)
                  AND p.other_device_id <> '-undone' AND p.other_device_id <> ALL(parts)
                  AND NOT EXISTS (SELECT FROM unnest(p_links) id WHERE p.other_device_id IN (id,'-'||md5(id)))
            ) THEN RETURN 'changed'; END IF;
            IF NOT coalesce(EXISTS (SELECT 1 FROM restores r WHERE r.org_id = p_org AND r.backup_from <= p_at AND r.restored_at >= p_at AND r.replayed_at IS NULL), false) THEN RETURN 'not_before'; END IF;
    END CASE;
    IF p_parts IS NOT NULL AND ARRAY(SELECT unnest(p_parts) UNION SELECT p_device ORDER BY 1) <> parts THEN
        RETURN 'changed';
    END IF;

    IF p_revision IS NOT NULL AND p_revision <> deletion_revision(p_org, p_device) THEN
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
    -- A default-space clone owns every space without a more specific owner.
    -- For shared MACs enumerate just the affected spaces, leaving other
    -- owners free to report older evidence. Unshared MACs stay global.
    INSERT INTO deleted_macs (org_id,hash,deleted_at)
    SELECT DISTINCT p_org, CASE WHEN s.space='' THEN deletion_hash(k.key,m.mac)
        ELSE sha256(deletion_hash(k.key,m.mac) || convert_to(s.space,'UTF8')) END, now()
    FROM deletion_keys k CROSS JOIN unnest(macs,spaces) m(mac,space)
    CROSS JOIN LATERAL (
        SELECT '' AS space WHERE m.mac=ANY(alone)
        UNION ALL SELECT a.address_space_id FROM address_spaces a
        WHERE a.org_id=p_org AND m.mac<>ALL(alone)
            AND (m.space=a.address_space_id OR m.space='' AND NOT EXISTS (
                SELECT FROM device_macs x WHERE x.org_id=p_org AND x.mac=m.mac AND x.address_space_id=a.address_space_id))
    ) s WHERE k.org_id=p_org
    ON CONFLICT (org_id,hash) DO UPDATE SET deleted_at=least(now(),greatest(deleted_macs.deleted_at,EXCLUDED.deleted_at));

    sums := delete_rows(p_org, parts, macs, spaces, alone, d.last_seen + interval '1 day');
    -- A few kinds of events have a MAC address without the device's ID, so that's the last moment to find them. There are few.
    UPDATE events e SET event = blanked(e.event, ARRAY(SELECT decode(replace(m::text, ':', ''), 'hex') FROM unnest(alone) m))
        WHERE e.org_id = p_org AND e.type IN ('eye.overrun', 'gateway.new', 'switch.claims_host')
            AND EXISTS (SELECT 1 FROM unnest(alone) m WHERE position(decode(replace(m::text, ':', ''), 'hex') IN e.event) > 0);

    UPDATE deleted_devices x SET took = sums WHERE x.org_id = p_org AND x.device_id = p_device;
    RETURN '';
END
$$;
CREATE OR REPLACE FUNCTION delete_leftovers(p_org text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    late  text[];
    bytes bytea[];
    gear  boolean;
    lo    timestamptz;
    hi    timestamptz;
BEGIN
    DELETE FROM deleted_macs x WHERE x.org_id = p_org AND x.deleted_at < now() - interval '12 days';
    late := ARRAY(SELECT x.device_id FROM deleted_devices x WHERE x.org_id = p_org AND x.swept_again_at IS NULL
            AND (x.swept_at IS NULL AND x.deleted_at < now() - interval '1 hour' OR x.deleted_at < now() - interval '7 days')
        ORDER BY x.deleted_at LIMIT 200 FOR UPDATE SKIP LOCKED);
    IF cardinality(late) = 0 THEN
        RETURN 0;
    END IF;
    PERFORM delete_rows(p_org, late, '{}', '{}', '{}', '-infinity');
    bytes := ARRAY(SELECT convert_to(x, 'UTF8') FROM unnest(late) x);
    -- A rule can match a device that nobody has seen for long, and somebody can merge it, until it's deleted.
    SELECT bool_or(x.was_gear), min(x.seen_from) - interval '1 day', greatest(max(x.seen_until) + interval '12 days', max(x.deleted_at) + interval '1 day') INTO gear, lo, hi FROM deleted_devices x WHERE x.org_id = p_org AND x.device_id = ANY (late);
    UPDATE events e SET event = blanked(e.event, bytes) WHERE e.org_id = p_org AND e.occurred_at BETWEEN lo AND hi
        AND (e.type IN ('device.ip_conflict', 'eye.disagreement', 'switch.claims_host', 'rule.matched', 'device.merged')
            OR gear AND e.type IN ('device.moved', 'device.vlan_changed', 'device.new_on_port', 'gateway.new'))
        AND EXISTS (SELECT 1 FROM unnest(bytes) x WHERE position(x IN e.event) > 0);
    UPDATE deleted_devices x SET swept_at = now(), swept_again_at = CASE WHEN x.deleted_at < now() - interval '7 days' THEN now() END,
            seen_from = CASE WHEN x.deleted_at >= now() - interval '7 days' THEN x.seen_from END, seen_until = CASE WHEN x.deleted_at >= now() - interval '7 days' THEN x.seen_until END WHERE x.org_id = p_org AND x.device_id = ANY (late);
    RETURN cardinality(late);
END
$$;
CREATE OR REPLACE FUNCTION deleted_among(p_org text, p_macs macaddr[]) RETURNS TABLE (mac macaddr, deleted_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m, d.deleted_at FROM (SELECT DISTINCT unnest(p_macs) AS m) x JOIN public.deletion_keys k ON k.org_id = p_org
        JOIN public.deleted_macs d ON d.org_id = p_org AND d.hash = public.deletion_hash(k.key, m) AND d.deleted_at > now() - interval '11 days'
$$;
CREATE OR REPLACE FUNCTION deleted_among(p_org text,p_macs macaddr[],p_space text)
RETURNS TABLE(mac macaddr,deleted_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m,max(d.deleted_at) FROM (SELECT DISTINCT unnest(p_macs) AS m) x
    JOIN public.deletion_keys k ON k.org_id=p_org
    JOIN public.deleted_macs d ON d.org_id=p_org AND d.hash IN (
        public.deletion_hash(k.key,m),sha256(public.deletion_hash(k.key,m)||convert_to(p_space,'UTF8')))
    WHERE d.deleted_at > now()-interval '11 days' GROUP BY m
$$;
-- +goose StatementEnd
DROP FUNCTION trusted_now, trusted_at_first, trusted_at, observe_clock, confirm_clock, clock_seen, clock_right;
DROP TABLE clock_gaps, clock_state;
