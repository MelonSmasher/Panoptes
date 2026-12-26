-- +goose Up
-- Starts from: function:delete_device_checked 7242d71f18ad
-- Raw readings (host-bearing switch/router snapshots, incomplete snapshot chunks, and set-aside bus messages)
-- go with the device when it is deleted. A batch deletion defers place > 3 and clears them once at the end.

-- +goose StatementBegin
-- Scans a payload once (detoasting a single time) for any of the given byte patterns.
CREATE FUNCTION contains_any(p_haystack bytea, p_needles bytea[]) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    b bytea;
BEGIN
    IF cardinality(p_needles) = 0 THEN
        RETURN false;
    END IF;
    p_haystack := p_haystack || ''::bytea;
    FOREACH b IN ARRAY p_needles LOOP
        IF position(b IN p_haystack) > 0 THEN
            RETURN true;
        END IF;
    END LOOP;
    RETURN false;
END
$$;
REVOKE ALL ON FUNCTION contains_any(bytea, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION contains_any(bytea, bytea[]) TO panoptes_app;
-- +goose StatementEnd

-- Cisco's telephones are only known by a name that has the MAC address in it.
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('eye_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR t.sender IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0) OR EXISTS (SELECT 1 FROM alone a WHERE position(replace(a.mac::text, ':', '') IN translate(lower(concat_ws(' ', t.neighbor, t.system_name, t.remote_port)), ':.-', '')) > 0))$q$, $q$$q$),
    ('infrastructure_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR t.port_mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0) OR EXISTS (SELECT 1 FROM alone a WHERE position(replace(a.mac::text, ':', '') IN translate(lower(concat_ws(' ', t.neighbor, t.system_name, t.remote_port)), ':.-', '')) > 0))$q$, $q$$q$),
    ('infrastructure_snapshots', 'goes', 4, $q$(t.method IN ('snmp_fdb', 'snmp_neighbors') AND public.contains_any(t.snapshot, ARRAY(SELECT decode(replace(m.mac::text, ':', ''), 'hex') AS b FROM (SELECT DISTINCT mac FROM macs) m)) OR t.method IN ('snmp_lldp', 'snmp_cdp', 'snmp_edp') AND public.contains_any(t.snapshot, ARRAY(SELECT decode(replace(m.mac::text, ':', ''), 'hex') AS b FROM (SELECT DISTINCT mac FROM macs) m
	UNION ALL SELECT v.b FROM (SELECT DISTINCT mac FROM macs) m, LATERAL (SELECT replace(m.mac::text, ':', '') AS h) s, LATERAL (VALUES
		(convert_to(m.mac::text, 'UTF8')),
		(convert_to(upper(m.mac::text), 'UTF8')),
		(convert_to(replace(m.mac::text, ':', '-'), 'UTF8')),
		(convert_to(upper(replace(m.mac::text, ':', '-')), 'UTF8')),
		(convert_to(s.h, 'UTF8')),
		(convert_to(upper(s.h), 'UTF8')),
		(convert_to(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4), 'UTF8')),
		(convert_to(upper(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4)), 'UTF8'))
	) v (b))))$q$, $q$$q$),
    ('snapshot_chunks', 'goes', 4, $q$public.contains_any(t.chunk, ARRAY(SELECT decode(replace(m.mac::text, ':', ''), 'hex') AS b FROM (SELECT DISTINCT mac FROM macs) m
	UNION ALL SELECT v.b FROM (SELECT DISTINCT mac FROM macs) m, LATERAL (SELECT replace(m.mac::text, ':', '') AS h) s, LATERAL (VALUES
		(convert_to(m.mac::text, 'UTF8')),
		(convert_to(upper(m.mac::text), 'UTF8')),
		(convert_to(replace(m.mac::text, ':', '-'), 'UTF8')),
		(convert_to(upper(replace(m.mac::text, ':', '-')), 'UTF8')),
		(convert_to(s.h, 'UTF8')),
		(convert_to(upper(s.h), 'UTF8')),
		(convert_to(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4), 'UTF8')),
		(convert_to(upper(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4)), 'UTF8'))
	) v (b) UNION ALL SELECT convert_to(device_id, 'UTF8') FROM parts))$q$, $q$$q$),
    ('bus_set_aside', 'goes', 4, $q$public.contains_any(t.data, ARRAY(SELECT decode(replace(m.mac::text, ':', ''), 'hex') AS b FROM (SELECT DISTINCT mac FROM macs) m
	UNION ALL SELECT v.b FROM (SELECT DISTINCT mac FROM macs) m, LATERAL (SELECT replace(m.mac::text, ':', '') AS h) s, LATERAL (VALUES
		(convert_to(m.mac::text, 'UTF8')),
		(convert_to(upper(m.mac::text), 'UTF8')),
		(convert_to(replace(m.mac::text, ':', '-'), 'UTF8')),
		(convert_to(upper(replace(m.mac::text, ':', '-')), 'UTF8')),
		(convert_to(s.h, 'UTF8')),
		(convert_to(upper(s.h), 'UTF8')),
		(convert_to(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4), 'UTF8')),
		(convert_to(upper(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4)), 'UTF8'))
	) v (b) UNION ALL SELECT convert_to(device_id, 'UTF8') FROM parts))$q$, $q$$q$)
ON CONFLICT (table_name, fate) DO UPDATE SET place = EXCLUDED.place, condition = EXCLUDED.condition, changes = EXCLUDED.changes;

-- +goose StatementBegin
CREATE FUNCTION delete_rows_until(p_org text, p_parts text[], p_macs macaddr[], p_spaces text[], p_alone macaddr[], p_until timestamptz, p_max_place integer) RETURNS jsonb
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    s    record;
    n    bigint;
    took jsonb := '{}';
BEGIN
    FOR s IN SELECT * FROM public.device_stores WHERE place <= p_max_place ORDER BY place, table_name, fate LOOP
        EXECUTE 'WITH parts AS (SELECT unnest($2) AS device_id), macs AS (SELECT * FROM unnest($3, $4) m (mac, address_space_id)), alone AS (SELECT unnest($5) AS mac), span AS (SELECT $6 AS until) '
            || CASE WHEN s.fate = 'goes' THEN format('DELETE FROM public.%I t', s.table_name) ELSE format('UPDATE public.%I t SET ', s.table_name) || s.changes END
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
REVOKE ALL ON FUNCTION delete_rows_until(text, text[], macaddr[], text[], macaddr[], timestamptz, integer) FROM PUBLIC;

-- Which of these devices and MAC addresses were really deleted lately in this organization. After a batch, raw readings are only searched for those.
CREATE FUNCTION deleted_lately(p_org text, p_parts text[], p_macs macaddr[]) RETURNS TABLE (parts text[], macs macaddr[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT ARRAY(SELECT d.device_id FROM public.deleted_devices d WHERE d.org_id = p_org AND d.device_id = ANY (coalesce(p_parts, '{}'))),
        ARRAY(
            SELECT DISTINCT h.mac
            FROM (
                SELECT m.mac, public.deletion_hash(k.key, m.mac) AS hash
                FROM (SELECT DISTINCT unnest(coalesce(p_macs, '{}')) AS mac) m
                JOIN public.deletion_keys k ON k.org_id = p_org
                UNION ALL
                SELECT m.mac, sha256(public.deletion_hash(k.key, m.mac) || convert_to(a.address_space_id, 'UTF8')) AS hash
                FROM (SELECT DISTINCT unnest(coalesce(p_macs, '{}')) AS mac) m
                JOIN public.deletion_keys k ON k.org_id = p_org
                JOIN public.address_spaces a ON a.org_id = p_org
            ) h
            JOIN public.deleted_macs dm ON dm.org_id = p_org AND dm.hash = h.hash
            WHERE dm.deleted_at > public.trusted_now() - interval '11 days'
        )
$$;
REVOKE ALL ON FUNCTION deleted_lately(text, text[], macaddr[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deleted_lately(text, text[], macaddr[]) TO panoptes_app;

CREATE FUNCTION delete_device_step(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[], p_revision text DEFAULT NULL, p_defer_raw boolean DEFAULT false)
RETURNS TABLE (r_why text, r_parts text[], r_macs macaddr[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    parts   text[];
    macs    macaddr[];
    spaces  text[];
    alone   macaddr[];
    d       public.devices%ROWTYPE;
    rules   public.deletion_settings%ROWTYPE;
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
    -- One at a time in an organization, then switches before any row locks (matching ingest's retry order)
    -- so deleting raw switch snapshots cannot deadlock with a concurrent switch poll.
    PERFORM pg_advisory_xact_lock(hashtextextended('deleting ' || p_org, 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('switches ' || p_org, 0));
    -- First the scans, then the addresses and then the devices, each in their order, as those do who write about them. So nobody
    -- can write a scan's result, give one of them an address, merge or split it meanwhile. While this waits for a lock, any of
    -- that can have happened: a merge can have added a device, its undo can have set one free that's nobody's part any more, and
    -- there can be another address or scan. So it goes on until it holds all of what's there now.
    LOOP
        parts := public.device_parts(p_org, p_device);
        held := ARRAY(SELECT format('%s %s', t.address_space_id, t.ip) FROM public.addresses_of(p_org, parts) t ORDER BY 1);
        jobs := ARRAY(SELECT j.job_id FROM public.enrichment_jobs j WHERE j.org_id = p_org AND j.device_id = ANY (parts));
        PERFORM FROM public.enrichment_jobs j WHERE j.org_id = p_org AND j.device_id = ANY (parts) ORDER BY j.job_id COLLATE "C" FOR UPDATE;
        PERFORM FROM public.addresses t WHERE t.org_id = p_org AND (t.address_space_id, t.ip) IN (SELECT x.address_space_id, x.ip FROM public.addresses_of(p_org, parts) x) ORDER BY t.address_space_id COLLATE "C", t.ip FOR UPDATE;
        PERFORM FROM public.devices t WHERE t.org_id = p_org AND t.device_id = ANY (parts) ORDER BY t.device_id COLLATE "C" FOR UPDATE;
        EXIT WHEN public.device_parts(p_org, p_device) = parts AND held @> ARRAY(SELECT format('%s %s', t.address_space_id, t.ip) FROM public.addresses_of(p_org, parts) t)
            AND jobs @> ARRAY(SELECT j.job_id FROM public.enrichment_jobs j WHERE j.org_id = p_org AND j.device_id = ANY (parts));
    END LOOP;

    SELECT * INTO d FROM public.devices x WHERE x.org_id = p_org AND x.device_id = p_device;
    IF NOT FOUND OR d.status = 'merged' THEN
        RETURN QUERY SELECT 'unknown'::text, '{}'::text[], '{}'::macaddr[];
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM public.infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = ANY (parts)) THEN
        RETURN QUERY SELECT 'settings'::text, '{}'::text[], '{}'::macaddr[];
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM public.locations l WHERE l.org_id = p_org AND l.switch_device_id = ANY (parts)) THEN
        RETURN QUERY SELECT 'in_use'::text, '{}'::text[], '{}'::macaddr[];
        RETURN;
    END IF;
    CASE p_how
        WHEN 'age' THEN
            SELECT * INTO rules FROM public.deletion_settings x WHERE x.org_id = p_org AND x.by_age;
            IF NOT FOUND THEN RETURN QUERY SELECT 'off'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            days := CASE WHEN d.randomized THEN least(rules.randomized_days, rules.kept_days) ELSE rules.kept_days END;
            IF d.status <> 'retired' OR d.status_at > public.trusted_now() - interval '7 days' THEN RETURN QUERY SELECT 'not_hidden'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            IF cardinality(d.unwatched_by) > 0 THEN RETURN QUERY SELECT 'unwatched'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            IF d.last_seen > public.trusted_now() - make_interval(days => days) OR coalesce(public.watched_since(p_org, d.site_id, d.last_seen, d.device_id), 0) < days THEN RETURN QUERY SELECT 'not_old'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            IF public.is_kept(p_org, p_device) THEN RETURN QUERY SELECT 'kept'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            IF public.is_alerted(p_org, p_device, public.trusted_now()) THEN RETURN QUERY SELECT 'alerted'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
        WHEN 'hand' THEN
            IF NOT EXISTS (SELECT 1 FROM public.deletion_settings x WHERE x.org_id = p_org AND x.by_hand) THEN RETURN QUERY SELECT 'off'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            IF NOT EXISTS (SELECT 1 FROM public.users u WHERE u.org_id = p_org AND u.user_id = p_by AND u.role = 'admin' AND u.disabled_at IS NULL) THEN RETURN QUERY SELECT 'not_admin'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
        WHEN 'again' THEN
            -- Only outside owners already accounted for by this restore can be present.
            -- Earlier orders in the same replay may have anonymized one of them.
            IF public.is_parted(p_org, parts) AND EXISTS (
                SELECT FROM public.parted_devices p WHERE p.org_id=p_org AND p.device_id=ANY(parts)
                  AND p.other_device_id <> '-undone' AND p.other_device_id <> ALL(parts)
                  AND NOT EXISTS (SELECT FROM unnest(p_links) id WHERE p.other_device_id IN (id,'-'||md5(id)))
            ) THEN RETURN QUERY SELECT 'changed'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
            IF NOT coalesce(EXISTS (SELECT 1 FROM public.restores r WHERE r.org_id = p_org AND r.backup_from <= p_at AND r.restored_at >= p_at AND r.replayed_at IS NULL), false) THEN RETURN QUERY SELECT 'not_before'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
    END CASE;
    IF p_parts IS NOT NULL AND ARRAY(SELECT unnest(p_parts) UNION SELECT p_device ORDER BY 1) <> parts THEN
        RETURN QUERY SELECT 'changed'::text, '{}'::text[], '{}'::macaddr[];
        RETURN;
    END IF;

    IF p_revision IS NOT NULL AND p_revision <> public.deletion_revision(p_org, p_device) THEN
        RETURN QUERY SELECT 'changed'::text, '{}'::text[], '{}'::macaddr[];
        RETURN;
    END IF;
    SELECT coalesce(array_agg(m.mac ORDER BY m.mac, m.address_space_id), '{}'), coalesce(array_agg(m.address_space_id ORDER BY m.mac, m.address_space_id), '{}'),
            coalesce(array_agg(DISTINCT m.mac) FILTER (WHERE NOT EXISTS (SELECT 1 FROM public.device_macs o WHERE o.org_id = p_org AND o.mac = m.mac AND o.device_id <> ALL (parts))), '{}')
        INTO macs, spaces, alone FROM public.device_macs m WHERE m.org_id = p_org AND m.device_id = ANY (parts);

    parted := public.is_parted(p_org, parts);
    back := public.would_return(p_org, parts);
    INSERT INTO public.deleted_devices (org_id, device_id, version, seen_from, seen_until, was_gear, part_of, how, deleted_by, deleted_at, returns, parted)
        SELECT p_org, x.device_id, x.version + 1, x.first_seen, x.last_seen,
                x.kind = 'infrastructure' OR EXISTS (SELECT 1 FROM public.location_history h WHERE h.org_id = p_org AND h.switch_device_id = x.device_id), CASE WHEN x.device_id <> p_device THEN p_device END, p_how, p_by, now(), back, parted FROM public.devices x WHERE x.org_id = p_org AND x.device_id = ANY (parts)
        ON CONFLICT (org_id, device_id) DO UPDATE SET version = greatest(deleted_devices.version, EXCLUDED.version), seen_from = EXCLUDED.seen_from, seen_until = EXCLUDED.seen_until, was_gear = EXCLUDED.was_gear, part_of = EXCLUDED.part_of, how = EXCLUDED.how, deleted_at = EXCLUDED.deleted_at, returns = EXCLUDED.returns, parted = EXCLUDED.parted, swept_at = NULL, swept_again_at = NULL;
    INSERT INTO public.deletion_keys (org_id, key) VALUES (p_org, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())) ON CONFLICT DO NOTHING;
    -- A default-space clone owns every space without a more specific owner.
    -- For shared MACs enumerate just the affected spaces, leaving other
    -- owners free to report older evidence. Unshared MACs stay global.
    INSERT INTO public.deleted_macs (org_id,hash,deleted_at)
    SELECT DISTINCT p_org, CASE WHEN s.space='' THEN public.deletion_hash(k.key,m.mac)
        ELSE sha256(public.deletion_hash(k.key,m.mac) || convert_to(s.space,'UTF8')) END, now()
    FROM public.deletion_keys k CROSS JOIN unnest(macs,spaces) m(mac,space)
    CROSS JOIN LATERAL (
        SELECT '' AS space WHERE m.mac=ANY(alone)
        UNION ALL SELECT a.address_space_id FROM public.address_spaces a
        WHERE a.org_id=p_org AND m.mac<>ALL(alone)
            AND (m.space=a.address_space_id OR m.space='' AND NOT EXISTS (
                SELECT FROM public.device_macs x WHERE x.org_id=p_org AND x.mac=m.mac AND x.address_space_id=a.address_space_id))
    ) s WHERE k.org_id=p_org
    ON CONFLICT (org_id,hash) DO UPDATE SET deleted_at=least(now(),greatest(deleted_macs.deleted_at,EXCLUDED.deleted_at));

    IF p_defer_raw THEN
        sums := public.delete_rows_until(p_org, parts, macs, spaces, alone, d.last_seen + interval '1 day', 3);
    ELSE
        sums := public.delete_rows(p_org, parts, macs, spaces, alone, d.last_seen + interval '1 day');
    END IF;
    -- A few kinds of events have a MAC address without the device's ID, so that's the last moment to find them. There are few.
    UPDATE public.events e SET event = public.blanked(e.event, ARRAY(SELECT decode(replace(m::text, ':', ''), 'hex') FROM unnest(alone) m))
        WHERE e.org_id = p_org AND e.type IN ('eye.overrun', 'gateway.new', 'switch.claims_host')
            AND EXISTS (SELECT 1 FROM unnest(alone) m WHERE position(decode(replace(m::text, ':', ''), 'hex') IN e.event) > 0);

    UPDATE public.deleted_devices x SET took = sums WHERE x.org_id = p_org AND x.device_id = p_device;
    RETURN QUERY SELECT ''::text, parts, ARRAY(SELECT DISTINCT m FROM unnest(macs) m ORDER BY 1);
END
$$;
REVOKE ALL ON FUNCTION delete_device_step(text, text, text, text, timestamptz, text[], text[], text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delete_device_step(text, text, text, text, timestamptz, text[], text[], text, boolean) TO panoptes_app;

CREATE OR REPLACE FUNCTION delete_device_checked(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[], p_revision text DEFAULT NULL) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT r.r_why FROM public.delete_device_step(p_org, p_device, p_how, p_by, p_at, p_parts, p_links, p_revision, false) r $$;
REVOKE ALL ON FUNCTION delete_device_checked FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delete_device_checked TO panoptes_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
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
REVOKE ALL ON FUNCTION delete_device_checked FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delete_device_checked TO panoptes_app;
DROP FUNCTION delete_device_step(text, text, text, text, timestamptz, text[], text[], text, boolean);
DROP FUNCTION deleted_lately(text, text[], macaddr[]);
DROP FUNCTION delete_rows_until(text, text[], macaddr[], text[], macaddr[], timestamptz, integer);
DELETE FROM device_stores WHERE table_name IN ('infrastructure_snapshots', 'snapshot_chunks', 'bus_set_aside');
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('eye_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR t.sender IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0))$q$, $q$$q$),
    ('infrastructure_neighbors', 'goes', 0, $q$(t.mac IN (SELECT mac FROM alone) OR t.port_mac IN (SELECT mac FROM alone) OR EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN t.neighbor) > 0))$q$, $q$$q$)
ON CONFLICT (table_name, fate) DO UPDATE SET place = EXCLUDED.place, condition = EXCLUDED.condition, changes = EXCLUDED.changes;
DROP FUNCTION contains_any(bytea, bytea[]);
-- +goose StatementEnd
