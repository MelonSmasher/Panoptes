-- +goose Up
-- Starts from: function:delete_device_checked ce747a047cd9
-- The version before calls delete_device, which stays in place. Its seven-argument
-- call to the new helper still works because the revision defaults to NULL.
-- +goose StatementBegin
-- Repeated sightings leave the revision alone. A different owner, even
-- with the same number of parts or addresses, changes it.
CREATE FUNCTION deletion_revision(p_org text, p_device text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH parts AS (SELECT unnest(public.device_parts(p_org,p_device)) AS id),
    ownership AS (
        SELECT 'part' AS kind, id, '' AS space, '' AS address FROM parts
        UNION ALL SELECT 'mac', m.device_id, m.address_space_id, m.mac::text FROM public.device_macs m
            WHERE m.org_id=p_org AND m.mac IN (SELECT mac FROM public.device_macs WHERE org_id=p_org AND device_id IN (SELECT id FROM parts))
        UNION ALL SELECT 'binding', device_id, address_space_id, jsonb_build_array(binding_id,ip,mac,earlier_macs)::text FROM public.bindings
            WHERE org_id=p_org AND device_id IN (SELECT id FROM parts)
        UNION ALL SELECT 'history', device_id, address_space_id, jsonb_build_array(binding_id,ip,mac,earlier_macs)::text FROM public.binding_history
            WHERE org_id=p_org AND device_id IN (SELECT id FROM parts)
        UNION ALL SELECT 'address', p_device, a.address_space_id, a.ip::text FROM public.addresses_of(p_org,public.device_parts(p_org,p_device)) a
    )
    SELECT encode(sha256(convert_to(jsonb_build_array(p_org,p_device,
        jsonb_agg(to_jsonb(o) ORDER BY kind,id,space,address))::text,'UTF8')), 'hex') FROM ownership o
$$;
REVOKE ALL ON FUNCTION deletion_revision FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deletion_revision TO panoptes_app;
DROP FUNCTION delete_device_checked;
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
            IF NOT coalesce(EXISTS (SELECT 1 FROM restores r WHERE r.org_id = p_org AND r.backup_from <= p_at AND r.restored_at >= p_at), false) THEN RETURN 'not_before'; END IF;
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
-- +goose StatementEnd
-- +goose Down
-- +goose StatementBegin
DROP FUNCTION delete_device_checked;
CREATE OR REPLACE FUNCTION delete_device_checked(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[]) RETURNS text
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
DROP FUNCTION deletion_revision;
-- +goose StatementEnd
