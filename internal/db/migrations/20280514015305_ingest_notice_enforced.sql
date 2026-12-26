-- Starts from: function:delete_device_step 7d15d74c2ae3
-- +goose Up

-- What somebody can still want an old device for, though nobody has seen it: a DHCP server or a sign-in still has one of its MAC addresses,
-- its computer account in the directory is used, or a merge or a split with it, or with a part of it, was undone, and no forecast had it before
-- that. Each keeps it for 30 days.
CREATE VIEW device_stays (org_id, device_id, until) AS
    SELECT m.org_id, m.device_id, l.confirmed_at + interval '30 days' FROM device_macs m JOIN dhcp_leases l ON l.org_id = m.org_id AND l.mac = m.mac WHERE l.state <> 'reserved_inactive'
    UNION ALL SELECT m.org_id, m.device_id, s.last_at + interval '30 days' FROM device_macs m JOIN signin_seen s ON s.org_id = m.org_id AND s.mac = m.mac
    UNION ALL SELECT n.org_id, n.device_id, c.last_logon_at + interval '30 days' FROM device_names n JOIN directory_computers c ON c.org_id = n.org_id AND lower(c.cn) = lower(split_part(n.name, '.', 1))
        WHERE n.source <> 'user' AND c.gone_at IS NULL AND c.cn <> ''
    UNION ALL SELECT n.org_id, n.device_id, c.last_logon_at + interval '30 days' FROM device_names n JOIN directory_computers c ON c.org_id = n.org_id AND lower(rtrim(c.account_name, '$')) = lower(split_part(n.name, '.', 1))
        WHERE n.source <> 'user' AND c.gone_at IS NULL AND c.account_name <> ''
    UNION ALL SELECT d.org_id, d.device_id, d.undone_at + interval '30 days' FROM device_decisions d WHERE d.kind <> 'apart' AND d.undone_at IS NOT NULL
    UNION ALL SELECT d.org_id, d.other_device_id, d.undone_at + interval '30 days' FROM device_decisions d WHERE d.kind <> 'apart' AND d.undone_at IS NOT NULL
    UNION ALL SELECT d.org_id, a.new_device_id, d.undone_at + interval '30 days' FROM device_aliases a JOIN device_decisions d ON d.org_id = a.org_id AND d.device_id = a.old_device_id WHERE d.kind <> 'apart' AND d.undone_at IS NOT NULL
    UNION ALL SELECT d.org_id, a.new_device_id, d.undone_at + interval '30 days' FROM device_aliases a JOIN device_decisions d ON d.org_id = a.org_id AND d.other_device_id = a.old_device_id WHERE d.kind <> 'apart' AND d.undone_at IS NOT NULL;
CREATE INDEX device_decisions_undone ON device_decisions (org_id, device_id) WHERE undone_at IS NOT NULL;
CREATE INDEX device_decisions_undone_other ON device_decisions (org_id, other_device_id) WHERE undone_at IS NOT NULL;
CREATE INDEX directory_computers_cn ON directory_computers (org_id, lower(cn));
CREATE INDEX directory_computers_account ON directory_computers (org_id, lower(rtrim(account_name, '$')));

-- The devices that a notice didn't count, because nobody was looking at their network then, or because of a sign of life. They go a week
-- after one that does, or they'd go as soon as an eye is back or the sign is over, without anybody having heard of them.
CREATE TABLE deletion_held (
    org_id    text        NOT NULL REFERENCES organizations,
    device_id text        NOT NULL,
    -- When a notice counted it after all. NULL: none has.
    told_at   timestamptz,
    PRIMARY KEY (org_id, device_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON deletion_held TO panoptes_app;
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('deletion_held', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- The sites that each enrolled eye looks at: its own, and those of its ranges and of the switches and routers that it reads.
-- +goose StatementBegin
CREATE FUNCTION eye_sites(p_org text) RETURNS TABLE (eye_id text, site_id text)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH enrolled AS (
        SELECT e.eye_id, e.site_id FROM eyes e WHERE e.org_id = p_org
            AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL)
    )
    SELECT e.eye_id, e.site_id FROM enrolled e
    UNION SELECT e.eye_id, r.site_id FROM enrolled e JOIN ranges r ON r.org_id = p_org AND r.eye_id = e.eye_id
    UNION SELECT e.eye_id, i.site_id FROM enrolled e JOIN infrastructure_devices i ON i.org_id = p_org AND i.poller_eye_id = e.eye_id AND i.out_of_service_at IS NULL
$$;
-- +goose StatementEnd

-- The eyes that weren't heard within the last hour, or only since then, with each site that they look at. Whatever they saw may still be on
-- its way, and one that's just back may not have looked yet. One that was heard in the future says nothing about now: the clock was
-- ahead then.
-- +goose StatementBegin
CREATE FUNCTION silent_eyes(p_org text, p_now timestamptz) RETURNS TABLE (eye_id text, site_id text, heard_until timestamptz)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT s.eye_id, s.site_id, r.heard_until FROM eye_sites(p_org) s LEFT JOIN eye_reception r ON r.org_id = p_org AND r.eye_id = s.eye_id
    WHERE NOT coalesce(r.heard_until > p_now - interval '1 hour' AND r.heard_until <= p_now + interval '1 minute' AND r.heard_since <= p_now - interval '1 hour', false)
$$;
-- +goose StatementEnd

-- Whether somebody is looking at a device's last network now: it had a day that counts yesterday or today. The rest is as in watched_since.
-- +goose StatementBegin
CREATE FUNCTION watched_lately(p_org text, p_site text, p_since timestamptz, p_device text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    WITH last_address AS (
        SELECT address_space_id, ip FROM bindings WHERE org_id = p_org AND device_id = p_device
        ORDER BY last_held DESC NULLS LAST, binding_id LIMIT 1
    ), switches AS (
        SELECT l.infrastructure_device_id FROM device_macs m JOIN locations l USING (org_id, mac)
        WHERE m.org_id = p_org AND m.device_id = p_device AND l.last_seen >= p_since
            AND NOT EXISTS (SELECT FROM device_macs x WHERE x.org_id = p_org AND x.mac = m.mac AND x.device_id <> p_device)
    )
    SELECT EXISTS (SELECT FROM watched_days w JOIN network_watches n USING (org_id, site_id, day)
        WHERE w.org_id = p_org AND w.site_id = p_site AND w.day BETWEEN (now() AT TIME ZONE 'UTC')::date - 1 AND (now() AT TIME ZONE 'UTC')::date AND bit_count(w.hours::bit(24)) >= 6
            AND (EXISTS (SELECT FROM last_address a WHERE a.address_space_id = n.address_space_id AND a.ip <<= n.network AND NOT (a.ip <<= ANY (n.skipped)))
                OR n.switch_id IN (SELECT infrastructure_device_id FROM switches)))
$$;
-- +goose StatementEnd

-- The days that count for each network and each switch, today first, back to 4096 days ago. watched_since says the same of one device, and
-- decides when it's deleted. Asked for thousands of them, it would go through all of these days for each.
-- +goose StatementBegin
CREATE FUNCTION counted_days(p_org text) RETURNS TABLE (site_id text, address_space_id text, network cidr, skipped cidr[], switch_id text, days bit varying)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT n.site_id, n.address_space_id, n.network, n.skipped, n.switch_id, bit_or(set_bit(repeat('0', 4096)::bit(4096), t.today - n.day, 1))::bit varying
    FROM (SELECT (now() AT TIME ZONE 'UTC')::date AS today) t CROSS JOIN network_watches n JOIN watched_days w USING (org_id, site_id, day)
    WHERE n.org_id = p_org AND bit_count(w.hours::bit(24)) >= 6 AND n.day <= t.today AND n.day > t.today - 4096
    GROUP BY n.site_id, n.address_space_id, n.network, n.skipped, n.switch_id
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION eye_sites, silent_eyes, counted_days, watched_lately TO panoptes_app;
GRANT SELECT ON device_stays TO panoptes_app;

-- Why a device doesn't go by age, or ''. delete_device_step asks once it holds the device.
-- +goose StatementBegin
CREATE FUNCTION refused_by_age(p_org text, p_device text, p_at timestamptz) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    d     devices%ROWTYPE;
    rules deletion_settings%ROWTYPE;
    days  integer;
BEGIN
    SELECT * INTO d FROM devices x WHERE x.org_id = p_org AND x.device_id = p_device;
    SELECT * INTO rules FROM deletion_settings x WHERE x.org_id = p_org AND x.by_age;
    IF NOT FOUND THEN RETURN 'off'; END IF;
    days := CASE WHEN d.randomized THEN least(rules.randomized_days, rules.kept_days) ELSE rules.kept_days END;
    IF d.status <> 'retired' OR d.status_at > p_at - interval '7 days' THEN RETURN 'not_hidden'; END IF;
    IF cardinality(d.unwatched_by) > 0 OR d.site_id IN (SELECT e.site_id FROM silent_eyes(p_org, now()) e) THEN RETURN 'unwatched'; END IF;
    IF d.last_seen > p_at - make_interval(days => days) OR coalesce(watched_since(p_org, d.site_id, d.last_seen, d.device_id), 0) < days THEN RETURN 'not_old'; END IF;
    IF NOT watched_lately(p_org, d.site_id, d.last_seen, d.device_id) THEN RETURN 'unwatched'; END IF;
    IF is_kept(p_org, p_device) OR EXISTS (SELECT 1 FROM device_stays s WHERE s.org_id = p_org AND s.device_id = p_device AND s.until > p_at) THEN RETURN 'kept'; END IF;
    IF EXISTS (SELECT 1 FROM deletion_held h WHERE h.org_id = p_org AND h.device_id = p_device AND (h.told_at IS NULL OR h.told_at > p_at - interval '7 days')) THEN RETURN 'untold'; END IF;
    IF is_alerted(p_org, p_device, p_at) THEN RETURN 'alerted'; END IF;
    RETURN '';
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION delete_device_step(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[], p_revision text DEFAULT NULL, p_defer_raw boolean DEFAULT false)
RETURNS TABLE (r_why text, r_parts text[], r_macs macaddr[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    parts   text[];
    macs    macaddr[];
    spaces  text[];
    alone   macaddr[];
    d       public.devices%ROWTYPE;
    why     text;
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
    -- People have a week between the notice and the first deletion, whichever version asks. This holds the notice until the device
    -- is done: whoever turns the switch off or shortens the wait meanwhile takes it back after that.
    IF p_how = 'age' THEN
        PERFORM FROM public.deletion_state s WHERE s.org_id = p_org AND s.announced_at <= public.trusted_now() - interval '7 days' FOR SHARE;
        IF NOT FOUND THEN RETURN QUERY SELECT 'off'::text, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
    END IF;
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
            why := public.refused_by_age(p_org, p_device, public.trusted_now());
            IF why <> '' THEN RETURN QUERY SELECT why, '{}'::text[], '{}'::macaddr[]; RETURN; END IF;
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
-- +goose StatementEnd

-- Where devices went by age before people were told of it, the first report would come with one for each day since.
INSERT INTO deletion_state (org_id, told_until) SELECT DISTINCT x.org_id, (now() AT TIME ZONE 'UTC')::date - 1 FROM deleted_devices x WHERE x.how = 'age'
    ON CONFLICT (org_id) DO UPDATE SET told_until = EXCLUDED.told_until WHERE deletion_state.told_until IS NULL AND deletion_state.ran_at IS NULL;

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION delete_device_step(p_org text, p_device text, p_how text, p_by text, p_at timestamptz, p_parts text[], p_links text[], p_revision text DEFAULT NULL, p_defer_raw boolean DEFAULT false)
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
-- +goose StatementEnd
DROP FUNCTION refused_by_age, counted_days, watched_lately, silent_eyes, eye_sites;
DELETE FROM device_stores WHERE table_name = 'deletion_held';
DROP TABLE deletion_held;
DROP VIEW device_stays;
DROP INDEX directory_computers_cn;
DROP INDEX directory_computers_account;
DROP INDEX device_decisions_undone;
DROP INDEX device_decisions_undone_other;
