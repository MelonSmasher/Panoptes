-- Behind some ports there's another switch that nobody reads. Its hosts are on that port as far as anyone can see, but
-- they aren't plugged in there. Nobody could tell, so everybody behind it was new on the port, and at it.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE infrastructure_interfaces
    -- Hosts on the port are only somewhere behind it: a switch announces itself there, or it's crowded. That switch can be
    -- one that's read, and then role is uplink. False if an administrator says that hosts are plugged in there. NULL:
    -- nobody has looked at it since there's this column, so whatever it turns out to be is no news.
    ADD COLUMN leads_on boolean,
    -- It's only known by the crowd: nobody there says that it's a switch.
    ADD COLUMN by_crowd boolean NOT NULL DEFAULT false,
    -- yes: many devices are on it, or were, and nobody has pulled the cable since. maybe: they were in one reading, and the next
    -- one decides. See topology.Crowding. crowd_at is when that began, and crowd_sure_at when it was clear, whatever had been there
    -- before: at the first look, or when they were back after the port had lost its link.
    ADD COLUMN crowd         text NOT NULL DEFAULT '' CHECK (crowd IN ('', 'maybe', 'yes')),
    ADD COLUMN crowd_at      timestamptz,
    ADD COLUMN crowd_sure_at timestamptz,
    -- That the port leads on to something has been told, or was like that when the switch was first read. leads_unread says that
    -- it's something that nobody reads. Until a switch at the other end that's read has confirmed that it's there, it isn't told:
    -- leads_since is when it began to look like that, and leads_checked when that switch was read since then, without saying so.
    ADD COLUMN leads_told    boolean NOT NULL DEFAULT false,
    ADD COLUMN leads_unread  boolean NOT NULL DEFAULT false,
    ADD COLUMN leads_since   timestamptz,
    ADD COLUMN leads_checked timestamptz,
    -- When it was found to lead on, or got its link since then, and since when what was told isn't there. After an hour, it's
    -- forgotten, so that nobody has it told again and again by announcing something else for a moment.
    ADD COLUMN leads_seen_at  timestamptz,
    ADD COLUMN leads_quiet_at timestamptz,
    ADD CHECK ((crowd = '') = (crowd_at IS NULL)),
    ADD CHECK (crowd = 'yes' OR crowd_sure_at IS NULL);

-- What was known of where a port leads, as a row of infrastructure_interfaces, while the switch doesn't have it: a member of a stack
-- is restarting.
ALTER TABLE port_states ADD COLUMN led jsonb;

-- The look at the neighbors in the round before the newest one. If one that was there until then is missing in the newest, it may
-- not have announced itself again yet.
ALTER TABLE infrastructure_state ADD COLUMN neighbors_before timestamptz;

-- Whether the host was plugged in there, or only somewhere behind, by what was known when it got there. It stays what it
-- was, whatever becomes of the port. NULL: from before anybody noted it.
ALTER TABLE locations ADD COLUMN exact boolean;
ALTER TABLE location_history ADD COLUMN exact boolean;

-- Whoever is told of new devices is told of a new switch too, until they say otherwise.
INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, randomized, roaming, created_at)
    SELECT org_id, 'switch_on_port', channel_id, all_sites, randomized, false, now() FROM notification_subscriptions WHERE trigger = 'new_device'
    ON CONFLICT DO NOTHING;
INSERT INTO notification_subscription_sites (org_id, trigger, channel_id, site_id)
    SELECT org_id, 'switch_on_port', channel_id, site_id FROM notification_subscription_sites WHERE trigger = 'new_device' ON CONFLICT DO NOTHING;

-- The new kind of event names the switch with the port, and has to go with it when that's deleted.
-- Starts from: function:delete_leftovers 159c14ecb7b7
-- +goose StatementBegin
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
            OR gear AND e.type IN ('device.moved', 'device.vlan_changed', 'device.new_on_port', 'switch.on_port', 'gateway.new'))
        AND EXISTS (SELECT 1 FROM unnest(bytes) x WHERE position(x IN e.event) > 0);
    UPDATE deleted_devices x SET swept_at = now(), swept_again_at = CASE WHEN x.deleted_at < public.trusted_now() - interval '7 days' THEN now() END,
            seen_from = CASE WHEN x.deleted_at >= public.trusted_now() - interval '7 days' THEN x.seen_from END, seen_until = CASE WHEN x.deleted_at >= public.trusted_now() - interval '7 days' THEN x.seen_until END WHERE x.org_id = p_org AND x.device_id = ANY (late);
    RETURN cardinality(late);
END
$$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- +goose StatementBegin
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
-- +goose StatementEnd
DELETE FROM notification_subscriptions WHERE trigger = 'switch_on_port';
ALTER TABLE port_states DROP COLUMN led;
ALTER TABLE infrastructure_state DROP COLUMN neighbors_before;
ALTER TABLE location_history DROP COLUMN exact;
ALTER TABLE locations DROP COLUMN exact;
ALTER TABLE infrastructure_interfaces DROP COLUMN leads_quiet_at, DROP COLUMN leads_seen_at, DROP COLUMN leads_checked, DROP COLUMN leads_since, DROP COLUMN leads_unread, DROP COLUMN leads_told, DROP COLUMN crowd_sure_at, DROP COLUMN crowd_at, DROP COLUMN crowd, DROP COLUMN by_crowd, DROP COLUMN leads_on;
