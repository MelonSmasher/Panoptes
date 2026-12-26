-- +goose Up
-- Starts from: function:single_end d0bb34c8f4f7
-- Starts from: function:enroll_eye 3360fc64b5eb
-- Starts from: trigger:infrastructure_devices.single_end 3744859a98a8
-- Starts from: trigger:bindings.single_end cfd2b8b3312a
-- Starts from: trigger:addresses.single_end efa457e8e96f

-- Why a device isn't read over SNMP any more although nobody has stopped that. It's there until somebody has it read again,
-- or doesn't want to. It has no foreign key to devices on purpose: whoever ends an approval holds that, and a deletion holds
-- the device first and waits for the approval. Deletion takes this table after single_approvals (by name), so it finds what
-- was written while it waited.
CREATE TABLE single_endings (
    org_id    text        NOT NULL REFERENCES organizations,
    device_id text        NOT NULL,
    kind      integer     NOT NULL,
    ip        inet        NOT NULL,
    why       text        NOT NULL CHECK (why IN ('address_taken', 'other_mac', 'contested', 'eye', 'switch', 'changed', 'other_device', 'login')),
    ended_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, device_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON single_endings TO panoptes_app;
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('single_endings', 'goes', 0, 't.device_id IN (SELECT device_id FROM parts)', ''),
    ('single_kinds', 'goes', 0, 't.device_id IN (SELECT device_id FROM parts)', '');

ALTER TABLE single_approvals
    -- What the eye said when the device refused the login. It's empty once it lets the eye in.
    ADD COLUMN refused_why text NOT NULL DEFAULT '',
    -- Since when something with another SNMPv3 engine answers there. Anybody in the network can say that, so it ends nothing.
    ADD COLUMN other_since timestamptz,
    -- When restore.sh brought it back from a backup. By now, its address can be anybody's, so nobody asks there until somebody
    -- says that it's still the same device. Whoever has it read again starts a new one, without this.
    ADD COLUMN restored_at timestamptz;

-- Whether a device or its address is read as network gear. What's out of service or displaced isn't: its address can be another device's.
-- +goose StatementBegin
CREATE FUNCTION is_network_gear(p_org text, p_device text, p_space text, p_ip inet) RETURNS boolean LANGUAGE sql STABLE AS $$
    WITH gear AS (
        SELECT i.device_id, i.address_space_id, i.address, i.infrastructure_device_id FROM public.infrastructure_devices i
        WHERE i.org_id = p_org AND i.out_of_service_at IS NULL AND i.displaced_at IS NULL
    ), its AS (
        SELECT p_space AS space, p_ip AS ip
        UNION SELECT b.address_space_id, b.ip FROM public.bindings b WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL
    )
    SELECT EXISTS (SELECT FROM gear g WHERE g.device_id = p_device
            OR EXISTS (SELECT FROM public.device_aliases a WHERE a.org_id = p_org AND (a.old_device_id = g.device_id AND a.new_device_id = p_device OR a.new_device_id = g.device_id AND a.old_device_id = p_device)))
        OR EXISTS (SELECT FROM gear g JOIN its ON g.address_space_id = its.space AND g.address = its.ip)
        OR EXISTS (SELECT FROM public.infrastructure_addresses n JOIN gear g USING (infrastructure_device_id) JOIN its ON n.address_space_id = its.space AND n.ip = its.ip WHERE n.org_id = p_org);
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION is_network_gear(text, text, text, inet) TO panoptes_app;

-- What a device has given values for over SNMP, and since when: 1 a printer, 2 a battery backup, 3 a storage box. It's a sign of
-- what it is, so it stays when its readings start over or nobody reads it any more. It's written while the approval is held,
-- so it has no foreign key to devices either.
CREATE TABLE single_kinds (
    org_id    text        NOT NULL REFERENCES organizations,
    device_id text        NOT NULL,
    kind      integer     NOT NULL CHECK (kind BETWEEN 1 AND 3),
    since     timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON single_kinds TO panoptes_app;
-- +goose StatementBegin
CREATE FUNCTION classify_single_kind() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM public.classify_again(NEW.org_id, ARRAY[NEW.device_id]);
    PERFORM public.classify_again(NEW.org_id, ARRAY(SELECT a.new_device_id FROM public.device_aliases a WHERE a.org_id = NEW.org_id AND a.old_device_id = NEW.device_id));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER classify_single_kind AFTER INSERT OR UPDATE OF kind ON single_kinds FOR EACH ROW EXECUTE FUNCTION classify_single_kind();

-- +goose StatementBegin
CREATE FUNCTION single_ended(gone public.single_approvals, p_why text) RETURNS void LANGUAGE sql AS $$
    INSERT INTO public.single_endings (org_id, device_id, kind, ip, why) VALUES (gone.org_id, gone.device_id, gone.kind, gone.ip, p_why)
        ON CONFLICT (org_id, device_id) DO UPDATE SET kind = EXCLUDED.kind, ip = EXCLUDED.ip, why = EXCLUDED.why, ended_at = EXCLUDED.ended_at;
$$;
-- +goose StatementEnd
-- The trigger runs as whoever changes an address.
GRANT EXECUTE ON FUNCTION single_ended(public.single_approvals, text) TO panoptes_app;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION single_end() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 gone public.single_approvals;
BEGIN
 -- Each says why, so that the device's page can. A press on "Stop reading it" doesn't come through here.
 IF TG_TABLE_NAME='device_aliases' THEN
  -- Several at once, in the order in which everybody else locks them.
  IF TG_OP<>'INSERT' THEN
   PERFORM FROM public.single_approvals a WHERE a.org_id=OLD.org_id AND a.device_id IN (OLD.old_device_id,OLD.new_device_id) ORDER BY a.device_id COLLATE "C" FOR UPDATE;
   FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=OLD.org_id AND a.device_id IN (OLD.old_device_id,OLD.new_device_id) RETURNING a.* LOOP
    PERFORM public.single_ended(gone, 'changed');
   END LOOP;
  END IF;
  IF TG_OP<>'DELETE' THEN
   PERFORM FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.device_id IN (NEW.old_device_id,NEW.new_device_id) ORDER BY a.device_id COLLATE "C" FOR UPDATE;
   FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.device_id IN (NEW.old_device_id,NEW.new_device_id) RETURNING a.* LOOP
    PERFORM public.single_ended(gone, 'changed');
   END LOOP;
  END IF;
 ELSIF TG_TABLE_NAME='device_decisions' THEN
  PERFORM FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.device_id IN (NEW.device_id,NEW.other_device_id) ORDER BY a.device_id COLLATE "C" FOR UPDATE;
  FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.device_id IN (NEW.device_id,NEW.other_device_id) RETURNING a.* LOOP
   PERFORM public.single_ended(gone, 'changed');
  END LOOP;
 ELSIF TG_TABLE_NAME='device_macs' THEN
  IF TG_OP='UPDATE' THEN
   PERFORM FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.device_id IN (OLD.device_id,NEW.device_id) ORDER BY a.device_id COLLATE "C" FOR UPDATE;
   FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.device_id IN (OLD.device_id,NEW.device_id) RETURNING a.* LOOP
    PERFORM public.single_ended(gone, 'changed');
   END LOOP;
  ELSIF NOT EXISTS (SELECT FROM public.deleted_devices d WHERE d.org_id=OLD.org_id AND d.device_id=OLD.device_id) THEN
   PERFORM FROM public.single_approvals a WHERE a.org_id=OLD.org_id AND a.device_id=OLD.device_id FOR UPDATE;
   FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=OLD.org_id AND a.device_id=OLD.device_id RETURNING a.* LOOP
    PERFORM public.single_ended(gone, 'changed');
   END LOOP;
  END IF;
 ELSIF TG_TABLE_NAME='eye_keys' THEN
  PERFORM FROM public.single_approvals a WHERE a.org_id=OLD.org_id AND a.eye_id=OLD.eye_id ORDER BY a.device_id COLLATE "C" FOR UPDATE;
  FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=OLD.org_id AND a.eye_id=OLD.eye_id RETURNING a.* LOOP
   PERFORM public.single_ended(gone, 'eye');
  END LOOP;
 ELSIF TG_TABLE_NAME='addresses' THEN
  FOR gone IN DELETE FROM public.single_approvals a WHERE (NOT a.v3 OR a.engine_id IS NULL) AND a.org_id=NEW.org_id AND a.address_space_id=NEW.address_space_id AND a.ip=NEW.ip RETURNING a.* LOOP
   PERFORM public.single_ended(gone, 'contested');
  END LOOP;
 ELSIF TG_TABLE_NAME='bindings' THEN
  -- With SNMPv3, the same device can have another MAC address: a storage box has several network ports. The eye signs nothing
  -- for another engine than the one that has answered before. And a MAC address that nobody knew isn't another one.
  FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.address_space_id=NEW.address_space_id AND a.ip=NEW.ip AND (a.device_id IS DISTINCT FROM NEW.device_id
    OR (a.approved_mac IS DISTINCT FROM NEW.mac AND NOT (a.v3 AND (a.engine_id IS NOT NULL OR a.approved_mac IS NULL)))
    OR (NEW.contested AND (NOT a.v3 OR a.engine_id IS NULL))) RETURNING a.* LOOP
   PERFORM public.single_ended(gone, CASE WHEN gone.device_id IS DISTINCT FROM NEW.device_id THEN 'address_taken'
    WHEN gone.approved_mac IS DISTINCT FROM NEW.mac AND NOT (gone.v3 AND gone.approved_mac IS NULL) THEN 'other_mac' ELSE 'contested' END);
  END LOOP;
  -- From now on it's known, so the next one is another.
  IF NEW.mac IS NOT NULL THEN
   UPDATE public.single_approvals a SET approved_mac=NEW.mac WHERE a.org_id=NEW.org_id AND a.address_space_id=NEW.address_space_id AND a.ip=NEW.ip AND a.v3 AND a.approved_mac IS NULL;
  END IF;
 ELSIF TG_TABLE_NAME='infrastructure_devices' THEN
  PERFORM FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND (a.device_id=NEW.device_id OR (a.address_space_id=NEW.address_space_id AND a.ip=NEW.address)) ORDER BY a.device_id COLLATE "C" FOR UPDATE;
  FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND (a.device_id=NEW.device_id OR (a.address_space_id=NEW.address_space_id AND a.ip=NEW.address)) RETURNING a.* LOOP
   PERFORM public.single_ended(gone, 'switch');
  END LOOP;
 ELSE
  FOR gone IN DELETE FROM public.single_approvals a WHERE a.org_id=NEW.org_id AND a.address_space_id=NEW.address_space_id AND a.ip=NEW.ip
    AND EXISTS (SELECT FROM public.infrastructure_devices i WHERE i.org_id=NEW.org_id AND i.infrastructure_device_id=NEW.infrastructure_device_id AND i.out_of_service_at IS NULL AND i.displaced_at IS NULL) RETURNING a.* LOOP
   PERFORM public.single_ended(gone, 'switch');
  END LOOP;
 END IF;
 RETURN NULL;
END
$$;
-- +goose StatementEnd

-- parted_devices also records mere sightings at a switch's address; only a real change of a device's MACs ends its approval.
DROP TRIGGER single_end ON parted_devices;
CREATE TRIGGER single_end_moved AFTER UPDATE OF device_id ON device_macs FOR EACH ROW
    WHEN (OLD.device_id IS DISTINCT FROM NEW.device_id) EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end_left AFTER DELETE ON device_macs FOR EACH ROW EXECUTE FUNCTION single_end();

-- Ingest writes every binding and address that it has heard of again, with all of their columns. The function is only called if something
-- about them has changed, so that nobody pays for this who doesn't read anything like that.
DROP TRIGGER single_end ON bindings;
CREATE TRIGGER single_end AFTER INSERT ON bindings FOR EACH ROW WHEN (NEW.closed_at IS NULL) EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end_changed AFTER UPDATE OF device_id,mac,contested,closed_at ON bindings FOR EACH ROW
    WHEN (NEW.closed_at IS NULL AND (OLD.device_id,OLD.mac,OLD.contested,OLD.closed_at) IS DISTINCT FROM (NEW.device_id,NEW.mac,NEW.contested,NEW.closed_at)) EXECUTE FUNCTION single_end();
DROP TRIGGER single_end ON addresses;
CREATE TRIGGER single_end AFTER INSERT ON addresses FOR EACH ROW WHEN (NEW.contest_until='infinity') EXECUTE FUNCTION single_end();
CREATE TRIGGER single_end_changed AFTER UPDATE OF contest_until ON addresses FOR EACH ROW
    WHEN (NEW.contest_until='infinity' AND OLD.contest_until IS DISTINCT FROM NEW.contest_until) EXECUTE FUNCTION single_end();

-- One that comes back into service ends what's read at its address, and one that's out of service or displaced doesn't.
DROP TRIGGER single_end ON infrastructure_devices;
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF device_id,address,address_space_id,out_of_service_at,displaced_at ON infrastructure_devices FOR EACH ROW WHEN (NEW.out_of_service_at IS NULL AND NEW.displaced_at IS NULL) EXECUTE FUNCTION single_end();

-- Its approvals are locked before the eye now. Nothing else is different.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enroll_eye(
    p_secret_hash bytea, p_nkey text, p_curve_key text, p_name text, p_had_version bigint, p_new_eye_id text,
    OUT outcome text, OUT o_org_id text, OUT o_site_id text, OUT o_eye_id text
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    token  public.enrollment_tokens;
    -- Not now(), which is when the caller's transaction began. That may be long ago.
    moment timestamptz;
BEGIN
    IF p_had_version NOT BETWEEN 0 AND (1::bigint << 62) OR char_length(p_name) > 100 THEN
        RAISE EXCEPTION 'enroll_eye: that is no version or no name' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT t.* INTO token FROM public.enrollment_tokens t WHERE t.secret_hash = p_secret_hash;
    -- The token is checked twice, and the first time without a lock. So nobody can hold one with a
    -- token that isn't good any more.
    FOR locked IN 0..1 LOOP
        IF locked = 1 THEN
            -- The lock on settings, which everybody takes before any other. See LockSettings in
            -- internal/enroll/server.
            PERFORM pg_advisory_xact_lock(hashtextextended('settings ' || token.org_id, 0));
            -- This lock makes two eyes with the same token take turns.
            SELECT t.* INTO token FROM public.enrollment_tokens t WHERE t.secret_hash = p_secret_hash FOR UPDATE;
        END IF;
        IF token.token_id IS NULL THEN
            outcome := 'unknown';
            RETURN;
        END IF;
        o_org_id := token.org_id;
        moment := clock_timestamp();

        IF token.used_at IS NOT NULL THEN
            SELECT e.site_id, e.eye_id INTO o_site_id, o_eye_id
            FROM public.eye_keys k JOIN public.eyes e ON e.org_id = k.org_id AND e.eye_id = k.eye_id
            WHERE k.org_id = token.org_id AND k.eye_id = token.used_by_eye_id AND k.enrolled_at = token.used_at
                AND k.nkey = p_nkey AND k.curve_key = p_curve_key AND k.revoked_at IS NULL;
            outcome := CASE WHEN FOUND THEN 'again' ELSE 'used' END;
            RETURN;
        ELSIF token.revoked_at IS NOT NULL THEN
            outcome := 'revoked';
            RETURN;
        ELSIF token.expires_at <= moment THEN
            outcome := 'expired';
            RETURN;
        ELSIF token.eye_id IS NULL AND p_name = '' THEN
            outcome := 'nameless';
            RETURN;
        END IF;
    END LOOP;

    IF token.eye_id IS NOT NULL THEN
        o_eye_id := token.eye_id;
        -- What it reads one by one ends with its old keys. Everybody takes those before the eye.
        PERFORM FROM public.single_approvals a WHERE a.org_id = token.org_id AND a.eye_id = token.eye_id ORDER BY a.device_id COLLATE "C" FOR UPDATE;
        SELECT e.site_id INTO STRICT o_site_id FROM public.eyes e
        WHERE e.org_id = token.org_id AND e.eye_id = token.eye_id FOR NO KEY UPDATE;
        UPDATE public.eye_keys k SET revoked_at = moment
        WHERE k.org_id = token.org_id AND k.eye_id = token.eye_id AND k.revoked_at IS NULL;
    ELSE
        o_eye_id := p_new_eye_id;
        o_site_id := token.site_id;
        INSERT INTO public.eyes (org_id, eye_id, site_id, name, routed_address_space_id)
        SELECT s.org_id, p_new_eye_id, s.site_id, p_name, s.address_space_id
        FROM public.sites s WHERE s.org_id = token.org_id AND s.site_id = token.site_id;
    END IF;
    INSERT INTO public.eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at)
    VALUES (token.org_id, o_eye_id, p_nkey, p_curve_key, moment);
    UPDATE public.enrollment_tokens t SET used_at = moment, used_by_eye_id = o_eye_id
    WHERE t.org_id = token.org_id AND t.token_id = token.token_id;
    -- What the eye had was sealed to its old keys. Until the api has written a config for these, it
    -- has no other.
    UPDATE public.eyes e SET config_incomplete_since = moment, config_above = greatest(e.config_above, p_had_version)
    WHERE e.org_id = token.org_id AND e.eye_id = o_eye_id;
    PERFORM pg_notify('eye_config_incomplete', '');
    outcome := 'enrolled';
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enroll_eye(
    p_secret_hash bytea, p_nkey text, p_curve_key text, p_name text, p_had_version bigint, p_new_eye_id text,
    OUT outcome text, OUT o_org_id text, OUT o_site_id text, OUT o_eye_id text
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    token  public.enrollment_tokens;
    -- Not now(), which is when the caller's transaction began. That may be long ago.
    moment timestamptz;
BEGIN
    IF p_had_version NOT BETWEEN 0 AND (1::bigint << 62) OR char_length(p_name) > 100 THEN
        RAISE EXCEPTION 'enroll_eye: that is no version or no name' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT t.* INTO token FROM public.enrollment_tokens t WHERE t.secret_hash = p_secret_hash;
    -- The token is checked twice, and the first time without a lock. So nobody can hold one with a
    -- token that isn't good any more.
    FOR locked IN 0..1 LOOP
        IF locked = 1 THEN
            -- The lock on settings, which everybody takes before any other. See LockSettings in
            -- internal/enroll/server.
            PERFORM pg_advisory_xact_lock(hashtextextended('settings ' || token.org_id, 0));
            -- This lock makes two eyes with the same token take turns.
            SELECT t.* INTO token FROM public.enrollment_tokens t WHERE t.secret_hash = p_secret_hash FOR UPDATE;
        END IF;
        IF token.token_id IS NULL THEN
            outcome := 'unknown';
            RETURN;
        END IF;
        o_org_id := token.org_id;
        moment := clock_timestamp();

        IF token.used_at IS NOT NULL THEN
            SELECT e.site_id, e.eye_id INTO o_site_id, o_eye_id
            FROM public.eye_keys k JOIN public.eyes e ON e.org_id = k.org_id AND e.eye_id = k.eye_id
            WHERE k.org_id = token.org_id AND k.eye_id = token.used_by_eye_id AND k.enrolled_at = token.used_at
                AND k.nkey = p_nkey AND k.curve_key = p_curve_key AND k.revoked_at IS NULL;
            outcome := CASE WHEN FOUND THEN 'again' ELSE 'used' END;
            RETURN;
        ELSIF token.revoked_at IS NOT NULL THEN
            outcome := 'revoked';
            RETURN;
        ELSIF token.expires_at <= moment THEN
            outcome := 'expired';
            RETURN;
        ELSIF token.eye_id IS NULL AND p_name = '' THEN
            outcome := 'nameless';
            RETURN;
        END IF;
    END LOOP;

    IF token.eye_id IS NOT NULL THEN
        o_eye_id := token.eye_id;
        SELECT e.site_id INTO STRICT o_site_id FROM public.eyes e
        WHERE e.org_id = token.org_id AND e.eye_id = token.eye_id FOR NO KEY UPDATE;
        UPDATE public.eye_keys k SET revoked_at = moment
        WHERE k.org_id = token.org_id AND k.eye_id = token.eye_id AND k.revoked_at IS NULL;
    ELSE
        o_eye_id := p_new_eye_id;
        o_site_id := token.site_id;
        INSERT INTO public.eyes (org_id, eye_id, site_id, name, routed_address_space_id)
        SELECT s.org_id, p_new_eye_id, s.site_id, p_name, s.address_space_id
        FROM public.sites s WHERE s.org_id = token.org_id AND s.site_id = token.site_id;
    END IF;
    INSERT INTO public.eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at)
    VALUES (token.org_id, o_eye_id, p_nkey, p_curve_key, moment);
    UPDATE public.enrollment_tokens t SET used_at = moment, used_by_eye_id = o_eye_id
    WHERE t.org_id = token.org_id AND t.token_id = token.token_id;
    -- What the eye had was sealed to its old keys. Until the api has written a config for these, it
    -- has no other.
    UPDATE public.eyes e SET config_incomplete_since = moment, config_above = greatest(e.config_above, p_had_version)
    WHERE e.org_id = token.org_id AND e.eye_id = o_eye_id;
    PERFORM pg_notify('eye_config_incomplete', '');
    outcome := 'enrolled';
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION single_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='device_aliases' THEN
  IF TG_OP<>'INSERT' THEN
   DELETE FROM public.single_approvals WHERE org_id=OLD.org_id AND device_id IN (OLD.old_device_id,OLD.new_device_id);
  END IF;
  IF TG_OP<>'DELETE' THEN
   DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND device_id IN (NEW.old_device_id,NEW.new_device_id);
  END IF;
 ELSIF TG_TABLE_NAME IN ('device_decisions','parted_devices') THEN
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND device_id IN (NEW.device_id,NEW.other_device_id);
 ELSIF TG_TABLE_NAME='eye_keys' THEN
  DELETE FROM public.single_approvals WHERE org_id=OLD.org_id AND eye_id=OLD.eye_id;
 ELSIF TG_TABLE_NAME='addresses' THEN
  DELETE FROM public.single_approvals WHERE (NOT v3 OR engine_id IS NULL) AND org_id=NEW.org_id AND address_space_id=NEW.address_space_id AND ip=NEW.ip;
 ELSIF TG_TABLE_NAME='bindings' THEN
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND address_space_id=NEW.address_space_id AND ip=NEW.ip
   AND (device_id IS DISTINCT FROM NEW.device_id OR approved_mac IS DISTINCT FROM NEW.mac OR (NEW.contested AND (NOT v3 OR engine_id IS NULL)));
 ELSIF TG_TABLE_NAME='infrastructure_devices' THEN
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND (device_id=NEW.device_id OR (address_space_id=NEW.address_space_id AND ip=NEW.address));
 ELSE
  DELETE FROM public.single_approvals WHERE org_id=NEW.org_id AND address_space_id=NEW.address_space_id AND ip=NEW.ip;
 END IF;
 RETURN NULL;
END
$$;
-- +goose StatementEnd
ALTER TABLE single_approvals DROP COLUMN refused_why, DROP COLUMN other_since, DROP COLUMN restored_at;
DROP FUNCTION is_network_gear(text, text, text, inet);
DROP TRIGGER single_end_moved ON device_macs;
DROP TRIGGER single_end_left ON device_macs;
CREATE TRIGGER single_end AFTER INSERT ON parted_devices FOR EACH ROW EXECUTE FUNCTION single_end();
DROP TRIGGER single_end ON infrastructure_devices;
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF device_id,address,address_space_id ON infrastructure_devices FOR EACH ROW EXECUTE FUNCTION single_end();
DROP TRIGGER single_end ON bindings;
DROP TRIGGER single_end_changed ON bindings;
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF device_id,mac,contested,closed_at ON bindings FOR EACH ROW WHEN (NEW.closed_at IS NULL) EXECUTE FUNCTION single_end();
DROP TRIGGER single_end ON addresses;
DROP TRIGGER single_end_changed ON addresses;
CREATE TRIGGER single_end AFTER INSERT OR UPDATE OF contest_until ON addresses FOR EACH ROW WHEN (NEW.contest_until='infinity') EXECUTE FUNCTION single_end();
DROP FUNCTION single_ended(public.single_approvals, text);
DELETE FROM device_stores WHERE table_name IN ('single_endings', 'single_kinds');
DROP TABLE single_endings, single_kinds;
DROP FUNCTION classify_single_kind();
