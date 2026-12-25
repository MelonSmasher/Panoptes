-- What the process that eyes and workers enroll with may do. Hosts talk to it before they've proven
-- who they are, so its login has no privileges on any table, only these functions. They check
-- everything themselves, and run with the table owner's privileges.
--
-- Whoever has that login can do nothing to an eye or a worker without the secret of a token that an
-- administrator made for it.

-- +goose Up

-- An eye gets one key at a time, in both senses. This ties each key to the token whose used_at is
-- the same moment, and a token to one key at most.
CREATE UNIQUE INDEX eye_keys_one_at_a_time ON eye_keys (org_id, eye_id, enrolled_at);

ALTER TABLE eye_keys
    -- Whether an administrator has let in this key, by a token that was used to enroll it. If not,
    -- its holder gets no credentials. The api decides this once, when it writes the first config for
    -- the key, because tokens can be deleted later. NULL: it hasn't yet.
    ADD COLUMN approved boolean;
GRANT UPDATE (approved) ON eye_keys TO panoptes_app;

ALTER TABLE eyes
    -- The version of the config that the eye had when it enrolled last. It ignores any that isn't
    -- higher.
    ADD COLUMN config_above bigint NOT NULL DEFAULT 0 CHECK (config_above >= 0);

-- enroll_eye trades a token for an identity: a new eye at the token's site, or new keys for the eye
-- that the token is for. The api gets to hear of it, and writes the eye's config.
--
-- The outcome is enrolled; again, if the same keys have used the token already; or why not: unknown,
-- used, revoked, expired or nameless. The organization, the site and the eye are set for the first
-- two.
-- +goose StatementBegin
CREATE FUNCTION enroll_eye(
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
    SELECT t.org_id INTO o_org_id FROM public.enrollment_tokens t WHERE t.secret_hash = p_secret_hash;
    IF NOT FOUND THEN
        outcome := 'unknown';
        RETURN;
    END IF;
    -- The lock on settings, which everybody takes before any other. See LockSettings in
    -- internal/enroll/server.
    PERFORM pg_advisory_xact_lock(hashtextextended('settings ' || o_org_id, 0));
    -- This lock makes two eyes with the same token take turns.
    SELECT t.* INTO STRICT token FROM public.enrollment_tokens t WHERE t.secret_hash = p_secret_hash FOR UPDATE;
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

-- enrolled_eye finds the eye with this nkey. If the key was revoked, there's none.
-- +goose StatementBegin
CREATE FUNCTION enrolled_eye(p_nkey text) RETURNS TABLE (org_id text, site_id text, eye_id text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT e.org_id, e.site_id, e.eye_id
    FROM public.eye_keys k JOIN public.eyes e ON e.org_id = k.org_id AND e.eye_id = k.eye_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL
$$;
-- +goose StatementEnd

-- enroll_worker does the same for a worker, whose token is always for one that's there already. The
-- outcomes are the same too, but for nameless.
-- +goose StatementBegin
CREATE FUNCTION enroll_worker(p_secret_hash bytea, p_nkey text, OUT outcome text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    token  public.worker_tokens;
    moment timestamptz;
BEGIN
    SELECT t.* INTO token FROM public.worker_tokens t WHERE t.secret_hash = p_secret_hash FOR UPDATE;
    moment := clock_timestamp();
    IF token.token_id IS NULL THEN
        outcome := 'unknown';
        RETURN;
    ELSIF token.used_at IS NOT NULL THEN
        PERFORM FROM public.worker_keys k
        WHERE k.org_id = token.org_id AND k.worker_id = token.worker_id AND k.enrolled_at = token.used_at
            AND k.nkey = p_nkey AND k.revoked_at IS NULL;
        outcome := CASE WHEN FOUND THEN 'again' ELSE 'used' END;
        RETURN;
    ELSIF token.revoked_at IS NOT NULL THEN
        outcome := 'revoked';
        RETURN;
    ELSIF token.expires_at <= moment THEN
        outcome := 'expired';
        RETURN;
    END IF;
    -- The worker's row, so that two tokens for it take turns too.
    PERFORM FROM public.workers w WHERE w.org_id = token.org_id AND w.worker_id = token.worker_id FOR NO KEY UPDATE;
    UPDATE public.worker_keys k SET revoked_at = moment
    WHERE k.org_id = token.org_id AND k.worker_id = token.worker_id AND k.revoked_at IS NULL;
    INSERT INTO public.worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES (token.org_id, token.worker_id, p_nkey, moment);
    UPDATE public.worker_tokens t SET used_at = moment WHERE t.org_id = token.org_id AND t.token_id = token.token_id;
    outcome := 'enrolled';
END
$$;
-- +goose StatementEnd

-- enrolled_worker finds the worker with this nkey, and the address spaces that it's for. If the key
-- was revoked, there's none.
-- +goose StatementBegin
CREATE FUNCTION enrolled_worker(p_nkey text) RETURNS TABLE (org_id text, worker_id text, address_space_ids text[])
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT k.org_id, k.worker_id, ARRAY(SELECT a.address_space_id FROM public.worker_address_spaces a
        WHERE a.org_id = k.org_id AND a.worker_id = k.worker_id ORDER BY 1)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL
$$;
-- +goose StatementEnd

-- check_worker notes that the worker with this nkey has asked, and returns its address spaces with
-- what's to be left alone in each, all as of one moment: what's excluded, and the addresses of
-- devices that scanning has been switched off for.
-- +goose StatementBegin
CREATE FUNCTION check_worker(p_nkey text, p_version text, p_jobs integer) RETURNS TABLE (address_space_id text, leave_alone cidr[])
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET checked_at = now(), program_version = left(p_version, 100), jobs = least(greatest(p_jobs, 0), 10000)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id;
    SELECT a.address_space_id, ARRAY(
        SELECT x.cidr FROM public.exclusions x
            WHERE x.org_id = a.org_id AND (x.address_space_id IS NULL OR x.address_space_id = a.address_space_id)
        UNION SELECT b.ip::cidr FROM public.enrichment_choices e JOIN public.bindings b ON b.org_id = e.org_id AND b.device_id = e.device_id
            WHERE e.org_id = a.org_id AND e.off AND b.address_space_id = a.address_space_id AND b.closed_at IS NULL
        ORDER BY 1)
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL ORDER BY 1;
$$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION enroll_eye, enrolled_eye, enroll_worker, enrolled_worker, check_worker FROM PUBLIC;
-- The application may too, for a process that runs everything. It can do all of this without them.
GRANT EXECUTE ON FUNCTION enroll_eye, enrolled_eye, enroll_worker, enrolled_worker, check_worker TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION check_worker, enrolled_worker, enroll_worker, enrolled_eye, enroll_eye;
ALTER TABLE eyes DROP COLUMN config_above;
ALTER TABLE eye_keys DROP COLUMN approved;
DROP INDEX eye_keys_one_at_a_time;
