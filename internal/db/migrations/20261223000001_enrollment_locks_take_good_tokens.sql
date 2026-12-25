-- Enrolling takes locks that others wait for, and whoever has taken over the process for it can hold
-- them. So a token that has been used, was revoked or has expired doesn't get that far any more.

-- +goose Up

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
CREATE OR REPLACE FUNCTION enroll_worker(p_secret_hash bytea, p_nkey text, OUT outcome text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    token  public.worker_tokens;
    moment timestamptz;
BEGIN
    SELECT t.* INTO token FROM public.worker_tokens t WHERE t.secret_hash = p_secret_hash;
    -- Twice, as for an eye.
    FOR locked IN 0..1 LOOP
        IF locked = 1 THEN
            SELECT t.* INTO token FROM public.worker_tokens t WHERE t.secret_hash = p_secret_hash FOR UPDATE;
        END IF;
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
    END LOOP;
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enroll_worker(p_secret_hash bytea, p_nkey text, OUT outcome text)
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
