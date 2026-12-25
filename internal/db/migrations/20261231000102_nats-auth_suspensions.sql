-- An eye or a worker that floods the message bus is shut out for a while. The role nats-auth notices
-- and says so here, or the api if it's heartbeats. The process that eyes and workers renew their JWTs with goes by it, and the api
-- tells people.

-- +goose Up
CREATE TABLE bus_suspensions (
    org_id    text        NOT NULL REFERENCES organizations,
    nkey      text        NOT NULL,
    -- JWTs from before this are no good any more.
    since     timestamptz NOT NULL,
    until     timestamptz NOT NULL CHECK (until > since),
    -- Why: this is what it sent.
    messages_per_second integer NOT NULL CHECK (messages_per_second > 0),
    bytes_per_second    bigint  NOT NULL CHECK (bytes_per_second >= 0),
    -- Or it was heartbeats, and messages_per_second is how many of those. How large they were isn't known.
    -- The api notices those, and the role nats-auth everything else.
    heartbeats boolean NOT NULL DEFAULT false,
    -- Whose nkey that is.
    eye_id    text,
    worker_id text,
    -- When people were told.
    told_at   timestamptz,
    PRIMARY KEY (org_id, nkey, since),
    CHECK ((eye_id IS NULL) <> (worker_id IS NULL)),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes (org_id, eye_id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, worker_id) REFERENCES workers (org_id, worker_id) ON DELETE CASCADE
);
CREATE INDEX bus_suspensions_eye ON bus_suspensions (org_id, eye_id);
CREATE INDEX bus_suspensions_worker ON bus_suspensions (org_id, worker_id);
GRANT SELECT, UPDATE (told_at), DELETE ON bus_suspensions TO panoptes_app;

-- suspend_from_bus shuts out whoever has this nkey for 15 minutes. How long that is isn't up to the
-- caller. Shutting somebody out for good is for people to decide. If nobody has it, that's an error:
-- somebody is on the bus who shouldn't be.
-- +goose StatementBegin
CREATE FUNCTION suspend_from_bus(p_nkey text, p_messages_per_second integer, p_bytes_per_second bigint, p_heartbeats boolean DEFAULT false) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO public.bus_suspensions (org_id, nkey, since, until, messages_per_second, bytes_per_second, eye_id, worker_id, heartbeats)
    SELECT org_id, p_nkey, clock_timestamp(), clock_timestamp() + interval '15 minutes', greatest(p_messages_per_second, 1), greatest(p_bytes_per_second, 0), eye_id, worker_id, p_heartbeats
    FROM (SELECT org_id, eye_id, NULL AS worker_id FROM public.eye_keys WHERE nkey = p_nkey AND revoked_at IS NULL
        UNION ALL SELECT org_id, NULL, worker_id FROM public.worker_keys WHERE nkey = p_nkey AND revoked_at IS NULL) k;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no eye or worker has the key %', left(p_nkey, 100) USING ERRCODE = 'no_data_found';
    END IF;
    -- Whoever listens here for eyes that need a config tells people about this too.
    PERFORM pg_notify('eye_config_incomplete', '');
END
$$;
-- +goose StatementEnd

-- suspended_until returns until when whoever has this nkey is shut out, or NULL.
-- +goose StatementBegin
CREATE FUNCTION suspended_until(p_nkey text) RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT max(until) FROM public.bus_suspensions WHERE nkey = p_nkey AND until > clock_timestamp()
$$;
-- +goose StatementEnd
CREATE INDEX bus_suspensions_nkey ON bus_suspensions (nkey, until);

-- suspended_nkeys returns whose JWTs from before a moment are bad, going back two days, which is longer
-- than any JWT lives.
-- +goose StatementBegin
CREATE FUNCTION suspended_nkeys() RETURNS TABLE (nkey text, since timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT s.nkey, max(s.since) FROM public.bus_suspensions s WHERE s.since > now() - interval '2 days' GROUP BY 1
$$;
-- +goose StatementEnd

-- When nats-auth last looked for floods. If it stops, everything else goes on, so somebody has to notice.
CREATE TABLE bus_guard (
    org_id    text        PRIMARY KEY REFERENCES organizations,
    -- NULL: never yet.
    looked_at timestamptz,
    -- Since when somebody should be looking, and whether people were told that nobody does.
    expected_since timestamptz NOT NULL DEFAULT now(),
    told      boolean     NOT NULL DEFAULT false
);
GRANT SELECT, INSERT (org_id), UPDATE (told) ON bus_guard TO panoptes_app;
-- +goose StatementBegin
CREATE FUNCTION bus_is_guarded() RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO public.bus_guard (org_id, looked_at) SELECT org_id, now() FROM public.organizations
    ON CONFLICT (org_id) DO UPDATE SET looked_at = EXCLUDED.looked_at
$$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION suspend_from_bus, suspended_until, suspended_nkeys, bus_is_guarded FROM PUBLIC;
GRANT EXECUTE ON FUNCTION suspend_from_bus, suspended_nkeys, bus_is_guarded TO panoptes_nats_auth, panoptes_app;
GRANT EXECUTE ON FUNCTION suspended_until TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION bus_is_guarded, suspended_nkeys, suspended_until, suspend_from_bus;
DROP TABLE bus_guard;
DROP TABLE bus_suspensions;
