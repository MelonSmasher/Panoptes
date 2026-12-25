-- An eye or a worker that logs in to the message bus under another name than its own is shut out at once. A
-- client can call itself whatever it likes there, and no honest one does.

-- +goose Up
-- Then it's not about what it sent, and messages_per_second and bytes_per_second say nothing.
ALTER TABLE bus_suspensions ADD COLUMN other_name boolean NOT NULL DEFAULT false;

-- suspend_for_other_name shuts out whoever has this nkey, for as long as a flood does. If they're out already,
-- it does nothing: until the server knows, they can try again and again, and people are told once.
-- +goose StatementBegin
CREATE FUNCTION suspend_for_other_name(p_nkey text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    began timestamptz := clock_timestamp();
BEGIN
    -- One at a time for each nkey.
    PERFORM pg_advisory_xact_lock(hashtextextended('suspend_for_other_name ' || p_nkey, 0));
    IF EXISTS (SELECT FROM public.bus_suspensions WHERE nkey = p_nkey AND until > clock_timestamp()) THEN
        RETURN;
    END IF;
    PERFORM public.suspend_from_bus(p_nkey, 1, 0);
    UPDATE public.bus_suspensions SET other_name = true WHERE nkey = p_nkey AND since >= began AND NOT heartbeats;
END
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION suspend_for_other_name FROM PUBLIC;
GRANT EXECUTE ON FUNCTION suspend_for_other_name TO panoptes_nats_auth;

-- +goose Down
DROP FUNCTION suspend_for_other_name;
ALTER TABLE bus_suspensions DROP COLUMN other_name;
