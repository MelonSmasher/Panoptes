-- A worker from before workers had an account of their own on the message bus still gets jobs, but what
-- it finds gets lost. So it says which names it uses there, and its page can tell people to upgrade it.

-- +goose Up
ALTER TABLE workers
    -- 0: those from before that. NULL: it hasn't said anything since.
    ADD COLUMN bus_names integer CHECK (bus_names >= 0);

-- note_bus_names notes down what the worker with this nkey says about that.
-- +goose StatementBegin
CREATE FUNCTION note_bus_names(p_nkey text, p_bus_names integer) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET bus_names = greatest(p_bus_names, 0)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.bus_names IS DISTINCT FROM greatest(p_bus_names, 0)
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION note_bus_names FROM PUBLIC;
GRANT EXECUTE ON FUNCTION note_bus_names TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION note_bus_names;
ALTER TABLE workers DROP COLUMN bus_names;
