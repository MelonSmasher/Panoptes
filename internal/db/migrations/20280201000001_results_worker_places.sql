-- How many jobs a worker does at a time. workers.jobs is something else: how many it was doing when it last said so.

-- +goose Up
ALTER TABLE workers
    -- 0: it doesn't say.
    ADD COLUMN places integer NOT NULL DEFAULT 0 CHECK (places >= 0);

-- note_worker_places notes down what the worker with this nkey says about that.
-- +goose StatementBegin
CREATE FUNCTION note_worker_places(p_nkey text, p_places integer) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET places = greatest(p_places, 0)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.places <> greatest(p_places, 0)
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION note_worker_places FROM PUBLIC;
GRANT EXECUTE ON FUNCTION note_worker_places TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION note_worker_places;
ALTER TABLE workers DROP COLUMN places;
