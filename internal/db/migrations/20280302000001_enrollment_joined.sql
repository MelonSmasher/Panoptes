-- A worker that has just joined waits for its share of what may go through routers until the others know that theirs is
-- smaller now. worker_shares goes on being there for the version before.

-- +goose Up
ALTER TABLE workers
    -- When it asked what to leave alone, after it hadn't for two minutes or ever.
    ADD COLUMN joined_at timestamptz;

-- +goose StatementBegin
CREATE FUNCTION note_worker_joined(p_nkey text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET joined_at = now(), checked_at = now() -- at once, so that whoever asks after it counts it
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND (w.checked_at IS NULL OR w.checked_at <= now() - interval '2 minutes')
$$;
-- +goose StatementEnd

-- shares_of_workers returns how many workers are there for each address space of the worker with this nkey, itself included,
-- and whether all others have asked since it joined. Then they've heard that there's one more.
-- +goose StatementBegin
CREATE FUNCTION shares_of_workers(p_nkey text) RETURNS TABLE (address_space_id text, workers integer, others_know boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT a.address_space_id, count(DISTINCT w.worker_id)::integer,
        coalesce(bool_and(w.checked_at > me.joined_at) FILTER (WHERE w.worker_id <> me.worker_id AND me.joined_at IS NOT NULL), true)
    FROM public.worker_keys k JOIN public.workers me ON me.org_id = k.org_id AND me.worker_id = k.worker_id
        JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
        JOIN public.worker_address_spaces o ON o.org_id = a.org_id AND o.address_space_id = a.address_space_id
        JOIN public.workers w ON w.org_id = o.org_id AND w.worker_id = o.worker_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND (w.worker_id = k.worker_id OR w.checked_at > now() - interval '2 minutes')
        AND EXISTS (SELECT 1 FROM public.worker_keys x WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id AND x.revoked_at IS NULL)
    GROUP BY 1
$$;
-- +goose StatementEnd
GRANT UPDATE (joined_at) ON workers TO panoptes_app; -- for when it's sent to another address space
REVOKE EXECUTE ON FUNCTION note_worker_joined, shares_of_workers FROM PUBLIC;
GRANT EXECUTE ON FUNCTION note_worker_joined, shares_of_workers TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION shares_of_workers;
DROP FUNCTION note_worker_joined;
ALTER TABLE workers DROP COLUMN joined_at;
