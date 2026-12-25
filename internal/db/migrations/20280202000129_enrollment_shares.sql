-- All workers of an address space share what goes through its routers. So each has to know how many there are.

-- +goose Up
-- worker_shares returns how many workers are there for each address space of the worker with this nkey, itself included. One
-- is there if it has asked what to leave alone in the last two minutes, which it does every 20 seconds.
-- +goose StatementBegin
CREATE FUNCTION worker_shares(p_nkey text) RETURNS TABLE (address_space_id text, workers integer)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT a.address_space_id, count(DISTINCT w.worker_id)::integer
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
        JOIN public.worker_address_spaces o ON o.org_id = a.org_id AND o.address_space_id = a.address_space_id
        JOIN public.workers w ON w.org_id = o.org_id AND w.worker_id = o.worker_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND (w.worker_id = k.worker_id OR w.checked_at > now() - interval '2 minutes')
        AND EXISTS (SELECT 1 FROM public.worker_keys x WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id AND x.revoked_at IS NULL)
    GROUP BY 1
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION worker_shares FROM PUBLIC;
GRANT EXECUTE ON FUNCTION worker_shares TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION worker_shares;
