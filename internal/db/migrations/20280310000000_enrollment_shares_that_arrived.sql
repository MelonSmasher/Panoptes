-- That a worker has asked doesn't prove that the answer arrived. So it says which share of what may go through routers it
-- goes by, and one that has just joined waits until nobody else goes by too much. shares_of_workers goes on being there
-- for the version before.

-- +goose Up
ALTER TABLE worker_address_spaces
    -- How many connections a minute the worker may be starting through routers: what it has just been told, or what it
    -- says that it goes by if that's more. Null: it hasn't asked yet.
    ADD COLUMN routed integer,
    -- Since when it has been waiting for its share. Null: it has it.
    ADD COLUMN joining_since timestamptz;
-- The workers that are there have theirs. Whoever is added has to wait for it.
ALTER TABLE worker_address_spaces ALTER COLUMN joining_since SET DEFAULT now();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_worker_joined(p_nkey text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    WITH joined AS (
        UPDATE public.workers w SET joined_at = now(), checked_at = now() -- at once, so that whoever asks after it counts it
        FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
            AND (w.checked_at IS NULL OR w.checked_at <= now() - interval '2 minutes')
        RETURNING w.org_id, w.worker_id)
    UPDATE public.worker_address_spaces a SET joining_since = now() FROM joined j WHERE a.org_id = j.org_id AND a.worker_id = j.worker_id
$$;
-- +goose StatementEnd

-- share_routers divides p_all connections a minute among the workers that are there, for each address space of the worker
-- with this nkey, and returns its share. p_goes_by is what the worker goes by now.
--
-- One that has just joined gets 1 until none of the others goes by more than its new share. That takes two minutes at most:
-- a worker that hasn't had an answer for 75 seconds connects to nothing.
-- +goose StatementBegin
CREATE FUNCTION share_routers(p_nkey text, p_goes_by jsonb, p_all integer) RETURNS TABLE (space text, share integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    me record;
    n integer;
    most integer;
BEGIN
    FOR me IN SELECT a.org_id, a.worker_id, a.address_space_id, k.nkey FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
        WHERE k.nkey = p_nkey AND k.revoked_at IS NULL ORDER BY a.address_space_id
    LOOP
        -- Two that ask at the same time take turns.
        PERFORM 1 FROM public.worker_address_spaces o WHERE o.org_id = me.org_id AND o.address_space_id = me.address_space_id ORDER BY o.worker_id FOR NO KEY UPDATE;
        SELECT count(*) + 1, max(coalesce(o.routed, p_all)) INTO n, most
        FROM public.worker_address_spaces o JOIN public.workers w ON w.org_id = o.org_id AND w.worker_id = o.worker_id
        WHERE o.org_id = me.org_id AND o.address_space_id = me.address_space_id AND o.worker_id <> me.worker_id AND w.checked_at > now() - interval '2 minutes'
            AND EXISTS (SELECT 1 FROM public.worker_keys x WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id AND x.revoked_at IS NULL);
        space := me.address_space_id;
        share := greatest(p_all / n, 1);
        UPDATE public.worker_address_spaces a SET joining_since = CASE WHEN a.joining_since > now() - interval '2 minutes' AND most > share THEN a.joining_since END
        WHERE a.org_id = me.org_id AND a.worker_id = me.worker_id AND a.address_space_id = me.address_space_id
        RETURNING CASE WHEN a.joining_since IS NULL THEN share ELSE 1 END INTO share;
        UPDATE public.worker_address_spaces a SET routed = greatest(share, least(coalesce((p_goes_by ->> me.address_space_id)::bigint, 0), p_all)::integer)
        WHERE a.org_id = me.org_id AND a.worker_id = me.worker_id AND a.address_space_id = me.address_space_id;
        RETURN NEXT;
    END LOOP;
END
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION share_routers FROM PUBLIC;
GRANT EXECUTE ON FUNCTION share_routers TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION share_routers;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_worker_joined(p_nkey text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET joined_at = now(), checked_at = now()
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND (w.checked_at IS NULL OR w.checked_at <= now() - interval '2 minutes')
$$;
-- +goose StatementEnd
ALTER TABLE worker_address_spaces DROP COLUMN joining_since, DROP COLUMN routed;
