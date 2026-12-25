-- Somebody can cancel a scan. A worker hears of that when it asks what to leave alone, and ends it.

-- +goose Up
ALTER TABLE enrichment_jobs
    -- When somebody said that it's to end, or not to begin.
    ADD COLUMN cancelled_at timestamptz;
ALTER TABLE enrichment_schedule
    -- Somebody cancelled the last one. If it's complete all the same, it was done by then.
    ADD COLUMN cancelled boolean NOT NULL DEFAULT false;
CREATE INDEX enrichment_jobs_cancelled ON enrichment_jobs (org_id, address_space_id) WHERE cancelled_at IS NOT NULL AND finished_at IS NULL;

-- cancelled_jobs returns the jobs in the address spaces of the worker with this nkey that were cancelled, and haven't ended.
-- +goose StatementBegin
CREATE FUNCTION cancelled_jobs(p_nkey text) RETURNS TABLE (address_space_id text, job_id text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT j.address_space_id, j.job_id
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
        JOIN public.enrichment_jobs j ON j.org_id = a.org_id AND j.address_space_id = a.address_space_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND j.cancelled_at IS NOT NULL AND j.finished_at IS NULL
        AND coalesce(j.lost_at, j.start_before) > now()
    ORDER BY 1, 2 LIMIT 1000
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION cancelled_jobs FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cancelled_jobs TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION cancelled_jobs;
ALTER TABLE enrichment_schedule DROP COLUMN cancelled;
ALTER TABLE enrichment_jobs DROP COLUMN cancelled_at;
