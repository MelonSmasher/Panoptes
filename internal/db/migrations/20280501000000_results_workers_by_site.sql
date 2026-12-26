-- +goose Up
-- A worker can be for some sites only. Without any, it's for everything in its address spaces.
CREATE TABLE worker_sites (
    org_id    text NOT NULL,
    worker_id text NOT NULL,
    site_id   text NOT NULL,
    -- What was refused before that can be worth another try.
    added_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, worker_id, site_id),
    FOREIGN KEY (org_id, worker_id) REFERENCES workers,
    -- Without CASCADE: a worker that lost its last site would be for everything.
    FOREIGN KEY (org_id, site_id) REFERENCES sites
);
CREATE INDEX worker_sites_site ON worker_sites (org_id, site_id);
GRANT SELECT, INSERT, DELETE ON worker_sites TO panoptes_app;
-- One from before doesn't, and takes whatever comes. So its sites don't count until it's been upgraded. Of one that has never said anything, nobody knows, and it doesn't
-- take anything: its sites do count.
ALTER TABLE workers ADD COLUMN knows_sites boolean NOT NULL DEFAULT false,
    -- Why it scans nothing: whoever runs it wants hostguard's rules in place first, and they aren't. Empty: it doesn't wait for them.
    ADD COLUMN waits_for_guard text NOT NULL DEFAULT '';

ALTER TABLE enrichment_jobs
    -- Only this site's own workers get it. NULL: it's for those without sites.
    ADD COLUMN for_site_id text,
    -- Taken back, because none of those that could get it are there any more. That isn't somebody cancelling it.
    ADD COLUMN recalled boolean NOT NULL DEFAULT false;

-- At which site the device is, by atSite in internal/results: '' if at none, and NULL until somebody has worked it out. It's only kept while workers are for some
-- sites, and is made sure of before a job goes out. So devices that wait for a worker cost the others nothing.
ALTER TABLE enrichment_schedule ADD COLUMN at_site text;
-- Whose site has to be worked out next, and who's within a range.
CREATE INDEX enrichment_schedule_no_site_yet ON enrichment_schedule (org_id, due_at) WHERE at_site IS NULL;
CREATE INDEX ranges_by_space ON ranges (org_id, address_space_id);
CREATE INDEX enrichment_schedule_at_site ON enrichment_schedule (org_id, address_space_id, at_site, due_at) WHERE at_site IS NOT NULL;

-- scan_workers returns the workers that scan an address space at a site, or where there's none if p_site is NULL: the site's own, or those
-- without sites if it has none. Those come in as well once nothing has been heard of the site's own for an hour, if one of them has been
-- there for all of that hour. Without that, it could just as well be the center that was away. Another site's never do. A worker that
-- has been shut out isn't one, and one that's only offline is. Nor does one step in that has sites and doesn't know about that yet. crew in internal/results goes by the same.
-- +goose StatementBegin
CREATE FUNCTION scan_workers(p_org text, p_space text, p_site text, p_now timestamptz) RETURNS TABLE (worker_id text)
LANGUAGE sql STABLE
AS $$
    WITH there AS MATERIALIZED (
        SELECT w.worker_id, greatest(w.checked_at, k.enrolled_at) > p_now - interval '1 hour' AS heard,
            (w.knows_sites OR w.checked_at IS NULL) AND EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id) AS has_sites,
            (w.knows_sites OR w.checked_at IS NULL) AND EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id AND s.site_id = p_site) AS own,
            w.checked_at > p_now - interval '2 minutes' AND w.waits_for_guard = '' AND coalesce(w.joined_at, k.enrolled_at) <= p_now - interval '1 hour' AND
                (w.knows_sites OR NOT EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id)) AS steady
        FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id) JOIN worker_keys k USING (org_id, worker_id)
        WHERE a.org_id = p_org AND a.address_space_id = p_space AND k.revoked_at IS NULL)
    SELECT t.worker_id FROM there t
    WHERE CASE WHEN EXISTS (SELECT 1 FROM there o WHERE o.own) AND (EXISTS (SELECT 1 FROM there o WHERE o.own AND o.heard) OR NOT EXISTS (SELECT 1 FROM there o WHERE o.steady AND NOT o.has_sites))
        THEN t.own ELSE NOT t.has_sites END
$$;
-- +goose StatementEnd

-- For the enrollment endpoint, which may read no table.
-- +goose StatementBegin
CREATE FUNCTION sites_of_worker(p_nkey text) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT ARRAY(SELECT s.site_id FROM public.worker_keys k JOIN public.worker_sites s ON s.org_id = k.org_id AND s.worker_id = k.worker_id
        WHERE k.nkey = p_nkey AND k.revoked_at IS NULL ORDER BY 1)
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION note_worker_sites(p_nkey text, p_knows boolean, p_waits_for_guard text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    -- Its sites only count from now on. Until now, it went on refusing what isn't at them.
    UPDATE public.worker_sites s SET added_at = now() FROM public.worker_keys k JOIN public.workers w ON w.org_id = k.org_id AND w.worker_id = k.worker_id
    WHERE p_knows AND NOT w.knows_sites AND k.nkey = p_nkey AND k.revoked_at IS NULL AND s.org_id = k.org_id AND s.worker_id = k.worker_id;
    UPDATE public.workers w SET knows_sites = p_knows, waits_for_guard = p_waits_for_guard FROM public.worker_keys k
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id AND (w.knows_sites, w.waits_for_guard) IS DISTINCT FROM (p_knows, p_waits_for_guard)
$$;
-- +goose StatementEnd
-- One that was taken back is given up on soon, so that its device needn't wait. But it can still be on the bus, for a day at most (jobsMaxAge in
-- internal/relay). By its own clock, a worker could think that it may still begin it, so workers hear of it for all of that time.
-- Starts from: function:cancelled_jobs bd93e09657b6
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cancelled_jobs(p_nkey text) RETURNS TABLE (address_space_id text, job_id text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT j.address_space_id, j.job_id
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
        JOIN public.enrichment_jobs j ON j.org_id = a.org_id AND j.address_space_id = a.address_space_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND j.cancelled_at IS NOT NULL AND (j.finished_at IS NULL OR j.has_block AND NOT j.block_done)
        AND greatest(j.lost_at, j.issued_at + interval '24 hours') > now()
    ORDER BY j.cancelled_at DESC, 1, 2 LIMIT 1000 -- the ones from just now matter most
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION sites_of_worker, note_worker_sites FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sites_of_worker, note_worker_sites TO panoptes_enrollment, panoptes_app;
GRANT EXECUTE ON FUNCTION scan_workers TO panoptes_app;

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cancelled_jobs(p_nkey text) RETURNS TABLE (address_space_id text, job_id text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT j.address_space_id, j.job_id
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
        JOIN public.enrichment_jobs j ON j.org_id = a.org_id AND j.address_space_id = a.address_space_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND j.cancelled_at IS NOT NULL AND (j.finished_at IS NULL OR j.has_block AND NOT j.block_done)
        AND coalesce(j.lost_at, j.start_before) > now()
    ORDER BY 1, 2 LIMIT 1000
$$;
-- +goose StatementEnd
DROP FUNCTION note_worker_sites, sites_of_worker, scan_workers;
DROP INDEX ranges_by_space;
ALTER TABLE enrichment_schedule DROP COLUMN at_site;
ALTER TABLE enrichment_jobs DROP COLUMN recalled, DROP COLUMN for_site_id;
ALTER TABLE workers DROP COLUMN waits_for_guard, DROP COLUMN knows_sites;
DROP TABLE worker_sites;
