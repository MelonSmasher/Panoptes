-- While every port is tried: a device's last open port can close after two weeks of refusals, and a device that was only asleep is tried again.

-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Since when every ordinary scan was refused on all ports that the device had open there, with an eye hearing it all the while.
ALTER TABLE doubted_closings ADD COLUMN refused_since timestamptz;

ALTER TABLE device_block_state
    -- How often neither the worker nor an eye heard the device for a while without a block before it, and whether that's so now.
    ADD COLUMN sleeps integer NOT NULL DEFAULT 0,
    ADD COLUMN asleep boolean NOT NULL DEFAULT false,
    -- After a block, it refused everything, or an eye heard it and the worker didn't. So it was no sleep.
    ADD COLUMN awake_harm boolean NOT NULL DEFAULT false,
    -- When it was switched off, how often it had slept by then, and how often it was let in again by itself.
    ADD COLUMN off_at timestamptz,
    ADD COLUMN off_sleeps integer NOT NULL DEFAULT 0,
    ADD COLUMN own_tries integer NOT NULL DEFAULT 0,
    -- When a scan of all ports that only machines and printers have was answered for the first time.
    ADD COLUMN looked_at timestamptz,
    -- The last harm by the time that somebody allowed the device again. Up to then, none is held against it.
    ADD COLUMN forgiven_until timestamptz;

-- What the last whole go at a block rests on. Its time is full_at. The next go replaces the other columns while it's underway.
ALTER TABLE block_coverage
    ADD COLUMN full_began_at timestamptz,
    ADD COLUMN full_ips inet[] NOT NULL DEFAULT '{}',
    ADD COLUMN full_unchecked boolean NOT NULL DEFAULT false;
-- For what's there already, that's only known where the last go was that whole one. Otherwise nobody knows any more, and it doesn't count.
UPDATE block_coverage SET full_began_at = began_at, full_ips = ips, full_unchecked = unchecked WHERE full_at IS NOT NULL AND covered_at = full_at AND began_at IS NOT NULL AND cardinality(ips) > 0;
UPDATE block_coverage SET full_at = NULL WHERE full_at IS NOT NULL AND full_began_at IS NULL;

-- What went wrong during a block counts as soon as it arrives, and only once.
ALTER TABLE enrichment_runs ADD COLUMN trouble_noted boolean NOT NULL DEFAULT false;

-- Every worker asks for these every 20 seconds.
DROP INDEX enrichment_jobs_cancelled;
CREATE INDEX enrichment_jobs_cancelled ON enrichment_jobs (org_id, address_space_id) WHERE cancelled_at IS NOT NULL;

-- If the first phase of a job ends right after somebody has cancelled it, the job is over, but its block may still come. So the worker has to
-- hear of it until that has ended, too.
-- Starts from: function:cancelled_jobs abce741fed6b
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

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP INDEX enrichment_jobs_cancelled;
CREATE INDEX enrichment_jobs_cancelled ON enrichment_jobs (org_id, address_space_id) WHERE cancelled_at IS NOT NULL AND finished_at IS NULL;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cancelled_jobs(p_nkey text) RETURNS TABLE (address_space_id text, job_id text)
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
ALTER TABLE enrichment_runs DROP COLUMN trouble_noted;
ALTER TABLE block_coverage DROP COLUMN full_unchecked, DROP COLUMN full_ips, DROP COLUMN full_began_at;
ALTER TABLE device_block_state DROP COLUMN forgiven_until, DROP COLUMN looked_at, DROP COLUMN own_tries, DROP COLUMN off_sleeps, DROP COLUMN off_at, DROP COLUMN awake_harm, DROP COLUMN asleep, DROP COLUMN sleeps;
ALTER TABLE doubted_closings DROP COLUMN refused_since;
