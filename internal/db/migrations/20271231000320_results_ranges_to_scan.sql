-- Whether workers connect to the devices of a range. Some networks have devices that don't take that.

-- +goose Up
ALTER TABLE ranges ADD COLUMN port_scan boolean NOT NULL DEFAULT true;
GRANT UPDATE (port_scan) ON ranges TO panoptes_app;

-- The same as before, with the ranges that aren't to be scanned.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_worker(p_nkey text, p_version text, p_jobs integer) RETURNS TABLE (address_space_id text, leave_alone cidr[])
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET checked_at = now(), program_version = left(p_version, 100), jobs = least(greatest(p_jobs, 0), 10000)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id;
    SELECT a.address_space_id, ARRAY(
        SELECT x.cidr FROM public.exclusions x
            WHERE x.org_id = a.org_id AND (x.address_space_id IS NULL OR x.address_space_id = a.address_space_id)
        UNION SELECT r.cidr FROM public.ranges r
            WHERE r.org_id = a.org_id AND r.address_space_id = a.address_space_id AND NOT r.port_scan
        UNION SELECT b.ip::cidr FROM public.enrichment_choices e JOIN public.bindings b ON b.org_id = e.org_id AND b.device_id = e.device_id
            WHERE e.org_id = a.org_id AND e.off AND b.address_space_id = a.address_space_id AND b.closed_at IS NULL
        ORDER BY 1)
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL ORDER BY 1;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION check_worker(p_nkey text, p_version text, p_jobs integer) RETURNS TABLE (address_space_id text, leave_alone cidr[])
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET checked_at = now(), program_version = left(p_version, 100), jobs = least(greatest(p_jobs, 0), 10000)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id;
    SELECT a.address_space_id, ARRAY(
        SELECT x.cidr FROM public.exclusions x
            WHERE x.org_id = a.org_id AND (x.address_space_id IS NULL OR x.address_space_id = a.address_space_id)
        UNION SELECT b.ip::cidr FROM public.enrichment_choices e JOIN public.bindings b ON b.org_id = e.org_id AND b.device_id = e.device_id
            WHERE e.org_id = a.org_id AND e.off AND b.address_space_id = a.address_space_id AND b.closed_at IS NULL
        ORDER BY 1)
    FROM public.worker_keys k JOIN public.worker_address_spaces a ON a.org_id = k.org_id AND a.worker_id = k.worker_id
    WHERE k.nkey = p_nkey AND k.revoked_at IS NULL ORDER BY 1;
$$;
-- +goose StatementEnd
ALTER TABLE ranges DROP COLUMN port_scan;
