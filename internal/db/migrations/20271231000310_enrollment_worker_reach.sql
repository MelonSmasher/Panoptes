-- Which networks the firewall guard on a worker's host lets it into, so that people hear why a network isn't
-- scanned, and what to add on that host. It's the worker's word, and nothing is let through because of it.

-- +goose Up
ALTER TABLE workers
    -- {"host": "scanner", "only": true, "open": [{"network": "192.0.2.0/24", "interface": "vlan10"}], "closed": [...]}
    -- With only, nothing but open is let through, and without it, everything but closed. NULL: the worker didn't
    -- say, or nothing limits it.
    ADD COLUMN guard_reach    jsonb,
    -- Since when it has been saying this.
    ADD COLUMN guard_reach_at timestamptz;

-- note_guard_reach notes down what the worker with this nkey says about that.
-- +goose StatementBegin
CREATE FUNCTION note_guard_reach(p_nkey text, p_reach jsonb) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_reach = p_reach, guard_reach_at = now()
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_reach IS DISTINCT FROM p_reach AND (p_reach IS NULL OR pg_column_size(p_reach) < 500000)
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION note_guard_reach FROM PUBLIC;
GRANT EXECUTE ON FUNCTION note_guard_reach TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION note_guard_reach;
ALTER TABLE workers DROP COLUMN guard_reach_at, DROP COLUMN guard_reach;
