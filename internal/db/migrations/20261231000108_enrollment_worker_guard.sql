-- On a host with hostguard, its rules decide which networks a worker reaches. If they're missing, the worker goes
-- on, and says so, for its page.

-- +goose Up
ALTER TABLE workers ADD COLUMN guard_problem text NOT NULL DEFAULT '';

-- note_guard_problem notes down what the worker with this nkey says about that.
-- +goose StatementBegin
CREATE FUNCTION note_guard_problem(p_nkey text, p_problem text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_problem = left(p_problem, 500)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_problem <> left(p_problem, 500)
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION note_guard_problem FROM PUBLIC;
GRANT EXECUTE ON FUNCTION note_guard_problem TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION note_guard_problem;
ALTER TABLE workers DROP COLUMN guard_problem;
