-- People are told if the host's firewall guard doesn't hold a worker back for a while, and not only its page.

-- +goose Up
ALTER TABLE workers
    -- Since when the worker has been saying so without a break. NULL if there's nothing wrong.
    ADD COLUMN guard_problem_since timestamptz,
    -- Whether people were told of it, and not yet that it's over.
    ADD COLUMN guard_told boolean NOT NULL DEFAULT false;
UPDATE workers SET guard_problem_since = now() WHERE guard_problem <> '';
GRANT UPDATE (guard_told) ON workers TO panoptes_app;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_guard_problem(p_nkey text, p_problem text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_problem = left(p_problem, 500), guard_problem_since = CASE WHEN p_problem <> '' THEN coalesce(w.guard_problem_since, now()) END
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_problem <> left(p_problem, 500)
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_guard_problem(p_nkey text, p_problem text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_problem = left(p_problem, 500)
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_problem <> left(p_problem, 500)
$$;
-- +goose StatementEnd
ALTER TABLE workers DROP COLUMN guard_problem_since, DROP COLUMN guard_told;
