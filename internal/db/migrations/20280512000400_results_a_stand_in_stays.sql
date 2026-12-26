-- +goose Up
-- Starts from: function:note_worker_joined d31ee5ce83cc
-- Starts from: function:scan_workers fc49092cc4cf
SET LOCAL lock_timeout = '3s';
-- Until when a worker had last been there for at least an hour without a break. Every break has joined_at start again, also one of the center's, and the
-- worker isn't told apart from one that nobody knows anything about. With this, whoever hadn't been heard for an hour by then is still known to have been
-- away.
ALTER TABLE workers ADD COLUMN steady_until timestamptz;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_worker_joined(p_nkey text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    WITH joined AS (
        UPDATE public.workers w SET joined_at = now(), checked_at = now(), -- at once, so that whoever asks after it counts it
            steady_until = CASE WHEN w.checked_at - coalesce(w.joined_at, k.enrolled_at) >= interval '1 hour' THEN w.checked_at ELSE w.steady_until END
        FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
            AND (w.checked_at IS NULL OR w.checked_at <= now() - interval '2 minutes')
        RETURNING w.org_id, w.worker_id)
    UPDATE public.worker_address_spaces a SET joining_since = now() FROM joined j WHERE a.org_id = j.org_id AND a.worker_id = j.worker_id
$$;
-- +goose StatementEnd

-- scan_workers returns the workers that scan an address space at a site, or where there's none if p_site is NULL: the site's own, or those
-- without sites if it has none. Those come in as well once nothing has been heard of the site's own for an hour, if one of them that's there now was
-- there for all of an hour in which nobody heard them. Without that, it could just as well be the center that was away. They then stay until one of the
-- site's own is heard again, whatever breaks they or the center have. Another site's never do. A worker that has been shut out isn't one, and one that's
-- only offline is. Nor does one step in that has sites and doesn't know about that yet. crew in internal/results goes by the same.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION scan_workers(p_org text, p_space text, p_site text, p_now timestamptz) RETURNS TABLE (worker_id text)
LANGUAGE sql STABLE
AS $$
    WITH there AS MATERIALIZED (
        SELECT w.worker_id, greatest(w.checked_at, k.enrolled_at) AS heard,
            (w.knows_sites OR w.checked_at IS NULL) AND EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id) AS has_sites,
            (w.knows_sites OR w.checked_at IS NULL) AND EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id AND s.site_id = p_site) AS own,
            w.checked_at > p_now - interval '2 minutes' AND w.waits_for_guard = '' AND
                (w.knows_sites OR NOT EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id)) AS here,
            CASE WHEN coalesce(w.joined_at, k.enrolled_at) <= p_now - interval '1 hour' THEN p_now ELSE w.steady_until END AS steady_until
        FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id) JOIN worker_keys k USING (org_id, worker_id)
        WHERE a.org_id = p_org AND a.address_space_id = p_space AND k.revoked_at IS NULL),
    own AS (SELECT max(o.heard) AS heard FROM there o WHERE o.own)
    SELECT t.worker_id FROM there t, own
    WHERE CASE WHEN own.heard IS NULL OR own.heard <= p_now - interval '1 hour' AND EXISTS (SELECT 1 FROM there o WHERE o.here AND NOT o.has_sites AND o.steady_until >= own.heard + interval '1 hour')
        THEN NOT t.has_sites ELSE t.own END
$$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION scan_workers(p_org text, p_space text, p_site text, p_now timestamptz) RETURNS TABLE (worker_id text)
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

ALTER TABLE workers DROP COLUMN steady_until;
