-- +goose Up
-- Starts from: function:note_guard_reach fda8178b7b96
SET LOCAL lock_timeout = '3s';
-- A worker that nobody has chosen sites for is for those that its firewall guard lets it into networks at. That goes for each that has none by now,
-- also if it has scanned before: its guard refuses everything else anyway. Those that have some keep them. It's itself and not open, because the
-- version before may still be running for a moment, and gives each open one that has scanned to people for good.
UPDATE workers w SET site_choice = 'itself' WHERE site_choice <> 'itself' AND NOT EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = w.org_id AND s.worker_id = w.worker_id);

-- note_guard_reach keeps the last list while the guard is in trouble or says nothing, and the worker has said that before this. Its rules are mostly still
-- in place then. Without a list, the worker would count as getting in everywhere.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_guard_reach(p_nkey text, p_reach jsonb) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_reach = p_reach, guard_reach_at = now()
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_reach IS DISTINCT FROM p_reach AND CASE WHEN p_reach IS NOT NULL THEN pg_column_size(p_reach) < 500000 ELSE NOT (w.waits_for_guard <> '' OR w.guard_problem <> '') END
$$;
-- +goose StatementEnd

-- site_for_scans returns at which site an address counts for whoever scans it: at p_site, or at none ('') if the site's own workers don't get in there and
-- one without sites does. Of the site's own, only those who get in count for that, and otherwise it's as in scan_workers: others step in once
-- those haven't been heard for an hour, if one was there for all of it. A guard that has said something else within five minutes doesn't count
-- yet, since an interface that restarts has no networks for a moment. A site can so have several workers that each only get into a part of it.
-- One that waits for its guard, and that nobody has chosen the site for, doesn't get in: it scans nothing, and nobody wanted others to wait for it.
-- If all of the site's own get in, it's always the site: whether they're there is up to scan_workers, which is asked at the very moment. This
-- is written down for whoever waits, and only looked at again every minute.
--
-- For a whole network, it's NULL if a guard only opens or closes a part of that. Then each address has to be asked about.
-- +goose StatementBegin
CREATE FUNCTION site_for_scans(p_org text, p_space text, p_site text, p_net inet, p_now timestamptz) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT CASE WHEN p_site IS NULL OR p_site = '' OR NOT EXISTS (SELECT 1 FROM worker_sites s JOIN workers w USING (org_id, worker_id) WHERE s.org_id = p_org AND s.site_id = p_site AND (w.guard_reach IS NOT NULL OR w.waits_for_guard <> '')) THEN p_site ELSE (
        WITH there AS (
            SELECT greatest(w.checked_at, k.enrolled_at) AS heard, x.sites = '{}' AS free, NOT g.new AND g.part AS cut,
                (w.waits_for_guard = '' OR w.site_choice <> 'itself' OR x.sites = '{}') AND (w.guard_reach IS NULL OR g.new OR (w.guard_reach ->> 'only')::boolean = g.whole) AS gets_in,
                w.checked_at > p_now - interval '2 minutes' AND w.waits_for_guard = '' AS here,
                CASE WHEN coalesce(w.joined_at, k.enrolled_at) <= p_now - interval '1 hour' THEN p_now ELSE w.steady_until END AS steady_until
            FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id) JOIN worker_keys k USING (org_id, worker_id)
                CROSS JOIN LATERAL (SELECT ARRAY(SELECT s.site_id FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id) AS sites) x
                CROSS JOIN LATERAL (SELECT coalesce(w.guard_reach_at > p_now - interval '5 minutes', false) AS new, coalesce(bool_or((n ->> 'network')::cidr >>= p_net), false) AS whole, coalesce(bool_or((n ->> 'network')::cidr << p_net), false) AS part
                    FROM jsonb_array_elements(CASE WHEN (w.guard_reach ->> 'only')::boolean THEN w.guard_reach -> 'open' ELSE w.guard_reach -> 'closed' END) n) g
            WHERE a.org_id = p_org AND a.address_space_id = p_space AND k.revoked_at IS NULL AND (x.sites = '{}' OR p_site = ANY (x.sites) AND (w.knows_sites OR w.checked_at IS NULL)))
        SELECT CASE WHEN bool_or(t.cut) THEN NULL WHEN NOT bool_or(NOT t.free AND NOT t.gets_in) THEN p_site
            WHEN CASE WHEN bool_or(t.gets_in AND NOT t.free) THEN max(t.steady_until) FILTER (WHERE t.gets_in AND t.free AND t.here) >= max(t.heard) FILTER (WHERE t.gets_in AND NOT t.free) + interval '1 hour'
                ELSE bool_or(t.gets_in AND t.free) END THEN '' ELSE p_site END FROM there t) END
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION site_for_scans TO panoptes_app;

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP FUNCTION site_for_scans;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_guard_reach(p_nkey text, p_reach jsonb) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_reach = p_reach, guard_reach_at = now()
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_reach IS DISTINCT FROM p_reach AND (p_reach IS NULL OR pg_column_size(p_reach) < 500000)
$$;
-- +goose StatementEnd
UPDATE workers w SET site_choice = 'people' WHERE site_choice = 'itself' AND NOT EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = w.org_id AND s.worker_id = w.worker_id);
