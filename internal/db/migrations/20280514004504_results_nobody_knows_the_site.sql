-- +goose Up
-- Starts from: function:note_guard_reach 712fe276f930
-- Starts from: function:site_for_scans 5fef87a6ecc0
SET LOCAL lock_timeout = '3s';
-- What a worker's guard said before guard_reach, for as long as that is new. If it keeps changing, it's the last one that lasted for five minutes.
ALTER TABLE workers ADD COLUMN guard_reach_before jsonb;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION note_guard_reach(p_nkey text, p_reach jsonb) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.workers w SET guard_reach = p_reach, guard_reach_at = now(),
        guard_reach_before = CASE WHEN w.guard_reach_at > now() - interval '5 minutes' THEN w.guard_reach_before ELSE w.guard_reach END
    FROM public.worker_keys k WHERE k.nkey = p_nkey AND k.revoked_at IS NULL AND w.org_id = k.org_id AND w.worker_id = k.worker_id
        AND w.guard_reach IS DISTINCT FROM p_reach AND CASE WHEN p_reach IS NOT NULL THEN pg_column_size(p_reach) < 500000 ELSE NOT (w.waits_for_guard <> '' OR w.guard_problem <> '') END
$$;
-- +goose StatementEnd

-- site_for_scans returns at which site an address counts for whoever scans it.
--
-- If it's at a site, that's p_site, or none ('') if the site's own workers don't get in there and one without sites does. Of the site's own, only those
-- who get in count for that, and otherwise it's as in scan_workers: others step in once those haven't been heard for an hour, if one was there for all
-- of it. If all of the site's own get in, it's always the site: whether they're there is up to scan_workers, which is asked at the very moment. This
-- is written down for whoever waits, and only looked at again every minute. One that waits for its guard, and that nobody has chosen the site
-- for, doesn't get in: it scans nothing, and nobody wanted others to wait for it.
--
-- If nobody knows its site (p_site is '' or NULL), it's up to those without sites. If none of them gets in, it's the site of a worker whose guard opens
-- its network. Without a guard that says so, nobody can tell who gets there. A default route has everything in it, so it says nothing about that.
--
-- What a guard says counts once it has done so for five minutes, and until then what it said before: an interface that restarts has no networks for a
-- moment. For a whole network, this is NULL if a guard only opens or closes a part of that. Then each address has to be asked about.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION site_for_scans(p_org text, p_space text, p_site text, p_net inet, p_now timestamptz) RETURNS text
LANGUAGE sql STABLE
AS $$
    SELECT CASE WHEN coalesce(p_site, '') = '' AND NOT EXISTS (SELECT 1 FROM worker_sites s JOIN workers w USING (org_id, worker_id) WHERE s.org_id = p_org AND ((w.guard_reach ->> 'only')::boolean OR (w.guard_reach_before ->> 'only')::boolean)) THEN ''
        WHEN p_site <> '' AND NOT EXISTS (SELECT 1 FROM worker_sites s JOIN workers w USING (org_id, worker_id) WHERE s.org_id = p_org AND s.site_id = p_site AND (w.guard_reach IS NOT NULL OR w.waits_for_guard <> '')) THEN p_site ELSE (
        WITH there AS (
            SELECT greatest(w.checked_at, k.enrolled_at) AS heard, x.sites = '{}' AS free, g.part AS cut, (e.list ->> 'only')::boolean AND g.named AS opens, (SELECT min(s) FROM unnest(x.sites) s) AS site,
                (w.waits_for_guard = '' OR w.site_choice <> 'itself' OR x.sites = '{}') AND (e.list IS NULL OR (e.list ->> 'only')::boolean = g.whole) AS gets_in,
                w.checked_at > p_now - interval '2 minutes' AND w.waits_for_guard = '' AS here,
                CASE WHEN coalesce(w.joined_at, k.enrolled_at) <= p_now - interval '1 hour' THEN p_now ELSE w.steady_until END AS steady_until
            FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id) JOIN worker_keys k USING (org_id, worker_id)
                CROSS JOIN LATERAL (SELECT ARRAY(SELECT s.site_id FROM worker_sites s WHERE s.org_id = p_org AND s.worker_id = w.worker_id) AS sites) x
                CROSS JOIN LATERAL (SELECT CASE WHEN w.guard_reach IS NOT NULL AND w.guard_reach_at > p_now - interval '5 minutes' THEN w.guard_reach_before ELSE w.guard_reach END AS list) e
                CROSS JOIN LATERAL (SELECT coalesce(bool_or((n ->> 'network')::cidr >>= p_net), false) AS whole, coalesce(bool_or((n ->> 'network')::cidr << p_net), false) AS part,
                    bool_or((n ->> 'network')::cidr >>= p_net AND masklen((n ->> 'network')::cidr) > 0) AS named
                    FROM jsonb_array_elements(CASE WHEN (e.list ->> 'only')::boolean THEN e.list -> 'open' ELSE e.list -> 'closed' END) n) g
            WHERE a.org_id = p_org AND a.address_space_id = p_space AND k.revoked_at IS NULL AND (x.sites = '{}' OR (coalesce(p_site, '') = '' OR p_site = ANY (x.sites)) AND (w.knows_sites OR w.checked_at IS NULL)))
        SELECT CASE WHEN bool_or(t.cut) THEN NULL
            WHEN coalesce(p_site, '') = '' THEN CASE WHEN bool_or(t.gets_in AND t.free) THEN '' ELSE coalesce(min(t.site) FILTER (WHERE t.gets_in AND t.opens), '') END
            WHEN NOT bool_or(NOT t.free AND NOT t.gets_in) THEN p_site
            WHEN CASE WHEN bool_or(t.gets_in AND NOT t.free) THEN max(t.steady_until) FILTER (WHERE t.gets_in AND t.free AND t.here) >= max(t.heard) FILTER (WHERE t.gets_in AND NOT t.free) + interval '1 hour'
                ELSE bool_or(t.gets_in AND t.free) END THEN '' ELSE p_site END FROM there t) END
$$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '3s';
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION site_for_scans(p_org text, p_space text, p_site text, p_net inet, p_now timestamptz) RETURNS text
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
ALTER TABLE workers DROP COLUMN guard_reach_before;
