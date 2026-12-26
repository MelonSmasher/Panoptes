package trends

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/results/arrivals"
	"github.com/melonsmasher/panoptes/internal/vulns"
)

// count is what there was of something.
type count struct {
	Value   string
	Devices int64
}

// counts are the values of one series on one day, the most common first.
type counts struct {
	list []count
	cut  bool // the smallest are missing
}

// limit leaves at most this many values.
func limit(list []count, most int) counts {
	slices.SortFunc(list, func(a, b count) int { return cmp.Or(cmp.Compare(b.Devices, a.Devices), cmp.Compare(a.Value, b.Value)) })
	c := counts{list: list}
	if len(list) > most {
		c.list, c.cut = list[:most], true
	}
	return c
}

func (c counts) json() []byte {
	m := make(map[string]int64, len(c.list))
	for _, v := range c.list {
		m[v.Value] = v.Devices
	}
	raw, _ := json.Marshal(m) //nolint:errchkjson // it's only text and numbers
	return raw
}

// inventorySQL counts everything at once, for an organization ($1) and a day that goes from $2 to
// $3. $4 is what's left of $3 that's in the past.
//
// days has the last day, up to $6, on which each device was seen. A device's last_seen can't say that:
// by the time that the day is counted, the device could have been seen again. here are the devices of
// that day, and services what workers have found on them, by the rules that the index has: see
// indexer.Postgres. fresh are those that weren't there before, and whether that's news: see package
// arrivals. Devices that were merged or retired by the end of the day aren't in the inventory.
// Names that only differ in their case are one, as they are to a search, under the most common spelling.
// Visitors only count as such, and in no other series, as in every search that doesn't ask for them.
var inventorySQL = `
	WITH days AS MATERIALIZED (
		SELECT coalesce(a.new_device_id, s.device_id) AS device_id, max(s.day) AS day
		FROM device_days s LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = s.device_id
		WHERE s.org_id = $1 AND s.day BETWEEN $6::date - $5::integer AND $6::date GROUP BY 1),
	everybody AS MATERIALIZED (
		SELECT d.device_id, d.kind, d.status, d.site_id, d.randomized, coalesce(d.joined_at, d.first_seen) AS first_seen, days.day,
			d.visitor_since IS NOT NULL AND is_visitor($1, d.device_id) AS visitor FROM devices d LEFT JOIN days USING (device_id)
		WHERE d.org_id = $1 AND (d.status IN ('active', 'stale') OR d.status = 'retired' AND d.status_at >= $3::timestamptz) AND d.first_seen < $3::timestamptz),
	devs AS MATERIALIZED (SELECT * FROM everybody WHERE NOT visitor),
	here AS MATERIALIZED (SELECT * FROM devs WHERE day = $6::date),
	fresh AS MATERIALIZED (SELECT h.randomized, ` + arrivals.Arrived("$1", "h.device_id", "h.first_seen") + ` IS NOT NULL AS news FROM here h WHERE h.first_seen >= $2::timestamptz AND h.first_seen < $3::timestamptz),
	services AS MATERIALIZED (
		SELECT DISTINCT ON (s.address_space_id, s.ip, s.transport, s.port) h.device_id, s.address_space_id, s.ip, s.transport, s.port, s.product, s.cert_not_after
		FROM here h JOIN bindings b ON b.org_id = $1 AND b.device_id = h.device_id
		JOIN active_services s ON s.org_id = $1 AND s.address_space_id = b.address_space_id AND s.ip = b.ip AND s.generation = b.generation
		WHERE (b.closed_at IS NULL AND NOT b.contested OR b.closed_at IS NOT NULL AND h.status = 'stale') AND s.first_seen < $3::timestamptz
		ORDER BY s.address_space_id, s.ip, s.transport, s.port, b.closed_at DESC NULLS FIRST),
	-- Where it's what a device was last known to run that counts, and that. It was found on it before the end of the day, as above.
	snap AS MATERIALIZED (SELECT l.device_id, l.address_space_id, l.family FROM device_last_scans_now l WHERE l.org_id = $1 AND l.in_use),
	last AS MATERIALIZED (SELECT s.device_id, s.address_space_id, s.ip, s.transport, s.port FROM device_last_services_now s
		WHERE s.org_id = $1 AND s.in_use AND s.first_seen < $3::timestamptz),
	found AS MATERIALIZED (
		SELECT DISTINCT s.device_id, c.severity, k.cve_id IS NOT NULL AS kev
		FROM services s JOIN vuln_matches m ON m.org_id = $1 AND (m.address_space_id, m.ip, m.transport, m.port) = (s.address_space_id, s.ip, s.transport, s.port)
		JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
		WHERE NOT EXISTS (SELECT 1 FROM snap l
				WHERE l.device_id = s.device_id AND l.address_space_id = s.address_space_id AND l.family = family(s.ip))
			AND NOT ` + vulns.Suppressed("$1", "s.device_id", "m.cve_id", "m.port", "$4::timestamptz") + `
		UNION
		SELECT DISTINCT h.device_id, c.severity, k.cve_id IS NOT NULL AS kev
		FROM here h JOIN vuln_device_matches m ON m.org_id = $1 AND m.device_id = h.device_id
		JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
		WHERE (m.kind <> 'last_service'
				OR (m.device_id, m.address_space_id, m.ip, m.transport, m.port) IN (SELECT device_id, address_space_id, ip, transport, port FROM last))
			AND NOT ` + vulns.Suppressed("$1", "h.device_id", "m.cve_id", "m.port", "$4::timestamptz") + `)

	SELECT 'status', CASE kind WHEN 'provisional' THEN 'provisional' ELSE 'active' END, count(*) FROM here GROUP BY 2
	UNION ALL SELECT 'status', 'stale', count(*) FROM devs WHERE day IS DISTINCT FROM $6::date

	UNION ALL SELECT 'visitors', 'seen', count(*) FROM everybody WHERE visitor AND day = $6::date

	UNION ALL SELECT 'changes', CASE WHEN randomized THEN 'randomized' ELSE 'new' END, count(*) FROM fresh WHERE news GROUP BY 2
	UNION ALL SELECT 'changes', 'baseline', count(*) FROM fresh WHERE NOT news
	UNION ALL SELECT 'changes', 'gone', count(*) FROM devs WHERE day = $6::date - $5::integer

	UNION ALL SELECT 'site', coalesce(site_id, ''), count(*) FROM here GROUP BY 2
	UNION ALL SELECT 'type', coalesce(t.type, ''), count(*) FROM here h LEFT JOIN device_types_now t ON t.org_id = $1 AND t.device_id = h.device_id GROUP BY 2
	UNION ALL SELECT 'vendor', coalesce(mode() WITHIN GROUP (ORDER BY m.vendor), ''), count(DISTINCT h.device_id)
		FROM here h LEFT JOIN device_macs m ON m.org_id = $1 AND m.device_id = h.device_id AND m.vendor <> '' GROUP BY lower(m.vendor)

	UNION ALL SELECT 'port', port || '/' || transport, count(DISTINCT device_id) FROM services GROUP BY 2
	UNION ALL SELECT 'product', mode() WITHIN GROUP (ORDER BY product), count(DISTINCT device_id) FROM services WHERE product <> '' GROUP BY lower(product)
	UNION ALL SELECT 'certificate', CASE WHEN cert_not_after <= $4 THEN 'expired' WHEN cert_not_after < $4::timestamptz + interval '30 days' THEN '30d' ELSE 'later' END, count(DISTINCT device_id)
		FROM services WHERE cert_not_after IS NOT NULL GROUP BY 2
	UNION ALL SELECT 'vulnerability', severity, count(DISTINCT device_id) FROM found GROUP BY 2
	UNION ALL SELECT 'vulnerability', 'kev', count(DISTINCT device_id) FROM found WHERE kev`

// seenRows returns what trend_days keeps to tell whether more was heard about a day since.
func seenRows(ctx context.Context, q db.Querier, orgID string, day Day) (n int64, err error) {
	if err := q.QueryRow(ctx, `SELECT count(*) FROM device_days WHERE org_id = $1 AND day BETWEEN $2::date - $3::integer AND $2::date`,
		orgID, day.Start(), goneAfter).Scan(&n); err != nil {
		return 0, fmt.Errorf("trends: looking at who was seen: %w", err)
	}
	return n, nil
}

// countInventory counts the built-in series of a day, as of a moment in it or after it. After it, what
// a device is, and what's found on it, is as of now, but only for the devices of that day.
func countInventory(ctx context.Context, q db.Querier, orgID string, day Day, now time.Time) (map[string]counts, error) {
	until := (day + 1).Start()
	if now.Before(until) {
		until = now
	}
	rows, err := q.Query(ctx, inventorySQL, orgID, day.Start(), (day + 1).Start(), until, goneAfter, day.Start())
	if err != nil {
		return nil, fmt.Errorf("trends: counting the inventory: %w", err)
	}
	all := map[string][]count{}
	for _, s := range builtIn {
		all[s.ID] = nil // nothing is a number too
	}
	var series string
	var c count
	if _, err := pgx.ForEachRow(rows, []any{&series, &c.Value, &c.Devices}, func() error {
		all[series] = append(all[series], c)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("trends: counting the inventory: %w", err)
	}
	out := map[string]counts{}
	for id, list := range all {
		out[id] = limit(list, maxValues)
	}
	return out, nil
}

// countOutages finds out which eyes were offline during a part of a day, for how long.
func countOutages(ctx context.Context, q db.Querier, orgID string, day Day, now time.Time) ([]byte, error) {
	var raw []byte
	err := q.QueryRow(ctx, `
		WITH o AS (
			SELECT o.eye_id, e.site_id, ceil(sum(extract(epoch FROM least(coalesce(o.ended_at, $4), $3) - greatest(o.last_heard_at, $2))) / 60)::integer AS minutes
			FROM eye_outages o JOIN eyes e USING (org_id, eye_id)
			WHERE o.org_id = $1 AND o.last_heard_at < least($3::timestamptz, $4::timestamptz) AND coalesce(o.ended_at, $4) > $2::timestamptz GROUP BY 1, 2)
		SELECT coalesce(jsonb_agg(jsonb_build_object('eye', eye_id, 'site', site_id, 'minutes', minutes) ORDER BY eye_id), '[]') FROM o`,
		orgID, day.Start(), (day + 1).Start(), now).Scan(&raw)
	if err != nil {
		return nil, fmt.Errorf("trends: looking for outages: %w", err)
	}
	return raw, nil
}

// errNoIndex means that there's no search index, or that it doesn't answer.
var errNoIndex = errors.New("the search index isn't available")

// brokenError means that one search can't be counted, and that the others can.
type brokenError struct {
	// why is for people to read.
	why string
	error
}

func (e *brokenError) Unwrap() error { return e.error }

// whose finds out whether it's the index that doesn't work, or only a search that it couldn't answer.
func whose(ctx context.Context, client *opensearch.Client, path string, err error) error {
	if other := client.Do(ctx, http.MethodPost, path, hostindex.Object{"size": 0, "terminate_after": 1}, nil); other != nil {
		return fmt.Errorf("%w: %w", errNoIndex, err)
	}
	return &brokenError{"the search index can't count what it finds", err}
}

// countSearch counts what a saved search finds at a moment in a day, or right after it: how many
// devices, and for each filter, how many have each of its values. What's relative in it, such as "in
// the last 30 days", never goes further than the end of the day, and neither do new devices.
func countSearch(ctx context.Context, client *opensearch.Client, index, orgID, normalized string, filters []string, day Day, now time.Time) (map[string]counts, error) {
	if client == nil {
		return nil, errNoIndex
	}
	end := (day + 1).Start()
	if end.Before(now) {
		now = end
	}
	q := query.ParseStored(normalized, indexer.Phase)
	if err := q.Err(); err != nil {
		return nil, &brokenError{"it doesn't work any more: " + err.Error(), err}
	}
	if f := q.ForAdmins(); f != nil {
		return nil, &brokenError{"only administrators may know what " + f.Name + ": finds", errors.New("trends: a tracked search is about what only administrators get to see")}
	}
	compiled, err := hostindex.Compile(q, hostindex.Options{Now: now})
	if err != nil {
		return nil, &brokenError{"it doesn't work any more: " + err.Error(), err}
	}
	body := hostindex.Object{
		"query": hostindex.Object{"bool": hostindex.Object{"filter": []hostindex.Object{
			{"term": hostindex.Object{"org_id": orgID}}, compiled.Query,
			{"range": hostindex.Object{"first_seen": hostindex.Object{"lt": end.Format(time.RFC3339)}}},
		}}},
		"size": 0, "track_total_hits": true, "timeout": "30s",
	}
	facets, err := Filters(filters)
	if err != nil {
		return nil, &brokenError{"it can't be broken down any more: " + err.Error(), err}
	}
	for i := range facets {
		facets[i].Size++ // one more says whether there are more
	}
	if len(facets) > 0 {
		if body["aggs"], err = hostindex.Facets(q, facets, hostindex.Options{Now: now}); err != nil {
			return nil, fmt.Errorf("breaking down a search: %w", err)
		}
	}
	var answer struct {
		Late bool `json:"timed_out"`
		Hits struct {
			Total struct {
				Value int64 `json:"value"`
			} `json:"total"`
		} `json:"hits"`
		Aggregations map[string]json.RawMessage `json:"aggregations"`
	}
	path := "/" + index + "/_search?allow_partial_search_results=false"
	if err := client.Do(ctx, http.MethodPost, path, body, &answer); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err() // the process is stopping
		}
		return nil, whose(context.WithoutCancel(ctx), client, path, err) // the client has a time limit of its own
	}
	if answer.Late {
		// It has only looked at some of the devices, and a day's number stays for good.
		return nil, &brokenError{"it takes too long to count what it finds", errors.New("trends: the index ran out of time")}
	}
	out := map[string]counts{"": {list: []count{{Devices, answer.Hits.Total.Value}}}}
	for _, f := range facets {
		buckets, err := hostindex.Buckets(answer.Aggregations[f.Field.Name])
		if err != nil {
			return nil, fmt.Errorf("breaking down a search: %w", err)
		}
		var list []count
		for _, b := range buckets {
			list = append(list, count{b.Value, int64(b.Devices)})
		}
		out[f.Field.Name] = limit(list, maxFacetValues)
	}
	return out, nil
}
