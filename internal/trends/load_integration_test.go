//go:build integration

package trends

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
)

// TestIntegrationCountingLoad measures how long it takes to count a large network, and to read what's been
// kept for two years. It only runs when it's asked for:
//
//	PANOPTES_LOAD_DEVICES=50000 go test -tags integration -v -timeout 60m -run TestIntegrationCountingLoad ./internal/trends
func TestIntegrationCountingLoad(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_DEVICES"))
	if devices == 0 {
		t.Skip("it only runs when it's asked for")
	}
	w := newWorld(t).withIndex()
	w.catalog()
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('big', 'Big')`) // whose numbers aren't in the way
	today := w.day.Start()
	const searches, kept = MaxTracked, 730
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', 'd' || i, 1, 'mac', CASE WHEN i % 4 = 0 THEN 'stale' ELSE 'active' END, $2, i % 5 = 0, CASE i % 3 WHEN 0 THEN 'hq' WHEN 1 THEN 'lab' END,
				$2::timestamptz - make_interval(days => i % 300), $2::timestamptz + make_interval(hours => CASE WHEN i % 4 = 0 THEN -24 * (i % 60) ELSE i % 15 END), $2
			FROM generate_series(1, $1::integer) i WHERE i % 300 >= CASE WHEN i % 4 = 0 THEN i % 60 ELSE 0 END`, []any{devices, today}},
		{`INSERT INTO device_days (org_id, day, device_id) SELECT 'acme', $1::date - n, device_id FROM devices, generate_series(0, 14) n
			WHERE first_seen < $1::date - n + 1 AND (n = 0) = (last_seen >= $1) AND (n > 0 OR last_seen >= $1) AND hashtext(device_id || n) % 3 <> 0
			UNION SELECT 'acme', (last_seen AT TIME ZONE 'UTC')::date, device_id FROM devices`, []any{today}},
		{`INSERT INTO device_macs (org_id, mac, device_id, vendor) SELECT 'acme', ('02:00:' || to_hex(i >> 24 & 255) || ':' || to_hex(i >> 16 & 255) || ':' || to_hex(i >> 8 & 255) || ':' || to_hex(i & 255))::macaddr, device_id, 'Vendor ' || i % 400
			FROM (SELECT device_id, substr(device_id, 2)::integer AS i FROM devices) d`, nil},
		{`INSERT INTO events (org_id, event_id, type, device_id, occurred_at, baseline, event) SELECT 'acme', 'new-' || device_id, 'device.new', device_id, first_seen, false, '' FROM devices`, nil},
		{`INSERT INTO addresses (org_id, address_space_id, ip, generation) SELECT 'acme', 'lan', '10.0.0.0'::inet + i, 1 FROM (SELECT substr(device_id, 2)::integer AS i FROM devices) d`, nil},
		{`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval, closed_at, close_reason, relevant_until)
			SELECT 'acme', 'b' || device_id, 'lan', '10.0.0.0'::inet + substr(device_id, 2)::integer, device_id, 1, first_seen, last_seen, '30 minutes',
				CASE status WHEN 'stale' THEN last_seen END, CASE status WHEN 'stale' THEN 'absent' END, CASE status WHEN 'stale' THEN last_seen END FROM devices`, nil},
		{`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, cert_not_after, cert_expired, worker_id, first_seen, since, last_seen)
			SELECT 'acme', 'lan', '10.0.0.0'::inet + substr(device_id, 2)::integer, 'tcp', p, 1, device_id, 'http', 'Product ' || (hashtext(device_id) & 1023) % 300, '',
				CASE p WHEN 443 THEN $1::timestamptz + make_interval(days => hashtext(device_id) % 200) END, false, 'w1', first_seen, first_seen, last_seen
			FROM devices, unnest(ARRAY[22, 80, 443, 8080]) p WHERE hashtext(device_id || p) % 5 < 2`, []any{today}},
		{`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
			SELECT 'acme', 'lan', ip, transport, port, 'CVE-2026-100' || n, 'likely', '{}', '', 'x', '{}', 'x', first_seen FROM active_services, generate_series(1, 5) n WHERE hashtext(device_id || n) % 3 = 0`, nil},
		{`INSERT INTO trend_days (org_id, day, counted_at, complete) SELECT 'acme', $1::date - n, $1, true FROM generate_series(1, $2::integer) n`, []any{today, kept}},
		{`INSERT INTO trend_counts (org_id, series, day, counts, cut) SELECT 'acme', s, $1::date - n, (SELECT jsonb_object_agg('value ' || v, v) FROM generate_series(1, 200) v), true
			FROM generate_series(1, $2::integer) n, unnest($3::text[]) s`, []any{today, kept, func() (ids []string) {
			for _, s := range BuiltIn() {
				ids = append(ids, s.ID)
			}
			return ids
		}()}},
		{`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) SELECT 'acme', 's' || i, 's' || i, q, q, true FROM generate_series(1, $1::integer) i, LATERAL (SELECT 'vendor:"Vendor ' || i || '" last_seen:<30d' AS q) x`, []any{searches}},
		{`INSERT INTO trend_searches (org_id, search_id, filters, changed_at) SELECT org_id, search_id, '{site,vendor,port,product,status}', $1 FROM saved_searches`, []any{today}},
		{`INSERT INTO trend_search_queries (org_id, search_id, day, normalized) SELECT org_id, search_id, $1::date - $2::integer, normalized FROM saved_searches`, []any{today, kept}},
		{`INSERT INTO trend_search_counts (org_id, search_id, filter, day, counted_at, complete, counts, cut)
			SELECT s.org_id, search_id, f, $1::date - n, $1, true, CASE f WHEN '' THEN '{"devices": 5}' ELSE (SELECT jsonb_object_agg('value ' || v, v) FROM generate_series(1, 20) v) END, false
			FROM saved_searches s, unnest(ARRAY['', 'site', 'vendor', 'port', 'product', 'status']) f, generate_series(1, $2::integer) n`, []any{today, kept}},
	} {
		w.exec(s.sql, s.args...)
	}
	// Postgres does this by itself, within minutes. Until then it takes the tables for almost empty, and the
	// count goes through everybody for everybody. Only the owner of the tables can ask for it: for others, it
	// says so in a warning, and does nothing.
	if _, err := w.owner.Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	timed := func(what string, most time.Duration, fn func() error) {
		t.Helper()
		start := time.Now()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		took := time.Since(start)
		t.Logf("%s: %v", what, took.Round(time.Millisecond))
		if most > 0 && took > most {
			t.Errorf("%s took %v, want less than %v", what, took, most)
		}
	}
	w.fill()

	ctx := t.Context()
	for range 2 {
		timed("counting the inventory", 10*time.Second, func() error { return w.c.inventory(ctx, "acme", w.now, true) })
		w.now = w.now.Add(time.Hour)
	}
	timed("counting it, and three days for which something arrived late", 30*time.Second, func() error {
		w.exec(`DELETE FROM device_days WHERE device_id = 'd1'`)
		w.exec(`UPDATE trend_days SET seen_rows = 1 WHERE day BETWEEN $1::date - 3 AND $1::date - 1`, today)
		w.now = w.now.Add(time.Hour)
		return w.c.inventory(ctx, "acme", w.now, true)
	})
	timed("asking the index about everybody", 10*time.Second, func() error {
		if ok, err := w.c.indexed(ctx, "acme", w.now); !ok {
			return fmt.Errorf("the index doesn't have everybody: %w", err)
		}
		return nil
	})
	timed("counting a hundred searches with five filters", 5*time.Minute, func() error { return w.c.searches(ctx, "acme", w.now, true) })
	timed("the first and the last days", time.Second, func() error { _, _, err := Spans(ctx, w.pool, "acme"); return err })
	timed("  as it was before", 0, func() error {
		rows, _ := w.pool.Query(ctx, `SELECT search_id, min(day), max(day) FROM trend_search_counts WHERE org_id = $1 AND filter = '' GROUP BY 1`, "acme")
		return each(rows)
	})
	var ids []string
	for i := range searches {
		ids = append(ids, fmt.Sprintf("s%d", i+1))
	}
	timed("comparing two days of everything", time.Second, func() error {
		if _, err := Changed(ctx, w.pool, "acme", ids, w.day-300, w.day-1); err != nil {
			return err
		}
		pairs, err := ReadPairs(ctx, w.pool, "acme", ids, w.day-300, w.day-1)
		if err == nil && len(pairs) != len(BuiltIn())+6*searches {
			err = fmt.Errorf("there are %d pairs", len(pairs))
		}
		return err
	})
	timed("  as it was before", 0, func() error {
		for _, id := range ids {
			if _, err := Changes(ctx, w.pool, "acme", id, w.day-300, w.day-1); err != nil {
				return err
			}
			for _, filter := range []string{"", "site", "vendor", "port", "product", "status"} {
				for _, day := range []Day{w.day - 300, w.day - 1} {
					if _, err := ReadSearch(ctx, w.pool, "acme", id, filter, day, day); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	timed("removing nothing", time.Second, func() error { return w.c.tidy(ctx, "acme", w.day) })
	timed("removing a day", 5*time.Second, func() error { w.c.Kept = (kept - 1) * 24 * time.Hour; return w.c.tidy(ctx, "acme", w.day) })
	w.drop("trend_search_counts_day")
	timed("removing nothing, as it was before", 0, func() error { return w.c.tidy(ctx, "acme", w.day) })
}

func each(rows pgx.Rows) error {
	for rows.Next() {
	}
	return rows.Err()
}

func (w *world) drop(index string) {
	w.t.Helper()
	if _, err := w.owner.Exec(w.t.Context(), `DROP INDEX `+index); err != nil {
		w.t.Fatal(err)
	}
}

// fill indexes the whole inventory, some at a time.
func (w *world) fill() {
	w.t.Helper()
	rows, _ := w.pool.Query(w.t.Context(), `SELECT org_id, device_id FROM devices ORDER BY 1, 2`)
	keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[indexer.Key])
	if err != nil {
		w.t.Fatal(err)
	}
	source := indexer.NewPostgres(w.pool)
	for len(keys) > 0 {
		n := min(len(keys), 1000)
		list, err := source.Devices(w.t.Context(), keys[:n])
		if err != nil {
			w.t.Fatal(err)
		}
		keys = keys[n:]
		var writes []opensearch.Write
		for _, d := range list {
			doc, err := json.Marshal(indexer.Project(d))
			if err != nil {
				w.t.Fatal(err)
			}
			writes = append(writes, opensearch.Write{Index: w.c.Index, ID: indexer.DocumentID(d.Key), Version: d.Version, Doc: doc})
		}
		for _, err := range w.c.Search.Bulk(w.t.Context(), writes) {
			if err != nil {
				w.t.Fatal(err)
			}
		}
	}
	if err := w.c.Search.Do(context.WithoutCancel(w.t.Context()), http.MethodPost, "/"+w.c.Index+"/_refresh", nil, nil); err != nil {
		w.t.Fatal(err)
	}
}
