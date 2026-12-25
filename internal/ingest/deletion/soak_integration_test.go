//go:build integration

package deletion

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var errDone = errors.New("it was only a try")

// How long a deletion takes, and what it holds meanwhile, with 5,000 devices and what they've left in two years. It takes some
// minutes and a Postgres of its own: ws soak -- sh -c 'PANOPTES_SOAK=5000 go test -tags integration -v -timeout 60m -run DeletingAmongMany ./internal/ingest/deletion'
func TestIntegrationDeletingAmongMany(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("PANOPTES_SOAK"))
	if devices == 0 {
		t.Skip("PANOPTES_SOAK says with how many devices")
	}
	f := newFixture(t)
	f.loose()
	f.crowd(devices)
	f.settle()

	// Each step by itself, for one that's old and one that was here until just now. What a step finds by reading a whole table
	// shows here.
	took := map[string]time.Duration{}
	for _, d := range []string{"d10", "d4001"} {
		if err := pgx.BeginFunc(t.Context(), f.owner, func(tx pgx.Tx) error {
			for _, s := range slices.SortedFunc(slices.Values(steps()), func(a, b step) int { return a.Place - b.Place }) {
				start := time.Now()
				sql := "DELETE FROM " + s.Table + " t"
				if s.Changes != "" {
					sql = "UPDATE " + s.Table + " t SET " + s.Changes
				}
				if _, err := tx.Exec(t.Context(), `WITH parts AS (SELECT unnest($2::text[]) AS device_id), macs AS (SELECT m.mac, m.address_space_id FROM unnest($3::text[]::macaddr[], $4::text[]) m (mac, address_space_id)), alone AS (SELECT unnest($5::text[]::macaddr[]) AS mac), span AS (SELECT last_seen + interval '1 day' AS until FROM devices WHERE org_id = $1 AND device_id = ANY ($2)) `+
					sql+` WHERE t.org_id = $1 AND `+s.Condition, "acme", []string{d}, []string{macOf(d)}, []string{""}, []string{macOf(d)}); err != nil {
					return fmt.Errorf("%s: %w", s.Table, err)
				}
				took[s.Table] = max(took[s.Table], time.Since(start))
			}
			return errDone
		}); !errors.Is(err, errDone) {
			t.Fatal(err)
		}
	}
	slow := slices.SortedFunc(slices.Values(steps()), func(a, b step) int { return int(took[b.Table] - took[a.Table]) })
	for _, s := range slow[:12] {
		t.Logf("%-28s %s", s.Table, took[s.Table].Round(100*time.Microsecond))
	}

	// The whole of it, as it happens. Somebody else works on another device meanwhile, and on one of its addresses.
	var all []time.Duration
	for n := range 60 {
		id := fmt.Sprintf("d%d", n*7) // the first tenth is old
		start := time.Now()
		if why := f.delete(Order{Org: "acme", Device: id, How: ByAge}); why != "" {
			t.Fatalf("%s: %s", id, why)
		}
		all = append(all, time.Since(start))
	}
	slices.Sort(all)
	t.Logf("60 old devices, one by one: %s for most, %s for the slowest", all[len(all)/2].Round(time.Millisecond), all[len(all)-1].Round(time.Millisecond))
	var other time.Duration
	for _, d := range took {
		other += d
	}
	t.Logf("all steps by themselves: %s", other.Round(time.Millisecond))

	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', 'x')`)
	tx, err := f.app.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if why, err := Delete(t.Context(), tx, Order{Org: "acme", Device: "d4000", How: ByHand, By: "boss"}); why != "" || err != nil {
		t.Fatal(why, err)
	}
	t.Logf("one that's here now, with all of its sightings: %s", time.Since(start).Round(time.Millisecond))
	rows, _ := f.owner.Query(t.Context(), `SELECT mode || ' on ' || count(*) || ' relations' FROM pg_locks WHERE pid = $1 AND locktype = 'relation' AND granted AND relation::regclass::text !~ '^pg_' GROUP BY mode ORDER BY 1`, tx.Conn().PgConn().PID())
	locks, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("it holds: %s", strings.Join(locks, ", "))
	for _, l := range locks {
		if strings.HasPrefix(l, "Share") || strings.HasPrefix(l, "Exclusive") || strings.HasPrefix(l, "AccessExclusive") {
			t.Errorf("others would have to wait for a whole table: %s", l)
		}
	}
	for what, sql := range map[string]string{
		"another device":             `UPDATE devices SET last_seen = now() WHERE org_id = 'acme' AND device_id = 'd4002'`,
		"another address":            `UPDATE addresses SET generation = generation + 1 WHERE org_id = 'acme' AND ip = '10.0.15.162'`,
		"a new sighting":             `INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', '10.0.15.162', now(), '02:00:5e:00:0f:a2')`,
		"an event of another device": `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', 'new', now(), 'x', 'd4002', false, '')`,
	} {
		if _, err := f.owner.Exec(t.Context(), `SET lock_timeout = '200ms'; `+sql); err != nil {
			t.Errorf("%s has to wait for it: %v", what, err)
		}
	}
	if _, err := f.owner.Exec(t.Context(), `SET lock_timeout = '200ms'; UPDATE devices SET last_seen = now() WHERE org_id = 'acme' AND device_id = 'd4000'`); err == nil {
		t.Error("somebody can change the device while it's being deleted")
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}

	// What's left an hour later goes through all conflicts once, for all that were deleted.
	f.super(`UPDATE deleted_devices SET deleted_at = now() - interval '2 hours'`)
	start = time.Now()
	var n int64
	if err := f.app.QueryRow(t.Context(), `SELECT delete_leftovers('acme')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	t.Logf("what's left an hour later, for 60 devices: %s", time.Since(start).Round(time.Millisecond))
}

func macOf(id string) string {
	n, _ := strconv.Atoi(id[1:])
	return fmt.Sprintf("02:00:5e:%02x:%02x:%02x", n>>16, n>>8&255, n&255)
}

// crowd makes devices d0, d1 and so on, and two years of history. The first tenth hasn't been seen for longer than that. The
// numbers are guesses for a busy network: half of the devices change their address every other day, and each is in two events a day.
func (f *fixture) crowd(n int) {
	f.Helper()
	f.owner.Reset()
	for _, table := range []string{"events", "binding_history", "device_name_history", "location_history", "passive_service_history", "active_service_history"} {
		f.super(`DO $$ DECLARE lo timestamptz := date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'; BEGIN FOR i IN 1..27 LOOP
			EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF ` + table + ` FOR VALUES FROM (%L) TO (%L)', '` + table + `_old' || i, lo - i * interval '1 month', lo - (i - 1) * interval '1 month'); END LOOP; END $$`)
	}
	f.super(`DO $$ DECLARE lo timestamptz := date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'; BEGIN FOR i IN 1..14 LOOP
		EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF sightings FOR VALUES FROM (%L) TO (%L)', 'sightings_old' || i, lo - i * interval '1 day', lo - (i - 1) * interval '1 day'); END LOOP; END $$`)
	// What isn't said below is whatever fits.
	f.super(`DO $$ DECLARE c record; BEGIN FOR c IN SELECT k.relname, a.attname, format_type(a.atttypid, a.atttypmod) AS type FROM pg_attribute a JOIN pg_class k ON k.oid = a.attrelid
		WHERE k.relnamespace = 'public'::regnamespace AND k.relkind IN ('r', 'p') AND NOT k.relispartition AND a.attnum > 0 AND NOT a.attisdropped AND a.attnotnull AND NOT a.atthasdef AND a.attidentity = '' AND a.attgenerated = '' LOOP
		EXECUTE format('ALTER TABLE %I ALTER %I SET DEFAULT %L::%s', c.relname, c.attname, CASE WHEN c.type LIKE '%[]' OR c.type LIKE '%multirange' THEN '{}' WHEN c.type = 'jsonb' THEN '[]' WHEN c.type LIKE 'timestamp%' THEN '2026-01-01'
			WHEN c.type = 'date' THEN '2026-01-01' WHEN c.type = 'boolean' THEN 'false' WHEN c.type = 'interval' THEN '1 hour' WHEN c.type = 'inet' THEN '10.0.0.0' WHEN c.type = 'cidr' THEN '10.0.0.0/8' WHEN c.type = 'macaddr' THEN '00:00:00:00:00:00'
			WHEN c.type IN ('text', 'bytea') THEN '' ELSE '0' END, c.type); END LOOP; END $$`)
	const (
		mac = `('02:00:5e:' || lpad(to_hex(i >> 16), 2, '0') || ':' || lpad(to_hex(i >> 8 & 255), 2, '0') || ':' || lpad(to_hex(i & 255), 2, '0'))::macaddr`
		ip  = `('10.0.0.0'::inet + i)`
		// The device's days: a tenth was only there three years ago.
		days = `generate_series(0, $1::integer - 1) i, LATERAL (SELECT now() - (d + CASE WHEN i < $1::integer / 10 THEN 750 ELSE 0 END) * interval '1 day' - i % 86400 * interval '1 second' AS at, d FROM generate_series(0, CASE WHEN i < $1::integer / 10 THEN 30 ELSE 720 END) d) x`
	)
	insert := func(table, columns, sql string) {
		start := time.Now()
		f.super(`INSERT INTO `+table+` (org_id, `+columns+`) SELECT 'acme', `+sql+` ON CONFLICT DO NOTHING`, n)
		f.Logf("%-28s %9d rows in %s", table, f.count(table), time.Since(start).Round(time.Second))
	}
	insert("devices", "device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen", `'d' || i, 1, 'mac', CASE WHEN i < $1::integer / 10 THEN 'retired' ELSE 'active' END, now() - interval '30 days', false, now() - interval '1000 days', CASE WHEN i < $1::integer / 10 THEN now() - interval '750 days' ELSE now() END, now() FROM generate_series(0, $1::integer - 1) i`)
	insert("device_macs", "mac, address_space_id, device_id", mac+`, '', 'd' || i FROM generate_series(0, $1::integer - 1) i`)
	insert("device_names", "device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen", `'d' || i, 'dhcp', `+mac+`, 'lan', 'host-' || i, 'east', now(), now() FROM generate_series(0, $1::integer - 1) i`)
	insert("addresses", "address_space_id, ip, contests", `'lan', `+ip+`, CASE WHEN i % 20 = 0 THEN jsonb_build_array(jsonb_build_object('macs', jsonb_build_array(`+mac+`))) ELSE '[]' END FROM generate_series(0, $1::integer * 4) i`)
	insert("bindings", "binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval", `'b' || i, 'lan', `+ip+`, `+mac+`, 'd' || i, 1, now(), now(), now(), '30 minutes' FROM generate_series(0, $1::integer - 1) i`)
	insert("binding_history", "binding_id, address_space_id, ip, mac, device_id, opened_at, closed_at, close_reason, last_observed", `'h' || i || '-' || x.d, 'lan', `+ip+` + x.d % 200, `+mac+`, 'd' || i, x.at - interval '1 day', x.at, 'absent', x.at FROM `+days+` WHERE i % 2 = 0 AND x.d % 2 = 0`)
	insert("events", "event_id, occurred_at, type, device_id, baseline, event", `'e' || i || '-' || x.d || '-' || k, x.at, CASE WHEN x.d % 50 = 0 THEN 'device.ip_conflict' ELSE 'device.ip_changed' END, 'd' || i, false, decode(repeat('ab', 220), 'hex') FROM `+days+`, generate_series(0, 1) k`)
	insert("location_history", "mac, vlan, infrastructure_device_id, port, since, last_seen, ended_at, end_reason", mac+`, 1, 'sw' || i % 40, 'Gi1/0/' || x.d % 48, x.at, x.at, x.at, 'moved' FROM `+days+` WHERE x.d % 4 = 0`)
	insert("passive_service_history", "device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason", `'d' || i, 'mdns', 'udp', 5353, 's' || k, 'lan', `+ip+`, repeat('x', 200), '[]', 'east', x.at, x.at, x.at, 'expired' FROM `+days+`, generate_series(0, 2) k WHERE x.d % 10 = 0`)
	insert("active_service_history", "address_space_id, ip, transport, port, device_id, protocol, data, since, last_seen, ended_at, end_reason, service, worker_id", `'lan', `+ip+`, 'tcp', 1000 + x.d % 20, 'd' || i, 'http', repeat('x', 400), x.at, x.at, x.at, 'closed', '', 'w' FROM `+days+` WHERE x.d % 40 = 0`)
	insert("active_services", "address_space_id, ip, transport, port, generation, device_id, protocol, data, hash, service, worker_id, first_seen, since, last_seen", `'lan', `+ip+`, 'tcp', 80 + k, 1, 'd' || i, 'http', repeat('x', 400), 1, '', 'w', now(), now(), now() FROM generate_series(0, $1::integer - 1) i, generate_series(0, 3) k`)
	insert("sightings", "address_space_id, ip, seen_at, mac", `'lan', `+ip+`, now() - k * interval '30 minutes', `+mac+` FROM generate_series($1::integer / 10, $1::integer - 1) i, generate_series(0, 670) k`)
	insert("forwarding_runs", "infrastructure_device_id, context, mac, vlan, port, first_at, last_at", `'sw' || k, '', `+mac+`, 1, 'Gi1/0/' || i % 48, now(), now() FROM generate_series(0, $1::integer - 1) i, generate_series(0, 39) k`)
	insert("router_listings", "listing_id, infrastructure_device_id, address_space_id, ip, mac, site_id, floor_at, first_at, last_at, end_at, poll_interval", `'r' || i || '-' || k, 'gw' || k % 2, 'lan', `+ip+`, `+mac+`, 'hq', now(), now(), now(), now(), '5 minutes' FROM generate_series(0, $1::integer - 1) i, generate_series(0, 27) k`)
	insert("device_days", "device_id, day", `'d' || i, current_date - k FROM generate_series($1::integer / 10, $1::integer - 1) i, generate_series(0, 89) k`)
	insert("alerts", "alert_id, type, created_at, content, trigger", `'a' || i || '-' || k, 'alert', now() - k * interval '2 days', json_build_object('event', json_build_object('device', json_build_object('id', 'd' || i), 'text', repeat('x', 600))), 'new_device' FROM generate_series($1::integer / 10, $1::integer - 1) i, generate_series(0, 9) k`)
	insert("overheard", "eye_id, kind, subject, stretch, said", `'east', 'user', host(`+ip+`), now(), (`+mac+`)::text FROM generate_series(0, $1::integer * 4) i`)
	start := time.Now()
	f.super(`ANALYZE`)
	var size string
	if err := f.owner.QueryRow(f.Context(), `SELECT pg_size_pretty(pg_database_size(current_database()))`).Scan(&size); err != nil {
		f.Fatal(err)
	}
	f.Logf("%s in all, analyzed in %s", size, time.Since(start).Round(time.Second))
}
