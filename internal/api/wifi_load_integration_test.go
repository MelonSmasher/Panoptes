//go:build integration

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
	"github.com/melonsmasher/panoptes/internal/ingest/wifi"
)

// TestIntegrationWifiLoad measures what the names of Wi-Fi cost on a large campus, and who waits meanwhile. A fifth of the
// devices are on cables, a tenth are guests in one VLAN who never sign in, and all others have signed in three times in the last
// two hours. It only runs when it's asked for:
//
//	ws soak -- sh -c 'PANOPTES_LOAD_WIFI=50000 go test -tags integration -run "^TestIntegrationWifiLoad$" -v ./internal/api/'
func TestIntegrationWifiLoad(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("PANOPTES_LOAD_WIFI"))
	if devices == 0 {
		t.Skip("it takes minutes, so it only runs when it's asked for")
	}
	base := dbtest.New(t)
	slow := &slowQueries{all: map[string]slowQuery{}}
	cfg := base.App.Config().Copy()
	cfg.ConnConfig.Tracer = slow
	traced, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	f := newFixtureOn(t, traced)
	f.networks()
	ctx, now := t.Context(), time.Now().UTC().Truncate(time.Second)
	start := time.Now()
	guests, wireless := devices/10, devices*4/5
	for _, sql := range []string{
		`INSERT INTO sites (org_id, site_id, name, address_space_id) SELECT 'acme', 's' || n, 'Site ' || n, 'lan' FROM generate_series(1, 5) n`,
		`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`,
		// 200 switches with 10 access points each.
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', 'sw' || n || '-dev', 1, 'infrastructure', 'active', $1, false, $1, $1, $1 FROM generate_series(1, 200) n
			UNION ALL SELECT 'acme', 'ap-' || n || '-' || p, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, 200) n, generate_series(1, 10) p
			UNION ALL SELECT 'acme', 'd' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, $2::integer) n`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
			SELECT 'acme', 'sw' || n, 'switch ' || n, '10.200.0.0'::inet + n, 's' || (n - 1) % 5 + 1, 'lan', 'sw' || n || '-dev' FROM generate_series(1, 200) n`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, forwarding_at) SELECT 'acme', 'sw' || n, 'sw' || n, $1, $1 FROM generate_series(1, 200) n`,
		`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) SELECT 'acme', 'sw' || n, v * 10, 'vlan-' || v FROM generate_series(1, 200) n, generate_series(1, 20) v`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical) SELECT 'acme', 'sw' || n, CASE WHEN p <= 10 THEN 'ap' || p ELSE 'desk' || p - 10 END, p, 6, true
			FROM generate_series(1, 200) n, generate_series(1, 50) p`,
		`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) SELECT 'acme', 'ap-' || n || '-' || p, 'WAP', 0.9, 'x', '[]', 1, $1 FROM generate_series(1, 200) n, generate_series(1, 10) p`,
		`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('0200' || lpad(to_hex(n * 100 + p), 8, '0'))::macaddr, 'ap-' || n || '-' || p FROM generate_series(1, 200) n, generate_series(1, 10) p
			UNION ALL SELECT 'acme', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, 'd' || n FROM generate_series(1, $2::integer) n`,
		`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, mac, capabilities, first_seen, last_seen, current)
			SELECT 'acme', 'sw' || n, 'ap' || p, 'lldp', 'ap-' || n || '-' || p, 'eth0', 'ap-' || n || '-' || p, ('0200' || lpad(to_hex(n * 100 + p), 8, '0'))::macaddr, '{bridge,wlan_access_point}', $1, $1, true FROM generate_series(1, 200) n, generate_series(1, 10) p`,
		`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			SELECT 'acme', ('0200' || lpad(to_hex(n * 100 + p), 8, '0'))::macaddr, 1, 'sw' || n, 'sw' || n || '-dev', 'ap' || p, $1::timestamptz - interval '9 days', $1, true FROM generate_series(1, 200) n, generate_series(1, 10) p
			UNION ALL SELECT 'acme', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, vlan, 'sw' || switch, 'sw' || switch || '-dev', port, $1::timestamptz - interval '5 hours', $1, n % 20 > 0
			FROM generate_series(1, $2::integer) n CROSS JOIN LATERAL (SELECT CASE WHEN n <= $3::integer THEN 990 ELSE 10 * (1 + n / 200 % 8) END, CASE WHEN n <= $3 THEN n % 40 * 5 + 1 ELSE n % 200 + 1 END,
				CASE WHEN n <= $4::integer THEN 'ap' || n / 200 % 10 + 1 ELSE 'desk' || n / 200 % 40 + 1 END) x (vlan, switch, port)`,
		`INSERT INTO signin_wifi (org_id, mac, server_id, name, since, last_at, number, ticks, nas) SELECT 'acme', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, 'east', CASE WHEN n / 200 % 8 < 5 THEN 'Fernwood' ELSE 'Lab' END,
			$1::timestamptz - interval '5 hours', $1::timestamptz - make_interval(secs => 700 + n % 6000), n, n, 'ap' FROM generate_series($3::integer + 1, $4::integer) n`,
		`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			SELECT 'acme', 'east', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, CASE WHEN k = 3 THEN 'computer' ELSE 'person' END, 'S-1-5-21-' || n || '-' || k, 'Staff', a.at::date, a.at, a.at, 1, n * 3 + k, n * 3 + k, 'EXAMPLE\sam', 'ap', '', 'Wi-Fi', 'PEAP', 'Windows'
			FROM generate_series($3::integer + 1, $4::integer) n, generate_series(1, 3) k, LATERAL (SELECT $1::timestamptz - make_interval(secs => 700 + n % 6000 + (k - 1) * 60)) a (at)`,
		// What earlier days have taught, here and at another site.
		`INSERT INTO wifi_seen (org_id, mac, site_id, vlan, name, server_id, first_at, last_at, at_access_point)
			SELECT 'acme', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, 's' || (n % 200 + e) % 5 + 1, 10 * (1 + n / 200 % 8), CASE WHEN n / 200 % 8 < 5 THEN 'Fernwood' ELSE 'Lab' END, 'east', $1::timestamptz - interval '20 days', $1::timestamptz - interval '1 day', true
			FROM generate_series($3::integer + 1, $4::integer) n, generate_series(0, 1) e`,
	} {
		f.exec(strings.NewReplacer("$1", "'"+now.Format(time.RFC3339)+"'::timestamptz", "$2", strconv.Itoa(devices), "$3", strconv.Itoa(guests), "$4", strconv.Itoa(wireless)).Replace(sql))
	}
	if _, err := base.Owner(t).Exec(ctx, `ANALYZE`); err != nil { // as autovacuum does
		t.Fatal(err)
	}
	var signIns, pairs int
	if err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM signin_days), (SELECT count(*) FROM wifi_seen)`).Scan(&signIns, &pairs); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d devices, %d sign-ins in two hours, %d places from before: made in %v", devices, signIns, pairs, time.Since(start).Round(time.Second))

	settings := f.as("acme-admin").settings()
	list := func(when string) {
		var took []time.Duration
		var places int
		for range 5 {
			start := time.Now()
			places = len(call(t, settings.ListWifiNames, &apiv1.ListWifiNamesRequest{}).GetPlaces())
			took = append(took, time.Since(start).Round(time.Millisecond))
		}
		t.Logf("ListWifiNames %s: %d places in %v", when, places, took)
	}
	slow.forget()
	list("before the first run")
	slow.explain(t, base.App)
	probes := others(t, base, guests, wireless)
	slow.forget()
	run := func(what string, at time.Time, among int) {
		t.Helper()
		var count wifi.Count
		report := probes.during(ctx, among, at, func() (err error) { count, err = wifi.Run(ctx, f.pool, "acme", at); return err })
		t.Logf("%s: %+v\n%s", what, count, report)
		slow.explain(t, base.App)
	}
	run("the very first run", now, devices)
	run("right after it", now, devices)
	list("after the first run")

	// Ten minutes later, 3,000 have signed in again, and one in ten of them to another Wi-Fi.
	now = now.Add(10 * time.Minute)
	f.exec(`UPDATE infrastructure_state SET forwarding_at = $1`, now)
	f.exec(`UPDATE signin_wifi SET last_at = $1::timestamptz - interval '1 minute', number = number + 1000000, ticks = ticks + 1000000, since = CASE WHEN number % 100 = 0 THEN $1::timestamptz - interval '1 minute' ELSE since END,
		told = CASE WHEN number % 100 = 0 THEN NULL ELSE told END, name = CASE WHEN number % 100 = 0 THEN 'Workshop' ELSE name END WHERE number % 10 = 0`, now)
	run("ten minutes later", now, devices)

	// A third of the guests sign in, and the VLAN of all of them has its first name.
	f.exec(`INSERT INTO signin_wifi (org_id, mac, server_id, name, since, last_at, number, ticks, nas) SELECT 'acme', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, 'east', 'Guests', $1, $1, n, n, 'ap' FROM generate_series(1, $2::integer) n`, now.Add(-9*time.Minute), guests/3)
	now = now.Add(2 * time.Minute)
	f.exec(`UPDATE infrastructure_state SET forwarding_at = $1`, now)
	run(fmt.Sprintf("the first name for a VLAN with %d devices", guests), now, guests)
	list("in the end")
	var told int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM devices WHERE version > 1 AND device_id IN (SELECT 'd' || n FROM generate_series(1, $1::integer) n)`, guests).Scan(&told); err != nil || told < guests*9/10 {
		t.Errorf("%d of %d guests are indexed again, %v", told, guests, err)
	}
}

// otherWork is what goes on at the same time, on connections of its own: ingest changes devices, and a sign-in server reports.
type otherWork struct {
	t      *testing.T
	pool   *pgxpool.Pool
	all    *pgxpool.Pool
	number int64
	// The devices from low to high have signed in.
	low, high int
}

type slowQuery struct {
	sql  string
	args []any
	took time.Duration
}

// slowQueries remembers what took longer than 200 ms and only read something, to have it explained.
type slowQueries struct {
	mu  sync.Mutex
	all map[string]slowQuery
}

type slowKey struct{}

func (s *slowQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, slowKey{}, slowQuery{d.SQL, d.Args, time.Duration(time.Now().UnixNano())})
}

func (s *slowQueries) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	q, ok := ctx.Value(slowKey{}).(slowQuery)
	if q.took = time.Duration(time.Now().UnixNano()) - q.took; !ok || q.took < 200*time.Millisecond || strings.Contains(q.sql, "INSERT") || strings.Contains(q.sql, "UPDATE") || strings.Contains(q.sql, "DELETE") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.took > s.all[q.sql].took {
		s.all[q.sql] = q
	}
}

func (s *slowQueries) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.all)
}

// explain logs the plans of the two slowest since the last time.
func (s *slowQueries) explain(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	s.mu.Lock()
	list := slices.SortedFunc(maps.Values(s.all), func(a, b slowQuery) int { return int(b.took - a.took) })
	s.mu.Unlock()
	s.forget()
	for _, q := range list[:min(2, len(list))] {
		rows, _ := pool.Query(t.Context(), `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) `+q.sql, q.args...)
		plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Logf("couldn't explain a query of %v: %v", q.took, err)
			continue
		}
		t.Logf("%v, the plan now:\n%s", q.took.Round(time.Millisecond), strings.Join(plan[:min(70, len(plan))], "\n"))
	}
}

func loadMAC(n int64) string {
	if n%3 == 0 {
		return fmt.Sprintf("02005e%06x", n)
	}
	return fmt.Sprintf("00005e%06x", n)
}

func others(t *testing.T, base *dbtest.DB, low, high int) *otherWork {
	t.Helper()
	// Only this one sees what others are doing.
	all, err := pgxpool.New(t.Context(), base.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(all.Close)
	cfg := base.App.Config().Copy()
	cfg.ConnConfig.RuntimeParams["application_name"], cfg.MaxConns = "others", 8
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &otherWork{t: t, pool: pool, all: all, number: 50_000_000, low: low, high: high}
}

// during runs something, and reports how long it took, its longest transaction, where its time went, and how long the others waited. They
// change the first so many devices, and it goes on for a second at least, to have something to compare with.
func (o *otherWork) during(ctx context.Context, among int, now time.Time, fn func() error) string {
	o.t.Helper()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var mu sync.Mutex
	var wait sync.WaitGroup
	var longest time.Duration
	busy, waited := map[string]time.Duration{}, map[string][]time.Duration{}
	const step = 10 * time.Millisecond
	fail := func(what string, err error) {
		if ctx.Err() == nil {
			o.t.Errorf("%s: %v", what, err)
		}
	}
	timed := func(what string, pause time.Duration, do func(n int) error) {
		wait.Go(func() {
			for n := 0; ctx.Err() == nil; n++ {
				start := time.Now()
				if err := do(n); err != nil {
					fail(what, err)
					return
				}
				mu.Lock()
				waited[what] = append(waited[what], time.Since(start))
				mu.Unlock()
				time.Sleep(pause)
			}
		})
	}
	wait.Go(func() {
		for ctx.Err() == nil {
			rows, _ := o.all.Query(ctx, `SELECT coalesce(extract(epoch FROM clock_timestamp() - xact_start), 0)::float8, state = 'active', left(regexp_replace(query, '\s+', ' ', 'g'), 90) FROM pg_stat_activity
				WHERE datname = current_database() AND application_name <> 'others' AND pid <> pg_backend_pid() AND xact_start IS NOT NULL`)
			var secs float64
			var active bool
			var query string
			if _, err := pgx.ForEachRow(rows, []any{&secs, &active, &query}, func() error {
				mu.Lock()
				defer mu.Unlock()
				longest = max(longest, time.Duration(secs*float64(time.Second)))
				if active {
					busy[query] += step
				}
				return nil
			}); err != nil {
				fail("looking on", err)
				return
			}
			time.Sleep(step)
		}
	})
	for w := range 3 {
		timed("a device", 5*time.Millisecond, func(n int) error {
			_, err := o.pool.Exec(ctx, `UPDATE devices SET last_seen = last_seen + interval '1 microsecond' WHERE org_id = 'acme' AND device_id = $1`, fmt.Sprintf("d%d", (n*7919+w*104729)%among+1))
			return err
		})
	}
	timed("a post of 20 sign-ins", 300*time.Millisecond, func(int) error {
		p := nps.Post{Oldest: now.Add(-time.Hour)}
		for range 20 {
			o.number++
			raw, err := json.Marshal(nps.Record{Event: 6272, Number: o.number, At: now.Add(-3 * time.Hour), MAC: loadMAC(int64(o.low) + o.number*7919%int64(o.high-o.low) + 1), Port: "Wi-Fi", CalledStationID: "02-00-5E-00-53-10:Fernwood", Account: `EXAMPLE\sam`, SID: "S-1-5-21-1-2-3-4"})
			if err != nil {
				return err
			}
			p.Records = append(p.Records, raw)
		}
		_, err := nps.NewImporter(o.pool).Import(ctx, "east", p, time.Now().UTC())
		return err
	})
	start := time.Now()
	if err := fn(); err != nil {
		o.t.Fatal(err)
	}
	took := time.Since(start)
	time.Sleep(max(0, time.Second-took))
	stop()
	wait.Wait()
	var out strings.Builder
	fmt.Fprintf(&out, "  took %v, its longest transaction %v\n", took.Round(time.Millisecond), longest.Round(time.Millisecond))
	for _, what := range slices.Sorted(maps.Keys(waited)) {
		all := waited[what]
		slices.Sort(all)
		fmt.Fprintf(&out, "  %s: %d times, half within %v, 99 of 100 within %v, at most %v\n", what, len(all), all[len(all)/2].Round(time.Millisecond/10), all[len(all)*99/100].Round(time.Millisecond/10), all[len(all)-1].Round(time.Millisecond))
	}
	top := slices.SortedFunc(maps.Keys(busy), func(a, b string) int { return int(busy[b] - busy[a]) })
	for _, q := range top[:min(6, len(top))] {
		fmt.Fprintf(&out, "  about %v in: %s\n", busy[q], q)
	}
	return out.String()
}
