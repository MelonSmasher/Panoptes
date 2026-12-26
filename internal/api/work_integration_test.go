//go:build integration

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// planNode is a step of a query, as Postgres explains it.
type planNode struct {
	Rows          float64    `json:"Actual Rows"`
	Loops         float64    `json:"Actual Loops"`
	Filtered      float64    `json:"Rows Removed by Filter"`
	NotJoined     float64    `json:"Rows Removed by Join Filter"`
	NotInTheIndex float64    `json:"Rows Removed by Index Recheck"`
	Plans         []planNode `json:"Plans"`
}

func (n planNode) work() float64 {
	sum := (n.Rows + n.Filtered + n.NotJoined + n.NotInTheIndex) * n.Loops
	for _, p := range n.Plans {
		sum += p.work()
	}
	return sum
}

// work returns how many rows Postgres takes into its hands for a query, in all of its steps together. A
// query that compares everything with everything stands out by that on any machine, and long before it
// takes long.
func work(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var raw []byte
	if err := pool.QueryRow(t.Context(), `EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) `+sql, args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan planNode }
	if err := json.Unmarshal(raw, &plans); err != nil {
		t.Fatal(err)
	}
	return int(plans[0].Plan.work())
}

// analyze gives Postgres its statistics, which it would otherwise get at some point or not.
func analyze(t *testing.T, d *dbtest.DB) {
	t.Helper()
	if _, err := d.Owner(t).Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
}

// leaveAlone keeps autovacuum away from all tables. If it comes by while a lot of rows are being inserted, it doesn't see them
// yet, and Postgres takes a full table for an empty one from then on. With such statistics it goes through all ports for
// each port, and that's neither what a test with statistics is about nor one without them.
func leaveAlone(t *testing.T, d *dbtest.DB) {
	t.Helper()
	if _, err := d.Owner(t).Exec(t.Context(), `DO $do$ DECLARE t regclass; BEGIN
		FOR t IN SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' LOOP
			EXECUTE format('ALTER TABLE %s SET (autovacuum_enabled = false)', t);
		END LOOP;
	END $do$`); err != nil {
		t.Fatal(err)
	}
}

// A device can have had many MAC addresses, and many places with each.
func TestIntegrationManyPlacesOfADevice(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	f.device("acme", "d", "active")
	f.device("acme", "sw-device", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'sw', 'Core', '192.0.2.250', 'hq', 'lan', 'sw-device')`)
	const macs, places = 400, 2000
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('02:00:00:00:' || to_hex(i / 256) || ':' || to_hex(i % 256))::macaddr, 'd' FROM generate_series(0, $1::integer - 1) i`, macs)
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT 'acme', ('02:00:00:00:' || to_hex(i % $1 / 256) || ':' || to_hex(i % $1 % 256))::macaddr, 1, 'sw', 'sw-device', '0/' || i, $3::timestamptz - make_interval(mins => i), $3, $3, 'moved' FROM generate_series(0, $2::integer - 1) i`, macs, places, noon)
	analyze(t, d)
	if n := work(t, f.pool, locationsSQL, "acme", "d", maxLocations); n > 20*(macs+places) {
		t.Errorf("Postgres looks at %d rows for %d places with %d MAC addresses", n, places, macs)
	}
}

// Events of a site are found without going through those of all others.
func TestIntegrationManyEventsElsewhere(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	const devices, events = 100, 5000
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', $2, false, CASE i WHEN 0 THEN 'annex' ELSE 'hq' END, $2, $2, $2 FROM generate_series(0, $1::integer - 1) i`, devices, noon)
	f.exec(`INSERT INTO events (org_id, event_id, type, device_id, occurred_at, baseline, event)
		SELECT 'acme', 'e' || i, CASE i % 2 WHEN 0 THEN 'device.new' ELSE 'device.stale' END, 'd' || 1 + i % ($1::integer - 1), $3::timestamptz - make_interval(mins => i), false, '' FROM generate_series(1, $2::integer) i`, devices, events, noon)
	analyze(t, d)
	from, until := noon.AddDate(0, 0, -1), noon
	for what, c := range map[string]struct {
		wanted eventsWanted
		counts bool
		most   int
	}{
		"a site without any":                    {eventsWanted{sites: []string{"annex"}, few: true}, false, 20 * devices},
		"a type at a site without any":          {eventsWanted{sites: []string{"annex"}, few: true, types: []string{"device.new"}}, false, 20 * devices},
		"a type that there isn't, at a site":    {eventsWanted{sites: []string{"hq"}, rare: true, types: []string{"eye.offline"}}, false, 20 * devices},
		"a large site":                          {eventsWanted{sites: []string{"hq"}}, false, 40 * devices},
		"a large site, if there are none of it": {eventsWanted{sites: []string{"annex"}}, false, 5 * events},
		"counting a large site's":               {eventsWanted{sites: []string{"hq"}, from: &from, until: &until}, true, 5 * events},
		"counting everything of a day":          {eventsWanted{from: &from, until: &until}, true, 5 * 24 * 60},
	} {
		c.wanted.orgID = "acme"
		sql, args := c.wanted.list(maxEvents + 1)
		if c.counts {
			sql, args = c.wanted.counts(3600)
		}
		if n := work(t, f.pool, sql, args...); n > c.most {
			t.Errorf("%s: Postgres looks at %d rows, want at most %d", what, n, c.most)
		}
	}
}

// Who the neighbors of an eye are is found without going through all ports for each of them.
func TestIntegrationManyNeighborsOfAnEye(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	const switches, ports, coresPorts, neighbors = 300, 50, 500, 200
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		SELECT 'acme', 'sw' || i, 'sw-' || i, ('10.1.' || i / 200 || '.' || 1 + i % 200)::inet, 'hq', 'lan', 'east' FROM generate_series(0, $1::integer) i`, switches)
	// The last one is a core with one address on all of its interfaces.
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac)
		SELECT 'acme', 'sw' || i, '1:' || p, 1000 + p, 6, true, ('02005e' || lpad(to_hex(i * 1000 + CASE WHEN i < $1 THEN p ELSE 0 END), 6, '0'))::macaddr
		FROM generate_series(0, $1::integer) i, generate_series(1, $3::integer) p WHERE i = $1 OR p <= $2`, switches, ports, coresPorts)
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
		SELECT 'acme', 'east', 'eth0', 'lldp', 'n' || i, '1', ('02005e' || lpad(to_hex(($1::integer - i) * 1000 + CASE i WHEN 0 THEN 0 ELSE 1 END), 6, '0'))::macaddr, 'sw-' || $1::integer - i, '{bridge}', '{}', $3, $3
		FROM generate_series(0, $2::integer - 1) i`, switches, neighbors, noon)
	analyze(t, d)
	sql := `SELECT ` + listedAndNamed + ` IS NOT NULL FROM eye_neighbors n WHERE n.org_id = $1`
	if n := work(t, f.pool, sql, "acme"); n > 5*coresPorts+20*neighbors {
		t.Errorf("Postgres looks at %d rows for %d neighbors, and there are %d ports", n, neighbors, switches*ports+coresPorts)
	}
	var known int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM (`+sql+`) x (known) WHERE known`, "acme").Scan(&known); err != nil || known != neighbors {
		t.Errorf("%d of the %d are known, %v", known, neighbors, err)
	}
	rows, _ := f.pool.Query(t.Context(), `EXPLAIN (COSTS OFF) `+sql, "acme")
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if how := strings.Join(plan, "\n"); !strings.Contains(how, " infrastructure_interfaces_mac ") {
		t.Errorf("it doesn't go by the index of MAC addresses:\n%s", how)
	} else {
		t.Logf("the plan:\n%s", how)
	}
}
