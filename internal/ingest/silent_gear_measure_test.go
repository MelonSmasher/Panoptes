//go:build integration

package ingest

import (
	"os"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// TestMeasureSilentGear times the timer's work for 5,000 devices when their switches' eye goes offline.
// Run alone on a dedicated Postgres with PANOPTES_MEASURE_SILENCE=1. Setup and checks are outside the timings.
func TestMeasureSilentGear(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE_SILENCE") != "1" {
		t.Skip("needs a dedicated soak database")
	}
	t.Run("140 switches", func(t *testing.T) { measureSilentGear(t, 140) })
	t.Run("all switches", func(t *testing.T) { measureSilentGear(t, 5000) })
}

func measureSilentGear(t *testing.T, switches int) {
	ctx := t.Context()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	read := time.Now().UTC().Truncate(24 * time.Hour).Add(-10 * 24 * time.Hour)
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'dev-' || n, 1, CASE WHEN n <= $2 THEN 'infrastructure' ELSE 'mac' END, 'active', $1, false, $1, $1, $1
		FROM generate_series(1,5000) n`, read, switches)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		SELECT 'acme', 'sw-' || n, 'Switch ' || n, '198.18.0.0'::inet + n, 'hq', 'lan', 'east', 'dev-' || n FROM generate_series(1,$1::int) n`, switches)
	w.exec(t, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at)
		SELECT org_id, infrastructure_device_id, $1, $1 FROM infrastructure_devices`, read)
	w.exec(t, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac)
		SELECT 'acme', 'sw-' || n, 'port-' || p, p, 6, true, ('0200' || lpad(to_hex(256*n+p),8,'0'))::macaddr
		FROM generate_series(1,$1::int) n CROSS JOIN generate_series(1,24) p`, switches)
	w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs)
		SELECT org_id, infrastructure_device_id, $1, $1, array_agg(mac) FROM infrastructure_interfaces GROUP BY 1,2`, read)
	w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, last_confirmed_alive, source_interval)
		SELECT 'acme', 'b-' || n, 'lan', '198.18.0.0'::inet + n, ('0200' || lpad(to_hex(256*n+1),8,'0'))::macaddr, 'dev-' || n, 1, $1, $1, $1, $1, '15 minutes'
		FROM generate_series(1,5000) n`, read)
	// Each sees the next switch on its last port. The forwarding table also has a distinct host on each access port.
	w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, first_seen, last_seen, current)
		SELECT 'acme', 'sw-' || n, 'port-24', 'lldp', i.infrastructure_device_id, 'port-1', i.mac, $1, $1, true
		FROM generate_series(1,$2::int) n JOIN infrastructure_interfaces i ON i.infrastructure_device_id = 'sw-' || (1+n%$2) WHERE i.if_index = 1`, read, switches)
	w.exec(t, `INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at, last_at)
		SELECT org_id, infrastructure_device_id, ('04' || substr(mac::text,3))::macaddr, 1, name, $1::timestamptz, $1 FROM infrastructure_interfaces WHERE if_index < 24
		UNION ALL SELECT org_id, infrastructure_device_id, mac, 1, port, first_seen, last_seen FROM infrastructure_neighbors`, read)
	// In the 140-switch case each forwarding table has all 5,000 addresses behind its uplink.
	// Open runs need the latest forwarding poll, even if no new entry was written for a long time.
	if switches == 140 {
		w.exec(t, `INSERT INTO forwarding_polls (org_id, infrastructure_device_id, polled_at, received_at)
			SELECT org_id, infrastructure_device_id, $1, $1 FROM infrastructure_devices`, read)
		w.exec(t, `INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at)
			SELECT d.org_id, d.infrastructure_device_id, b.mac, 2, 'uplink', $1 FROM infrastructure_devices d JOIN bindings b USING (org_id)`, read.Add(-24*time.Hour))
	}
	// Another eye sees every tenth switch after the reader is off.
	seen := read.Add(40 * time.Minute)
	owner := d.Owner(t)
	if _, err := owner.Exec(ctx, `ANALYZE infrastructure_devices, infrastructure_interfaces, infrastructure_state, infrastructure_hardware, bindings, infrastructure_neighbors, forwarding_runs, forwarding_polls`); err != nil {
		t.Fatal(err)
	}
	measure := func(what string, at time.Time, want, fresh int) {
		t.Helper()
		start := time.Now()
		if err := i.noticeSilentGear(ctx, "acme", at); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		var contacts, newer, days int
		if err := w.seen.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE confirmed_at = $1),
			(SELECT count(*) FROM infrastructure_silent_days) FROM infrastructure_contact`, seen).Scan(&contacts, &newer, &days); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s took %v for %d switches, %d confirmations (%d newer), %d days", what, elapsed, switches, contacts, newer, days)
		if contacts != want || newer != fresh || days != 0 {
			t.Fatalf("want %d confirmations (%d newer) and no days", want, fresh)
		}
	}
	measure("recently read", read.Add(time.Minute), 0, 0)
	w.exec(t, `INSERT INTO infrastructure_silent_days (org_id, infrastructure_device_id, day, at, reason)
		SELECT org_id, infrastructure_device_id, ($1::timestamptz AT TIME ZONE 'UTC')::date - n, $1::timestamptz - n * interval '1 day', 'sweep'
		FROM infrastructure_devices CROSS JOIN generate_series(1,7) n`, read)
	w.exec(t, `INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at)
		SELECT b.org_id, b.mac, b.address_space_id, b.ip, $1, $1 FROM bindings b JOIN infrastructure_devices d USING (org_id, device_id)
		WHERE right(b.binding_id, 1) = '0'`, seen)
	if _, err := owner.Exec(ctx, `ANALYZE interface_sightings, infrastructure_silent_days`); err != nil {
		t.Fatal(err)
	}
	measure("first check with the eye off", read.Add(time.Hour), switches, switches/10)
	for tick := 1; tick <= 3; tick++ {
		measure("eye still off", read.Add(time.Hour+time.Duration(tick)*quietEvery), switches, switches/10)
	}
	if switches == 140 {
		measureFullHistory(t, w, i, read.Add(9*24*time.Hour))
	}
}

// Every switch already has eight days with evidence. Replay a sweep over all
// 71,680 retained attempts, then the first attempt of the following day.
func measureFullHistory(t *testing.T, w *world, i *Ingest, next time.Time) {
	w.exec(t, `UPDATE ranges SET cidr = '198.18.0.0/24', anchor = '198.18.0.250' WHERE range_id = 'annex'`)
	w.exec(t, `UPDATE infrastructure_contact SET
		timeouts = ARRAY(SELECT $1::timestamptz - n * interval '22 minutes 30 seconds' FROM generate_series(1,512) n),
		unanswered_at = $1::timestamptz - interval '22 minutes 30 seconds', tried_at = $1::timestamptz - interval '22 minutes 30 seconds',
		reached = tstzmultirange(tstzrange($1::timestamptz - interval '8 days', $1))`, next)
	w.exec(t, `INSERT INTO infrastructure_silent_days (org_id,infrastructure_device_id,day,at,reason)
		SELECT org_id,infrastructure_device_id,($1::timestamptz AT TIME ZONE 'UTC')::date - n, $1::timestamptz - n*interval '1 day','sweep'
		FROM infrastructure_devices CROSS JOIN generate_series(1,8) n`, next)
	w.exec(t, `INSERT INTO engine_answers (org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at)
		SELECT 'acme','lan','198.18.0.0'::inet + n,'east',convert_to('engine-'||n,'UTF8'),1,$1,$1,$1 FROM generate_series(1,5000) n`, next)
	w.exec(t, `UPDATE infrastructure_hardware SET engine_id=convert_to(infrastructure_device_id,'UTF8')`)
	look := w.answers(next, "198.18.0.200", "198.18.0.201")
	look.GetSnapshot().Header.Target = rangeTarget("annex", "198.18.0.0/24")
	look.GetSnapshot().Header.IpSweepRun.PathCheck.AnchorIp = addr("198.18.0.250")
	start := time.Now()
	if got := w.deliver(t, i, look)[0].refused; got != nil {
		t.Fatal(got)
	}
	t.Logf("sweep with full histories took %v", time.Since(start))
	g := &gear{world: w, t: t, i: i, now: next}
	g.start = next
	try := g.fails("sw-1", "east", 1, noAnswer)
	start = time.Now()
	g.take(1, try)
	t.Logf("first try on the next day with a full history took %v", time.Since(start))
	w.want(t, "one more day", `SELECT count(*) AS a FROM infrastructure_silent_days`, "1121")
}
