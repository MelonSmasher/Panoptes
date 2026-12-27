//go:build integration

package ingest

import (
	"os"
	"testing"
	"time"
)

// How long the step takes with as much as may wait, and with many devices that only sign-ins show. It runs every two minutes. All of them have
// just come, so Postgres has no statistics yet. The trains leave it out: PANOPTES_MEASURE=1 go test -tags integration -run TestIntegrationHowLongSignInsTake ./internal/ingest
func TestIntegrationHowLongSignInsTake(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("PANOPTES_MEASURE isn't set")
	}
	s := newSignIns(t)
	s.clock.set(s.at(0))
	// Each has an account of its own, and three quarters of them could be devices, but the server has no room left today.
	s.exec(t, `INSERT INTO signin_waiting (org_id, server_id, mac, expires, number, ticks, record)
		SELECT 'acme', 'nps', x.mac::macaddr, $1::timestamptz + interval '1 day', n, n, jsonb_build_object('Event', 6272, 'Number', n, 'At', $1::timestamptz - interval '5 minutes', 'MAC', x.mac, 'Port', 'Wi-Fi',
			'SID', 'S-1-5-21-1-2-3-' || n, 'Account', 'EXAMPLE\user' || n, 'NAS', 'ap-lobby', 'NASAddress', $2::text, 'CalledStationID', '02-00-5E-00-53-10:Staff', 'Provider', 'Windows', 'Policy', 'Staff')
		FROM generate_series(1, 20000) n, LATERAL (SELECT CASE WHEN n % 4 = 0 THEN '0a' ELSE '00' END || ':00:5e:02:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0') AS mac) x`, s.clock.now(), apAddress)
	s.exec(t, `INSERT INTO signin_newcomers (org_id, day, mac, server_id, identity_key)
		SELECT 'acme', ($1::timestamptz AT TIME ZONE 'UTC')::date, ('00:00:5e:03:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0'))::macaddr, 'nps', 'S-1-5-21-9-9-9-' || n FROM generate_series(1, $2::int) n`, s.clock.now(), newForServer)
	// Devices that nobody has seen. A tenth of them has signed in again since.
	s.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'only-' || n, 1, 'mac', 'active', $1::timestamptz - interval '20 hours', false, 'hq', $1::timestamptz - interval '20 hours', $1::timestamptz - interval '20 hours', $1::timestamptz - interval '20 hours', $1::timestamptz - interval '20 hours'
		FROM generate_series(1, 5000) n`, s.clock.now())
	s.exec(t, `INSERT INTO device_macs (org_id, mac, device_id, vendor, presence)
		SELECT 'acme', x.mac::macaddr, 'only-' || n, '', jsonb_build_array(jsonb_build_object('space', 'lan', 'first_seen', x.at, 'last_seen', x.at, 'sources', jsonb_build_array(jsonb_build_object('method', 'sign_in', 'reporter', 'nps', 'first', x.at, 'last', x.at))))
		FROM generate_series(1, 5000) n, LATERAL (SELECT '00:00:5e:04:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0') AS mac, $1::timestamptz - interval '20 hours' AS at) x`, s.clock.now())
	s.exec(t, `INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		SELECT 'acme', 'nps', m.mac, 'person', 'S-1-5-21-1-2-3-4', 'Staff', x.at::date, x.at, x.at, 1, x.n, x.n, 'EXAMPLE\sam', 'ap-lobby', $2, 'Wi-Fi', 'PEAP', 'Windows'
		FROM device_macs m, LATERAL (SELECT substr(m.device_id, 6)::int AS n) y, LATERAL (SELECT y.n, CASE WHEN y.n % 10 = 0 THEN $1::timestamptz - interval '10 minutes' ELSE $1::timestamptz - interval '20 hours' END AS at) x
		WHERE m.device_id LIKE 'only-%'`, s.clock.now(), apAddress)
	took := func(what string, most time.Duration, work func() error) {
		t.Helper()
		began := time.Now()
		if err := work(); err != nil {
			t.Fatal(err)
		}
		d := time.Since(began).Round(time.Millisecond)
		t.Logf("%s: %s", what, d)
		if d > most {
			t.Errorf("%s took %s", what, d)
		}
	}
	step := func() error { return s.i.takeSignIns(t.Context(), "acme", s.clock.now()) }
	took("the step, with 500 devices that have signed in again", 2*time.Second, step)
	took("the step, with nothing new", 2*time.Second, step)
	s.exec(t, `DELETE FROM signin_newcomers`)
	took("the step, with 15,000 new devices", 40*time.Second, step)
	took("noticing who is quiet", 2*time.Second, func() error { return s.i.noticeQuiet(t.Context(), "acme", s.clock.now()) })
	if s.log.Len() > 0 {
		t.Errorf("not all of them were worked in together: %s", s.log)
	}
	s.want(t, "new devices", `SELECT count(*)::text AS a FROM signin_newcomers`, "15000")
}
