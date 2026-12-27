//go:build integration

package ingest

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// around is what's known about a network, without who that is.
const around = `SELECT eye_id AS a, jsonb_array_length(gateways) AS b, jsonb_array_length(members) AS c, own_sweeps AS d, other_sweeps AS e, silent_sweeps AS f, early_sweeps AS g FROM eye_networks ORDER BY range_id`

func pairs(from, n int) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("%s 192.0.2.%d", someMAC(from+i), 1+i))
	}
	return out
}

// keyed gives the eyes keys, and has the first one's host name a gateway, as of now and at any time before.
func (w *world) keyed(t *testing.T, eyes ...string) {
	t.Helper()
	for n, eye := range eyes {
		c := string(rune('A' + n))
		w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', $1, 'U' || repeat($2, 55), 'X' || repeat($2, 55), now() - interval '90 days')`, eye, c)
	}
}

// An eye sweeps its network for two days, and is somewhere else after that, while another one goes on at home in the same network. Only its own
// answers say where it is, so it learns nobody from there.
func TestIntegrationWhoIsAroundAnEye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -5)
	hour := func(h int) time.Time { return w.at(60 * float64(h)) }
	w.keyed(t, "east", "west")
	w.exec(t, `INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'vlan30', '192.0.2.1', $1::text::macaddr, now())`, someMAC(0))
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office-west', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'vlan30')`)
	says := func(at time.Time) {
		w.exec(t, `UPDATE eye_gateways SET said_at = $1 WHERE ip = '192.0.2.1'`, at)
	}
	atHome := append(pairs(0, 8), "02:00:5e:00:53:01 192.0.2.60", "52:54:00:00:53:01 192.0.2.61")
	for h := range 48 {
		says(hour(h))
		w.deliver(t, i, w.sweep(hour(h), atHome...))
	}
	w.want(t, "after two days at home", around, "east 1 8 47 0 0 1")
	for h := 48; h < 72; h++ {
		west := from("west", w.sweep(hour(h), atHome...))
		west.GetSnapshot().GetHeader().Target = rangeTarget("office-west", "192.0.2.0/24")
		elsewhere := pairs(500, 9)
		if h%6 == 0 {
			elsewhere = nil
		}
		says(hour(h))
		w.deliver(t, i, w.sweep(hour(h).Add(time.Minute), elsewhere...), west)
	}
	w.want(t, "after a day elsewhere", around, "east 1 8 47 20 4 1", "west 0 0 0 0 0 24")
	says(hour(72))
	w.deliver(t, i, w.sweep(hour(72), atHome...))
	says(hour(50))
	w.deliver(t, i, w.sweep(hour(50), atHome...))
	w.want(t, "home again, and a late one", around, "east 1 8 48 20 4 1", "west 0 0 0 0 0 24")
	w.want(t, "how many members answered", `SELECT with_gateway[9] AS a, without_gateway[1] AS b FROM eye_networks WHERE eye_id = 'east'`, "24 24")

	// A row that nobody can read is begun anew, and the sweep is taken in all the same.
	w.exec(t, `UPDATE eye_networks SET known = '[{"mac": 5}]' WHERE eye_id = 'east'`)
	says(hour(73))
	w.deliver(t, i, w.sweep(hour(73), atHome...))
	w.want(t, "after one that can't be read", around, "east 1 0 0 0 0 1", "west 0 0 0 0 0 24")

	// The old prefix cannot vouch for the new network.
	w.exec(t, `UPDATE eye_networks SET own_sweeps = 7, told = 'old', cidr = '198.51.100.0/24' WHERE eye_id = 'east'`)
	says(hour(74))
	w.deliver(t, i, w.sweep(hour(74), atHome...))
	w.want(t, "with other addresses", around, "east 1 0 0 0 0 1", "west 0 0 0 0 0 24")

	// Three sweeps have waited at the eye, which is somewhere else by now, and its host names a gateway from there. Somebody at home has that address.
	w.exec(t, `INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'vlan30', '192.0.2.3', '00:00:5e:00:53:99', $1)`, hour(90))
	for h := 75; h < 78; h++ {
		says(hour(h))
		w.deliver(t, i, w.sweep(hour(h), atHome...))
	}
	w.want(t, "sweeps that have waited", around, "east 1 0 3 0 0 1", "west 0 0 0 0 0 24")
	w.exec(t, `DELETE FROM eye_gateways WHERE ip = '192.0.2.3'`)

	w.want(t, "stale proof was cleared", `SELECT count(*) FROM eye_networks WHERE eye_id = 'east' AND told <> ''`, "0")
	w.exec(t, `INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', 'east', 'office', 'vlan30', 'another', now(), 0)`)
	w.exec(t, `DELETE FROM eye_networks WHERE eye_id = 'east'`)
	w.deliver(t, i, w.sweep(hour(77).Add(time.Minute), atHome...))
	w.want(t, "no learning on a foreign network", around, "west 0 0 0 0 0 24")
	w.exec(t, `DELETE FROM eye_network_reports WHERE eye_id = 'east'`)

	// What an eye that was shut out has still sent isn't learned from, also if it has new keys since.
	w.exec(t, `DELETE FROM eye_networks WHERE eye_id = 'east'`)
	w.exec(t, `UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'east'`)
	says(hour(78))
	w.deliver(t, i, w.sweep(hour(78), pairs(500, 9)...))
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('Z', 55), 'X' || repeat('Z', 55), now() + interval '1 hour')`)
	says(hour(79))
	w.deliver(t, i, w.sweep(hour(79), pairs(500, 9)...))
	w.want(t, "a shut-out eye", around, "west 0 0 0 0 0 24")
	w.exec(t, `UPDATE eye_keys SET revoked_at = now() WHERE nkey LIKE 'UZ%'`)
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('Y', 55), 'X' || repeat('Y', 55), now() - interval '30 days')`)
	says(hour(80))
	w.deliver(t, i, w.sweep(hour(80), atHome...))
	w.want(t, "with its new keys", around, "east 1 0 0 0 0 1", "west 0 0 0 0 0 24")

	w.exec(t, `DELETE FROM ranges WHERE range_id = 'office-west'`)
	w.want(t, "the range is gone", `SELECT eye_id AS a FROM eye_networks`, "east")
}

// What it costs, for each sweep.
func TestIntegrationWhatLearningCosts(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("it takes a while, and only measures")
	}
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	w := newWorldOn(t, d)
	w.keyed(t, "east")
	begin := time.Now().UTC().AddDate(0, 0, -20).Truncate(time.Hour)
	for _, size := range []struct{ ranges, hosts, times int }{{1, 1000, 100}, {150, 100, 3}} {
		var runs []*run
		for n := range size.ranges {
			id, cidr := fmt.Sprintf("cost-%d-%d", size.hosts, n), fmt.Sprintf("10.1.%d.0/24", n)
			if size.hosts > 254 {
				cidr = "10.2.0.0/22"
			}
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', 'east', 'attached', $2::text::cidr, 'vlan30')`,
				id, cidr)
			second := byte(1)
			if size.hosts > 254 {
				second = 2
			}
			var rows []*envelopev1.ArpSweepRow
			for h := range size.hosts {
				sum := sha256.Sum256(fmt.Appendf(nil, "%s %d", id, h))
				m := identity.MAC{0x00, 0x1b, 0x21, sum[0], sum[1], sum[2]} // they don't compress well, as real ones
				rows = append(rows, &envelopev1.ArpSweepRow{Ip: []byte{10, second, byte(n + h/256), byte(h)}, Mac: m[:]})
			}
			w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
				SELECT 'acme', $1 || '-' || n, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, $2) n`, id, size.hosts)
			var macs []string
			for _, a := range rows {
				macs = append(macs, macOf(a.GetMac()).String())
			}
			w.exec(t, `INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', m::macaddr, $1 || '-' || n FROM unnest($2::text[]) WITH ORDINALITY u (m, n) ON CONFLICT DO NOTHING`, id, macs)
			w.exec(t, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
				SELECT 'acme', $1 || '-' || n, CASE n % 4 WHEN 0 THEN 'printer' WHEN 1 THEN 'switch' ELSE 'general purpose' END, 1, 'x', '[]', 1, now() FROM generate_series(1, $2) n`, id, size.hosts)
			runs = append(runs, &run{
				origin: origin{org: "acme", eye: "east"}, rng: rangeRow{ID: id, Space: "lan", Interface: "vlan30", Prefix: netip.MustParsePrefix(cidr)},
				header: &envelopev1.SnapshotHeader{Method: envelopev1.Method_METHOD_ARP_SWEEP, Complete: true},
				rows:   &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{Rows: rows}}},
			})
		}
		if size.hosts < 254 { // the first ones are measured without statistics
			if _, err := d.Owner(t).Exec(t.Context(), `ANALYZE devices, device_macs, device_types`); err != nil {
				t.Fatal(err)
			}
		}
		var took []time.Duration
		var asking time.Duration
		var wal int64
		for k := range size.times {
			for _, r := range runs {
				r.received = time.Now()
				r.started = begin.Add(time.Duration(k) * 30 * time.Minute)
				if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
					var from, to int64
					const lsn = `SELECT (pg_current_wal_insert_lsn() - '0/0')::bigint`
					if err := tx.QueryRow(t.Context(), lsn).Scan(&from); err != nil {
						return err
					}
					none := func(identity.MAC) bool { return false }
					began := time.Now()
					if around, err := sweepAround(t.Context(), tx, r, none); err != nil {
						return err
					} else if k%12 == 0 {
						began = time.Now()
						if err := addKinds(t.Context(), tx, r, &around, true); err != nil {
							return err
						}
					}
					asking += time.Since(began)
					began = time.Now()
					if err := learnWhoIsAround(t.Context(), tx, slog.New(slog.DiscardHandler), r, none); err != nil {
						return err
					}
					took = append(took, time.Since(began))
					err := tx.QueryRow(t.Context(), lsn).Scan(&to)
					wal += to - from
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
		slices.Sort(took)
		var sum, worst time.Duration
		for _, one := range took {
			sum += one
			worst = max(worst, one)
		}
		var row int64
		if err := w.pool.QueryRow(t.Context(), `SELECT max(pg_column_size(n.*)) FROM eye_networks n WHERE range_id LIKE $1`, fmt.Sprintf("cost-%d-%%", size.hosts)).Scan(&row); err != nil {
			t.Fatal(err)
		}
		t.Logf("%d ranges with %d hosts: %v for each sweep, of which %v is asking for types, half of them within %v, %v at most, %d bytes of WAL for each, a row has %d bytes", size.ranges, size.hosts, sum/time.Duration(len(took)), asking/time.Duration(len(took)), took[len(took)/2], worst, wal/int64(len(took)), row)
	}
}
