//go:build integration

package ingest

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Where only routers know thousands of hosts, a round loads those that can be over, and no others: whoever has given a sign lately, or
// is listed by a router that can't say whom it reaches, would be loaded every two minutes for nothing. What's left out would stay by the
// rules, too.
func TestIntegrationOnlyWhoCanEndIsLoaded(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	// The round time seeds the ordering. Keep it fixed so the sequence is reproducible.
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	ago := func(hours float64) time.Time { return now.Add(-time.Duration(hours * float64(time.Hour))) }
	for n, tt := range []struct {
		id         string
		out        bool    // whether it's out of service
		from, last float64 // since when it has told, if it does, and when it was read last
	}{{"tells", false, 90, 0}, {"silent", false, 0, 0}, {"gone", true, 0, 30}, {"unread", false, 90, 5}, {"new", false, 3, 0}, {"standby", false, 90, 0}} {
		id := tt.id
		w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at) VALUES ('acme', $1, $1, inet '203.0.113.10' + $3::bigint, 'hq', 'lan', CASE WHEN $2 THEN now() END)`, id, tt.out, n)
		w.exec(t, `INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ('acme', $1, $2)`, id, ago(tt.last))
		if tt.from > 0 {
			w.exec(t, `INSERT INTO router_states (org_id, infrastructure_device_id, told_from, told_until, reached_at, shown) VALUES ('acme', $1, $2, $3, $3, true)`, id, ago(tt.from), ago(tt.last))
		}
	}
	type host struct {
		routers string // which routers list it, separated by spaces, and with a minus if that has ended an hour ago
		reached float64
		port    float64 // when a switch had it on a port
		opened  float64 // when it was first there, if that's not long ago
		want    bool
	}
	hosts := map[string]host{
		"10": {routers: "tells", want: true},
		"11": {routers: "tells", reached: 2},
		"12": {routers: "tells", reached: 30, want: true},
		"13": {routers: "tells silent"},
		"14": {routers: "tells silent-"},
		"15": {routers: "tells gone", want: true},
		"16": {routers: "tells unread"},
		"17": {routers: "tells new"},
		"18": {routers: "tells", port: 1},
		"19": {routers: "tells", port: 40, want: true},
		"20": {routers: "tells", opened: 2},
		"21": {routers: "silent"},
		"22": {routers: "tells", reached: 24, want: true},
		"23": {routers: "tells", port: 24, want: true},
		"24": {routers: "tells standby", want: true},
		"25": {routers: "tells"}, // it answers an eye over SNMP
	}
	var want []string
	for n, h := range hosts {
		id, ip, mac := "d"+n, "192.0.2."+n, "00:00:5e:00:53:"+n
		opened := ago(500)
		if h.opened > 0 {
			opened = ago(h.opened)
		}
		if h.want {
			want = append(want, id)
		}
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', $2, false, 'hq', $2, $3, $3)`, id, opened, now)
		w.exec(t, `INSERT INTO device_macs (org_id, mac, device_id, presence) SELECT 'acme', $1::text::macaddr, $2, CASE WHEN $3 THEN jsonb_build_array(jsonb_build_object('space', 'lan', 'first_seen', $4::timestamptz, 'last_seen', $4, 'sources',
			jsonb_build_array(jsonb_build_object('method', 'snmp_fdb', 'reporter', 'sw', 'first', $4, 'last', $4)))) ELSE '[]' END`, mac, id, h.port > 0, ago(h.port))
		w.exec(t, `INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', $1::text::inet, 1)`, ip)
		w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, generation_at, last_bound, last_observed, source_interval, sources)
			VALUES ('acme', $1, 'lan', $2::text::inet, $3::text::macaddr, $1, 1, $4, $4, $4, $5, '5 minutes', jsonb_build_array(jsonb_build_object('method', 'snmp_neighbors', 'reporter', 'tells', 'first', $4::timestamptz, 'last', $5::timestamptz)))`, id, ip, mac, opened, now)
		w.exec(t, `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, last_at, end_at, poll_interval, stated_from)
			SELECT 'acme', $1 || r, rtrim(r, '-'), 'lan', $2::text::inet, $3::text::macaddr, $4, CASE WHEN r LIKE '%-' THEN $5::timestamptz - interval '5 minutes' END, CASE WHEN r LIKE '%-' THEN $5 END, '5 minutes', CASE WHEN r IN ('tells', 'unread', 'new', 'standby') THEN $4::timestamptz END
			FROM unnest(string_to_array($6, ' ')) r`, id, ip, mac, ago(400), ago(1), h.routers)
		if h.reached > 0 {
			w.exec(t, `INSERT INTO router_reached (org_id, infrastructure_device_id, address_space_id, ip, mac, first_at, last_at) VALUES ('acme', 'tells', 'lan', $1::text::inet, $2::text::macaddr, $3, $3)`, ip, mac, ago(h.reached))
		}
	}
	// The second router of a pair may not reach anybody for days.
	w.exec(t, `UPDATE router_states SET reached_at = $1 WHERE infrastructure_device_id = 'standby'`, ago(26))
	w.exec(t, `INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, last_read_at) VALUES ('acme', 'd25', 'g', 'lan', '192.0.2.25', 161, 'east', 'l', 1, true, $1)`, ago(1))
	slices.Sort(want)
	i := w.ingest(t, Config{})
	loads := func(turn *inventory.Turn, most int) (ids []string) {
		t.Helper()
		if err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			list, err := tx.AbsenceInTurn(now, turn).Bindings(ctx, absence.Query{Org: "acme", QuietSince: now.Add(-time.Hour), ListedSince: now.Add(-absence.StillThere), Most: most})
			for _, b := range list {
				ids = append(ids, string(b.Device))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	// An empty turn must contribute nothing, and must still leave the
	// ordinary quiet bindings in the result, just like a round without turns.
	if err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		for _, tc := range []struct {
			q     absence.Query
			count int
		}{{absence.Query{Org: "acme", QuietSince: now, Most: 100}, len(hosts)}, {absence.Query{Org: "acme", QuietSince: ago(1)}, 0}} {
			q := tc.q
			ordinary, err := tx.Absence(now).Bindings(ctx, q)
			if err != nil {
				return err
			}
			if len(ordinary) != tc.count {
				t.Errorf("without turns got %d bindings, want %d", len(ordinary), tc.count)
			}
			q.ListedSince = now.Add(-absence.StillThere)
			l := tx.Absence(now)
			for range 2 {
				got, err := l.Bindings(ctx, q)
				if err != nil {
					return err
				}
				if len(got) != len(ordinary) {
					t.Errorf("an empty turn gave %d bindings, want %d", len(got), len(ordinary))
					continue
				}
				for j, b := range got {
					if b.Device != ordinary[j].Device {
						t.Errorf("an empty turn gave %q, want %q", b.Device, ordinary[j].Device)
					}
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := loads(inventory.NewTurn(), 100); !slices.Equal(got, want) {
		t.Errorf("a round loads %q, want %q", got, want)
	}
	// With room for a few, everybody has had their turn once all have been gone through, and nobody twice before that.
	for _, most := range []int{1, 2, 3} {
		turn, seen := inventory.NewTurn(), map[string]int{}
		for range len(want) * most {
			for _, id := range loads(turn, 1) {
				seen[id]++
			}
		}
		for _, id := range want {
			if seen[id] != most {
				t.Errorf("after going through all of them %d times one by one, it was the turn of %s %d times", most, id, seen[id])
			}
		}
		clear(seen)
		for range (len(want) + most - 1) / most {
			for _, id := range loads(turn, most) {
				seen[id]++
			}
		}
		if len(seen) != len(want) {
			t.Errorf("with room for %d, only %d of %d had their turn", most, len(seen), len(want))
		}
	}
	// The rules end the same ones.
	rulesSince(t, d, ago(1000))
	if err := i.noticeQuiet(t.Context(), "acme", now); err != nil {
		t.Fatal(err)
	}
	var open []string
	if err := w.pool.QueryRow(t.Context(), `SELECT array_agg(device_id ORDER BY device_id) FROM bindings WHERE closed_at IS NULL`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	for n := range hosts {
		if id := "d" + n; slices.Contains(open, id) == slices.Contains(want, id) {
			t.Errorf("%s: it's still open: %v, and whether it was loaded: %v", id, slices.Contains(open, id), slices.Contains(want, id))
		}
	}
}

// Hosts that have left end after as many rounds as it takes to go through all that can be over, also if the rules keep hundreds of those. A
// router that answers for a whole network is one of the kept.
func TestIntegrationWhoHasLeftEndsInTime(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	const left, kept, atOnce = 1100, 600, 500
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	since := now.Add(-90 * 24 * time.Hour)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'r', 'r', '203.0.113.10', 'hq', 'lan')`)
	w.exec(t, `INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ('acme', 'r', $1)`, now)
	w.exec(t, `INSERT INTO router_states (org_id, infrastructure_device_id, told_from, told_until, reached_at, shown) VALUES ('acme', 'r', $1, $2, $2, true)`, since, now)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'big', 'hq', 'lan', 'east', 'attached', '198.18.0.0/19', 'vlan40')`)
	w.exec(t, `INSERT INTO responders (org_id, address_space_id, kind, mac, eye_id, target, addresses, since, last_seen) VALUES ('acme', 'lan', 'proxy_arp', '02:00:00:00:ff:ff', 'east', 'big', 600, $1, $2)`, since, now)
	const hosts = `WITH hosts AS (SELECT 'b' || i AS id, CASE WHEN i > $2 THEN 'proxy' ELSE 'd' || i END AS device, inet '198.18.0.0' + i AS ip,
		CASE WHEN i > $2 THEN macaddr '02:00:00:00:ff:ff' ELSE ('0200' || lpad(to_hex(i), 8, '0'))::macaddr END AS mac FROM generate_series(1, $1::integer) i) `
	insert := func(sql string, args ...any) {
		t.Helper()
		w.exec(t, hosts+sql, append([]any{left + kept, left}, args...)...)
	}
	insert(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen) SELECT DISTINCT 'acme', device, 1, 'mac', 'active', $3::timestamptz, false, 'hq', $3, $4::timestamptz, $4 FROM hosts`, since, now)
	insert(`INSERT INTO device_macs (org_id, mac, device_id) SELECT DISTINCT 'acme', mac, device FROM hosts`)
	insert(`INSERT INTO addresses (org_id, address_space_id, ip, generation) SELECT 'acme', 'lan', ip, 1 FROM hosts`)
	insert(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, generation_at, last_bound, last_observed, source_interval, sources)
		SELECT 'acme', id, 'lan', ip, mac, device, 1, $3::timestamptz, $3, $3, $4::timestamptz, '5 minutes', jsonb_build_array(jsonb_build_object('method', 'snmp_neighbors', 'reporter', 'r', 'first', $3, 'last', $4)) FROM hosts`, since, now)
	insert(`INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval, stated_from) SELECT 'acme', id, 'r', 'lan', ip, mac, $3::timestamptz, '5 minutes', $3 FROM hosts`, since)
	rulesSince(t, d, since)
	i := w.ingest(t, Config{})
	// Force a retry, then abandon that round. The next one retries and
	// succeeds. Each call must advance the cursor by exactly one batch.
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE SEQUENCE absence_attempt;
		CREATE FUNCTION retry_absence() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
		DECLARE attempt bigint := nextval('public.absence_attempt');
		BEGIN
			IF attempt IN (1, 3) THEN RAISE serialization_failure; END IF;
			IF attempt = 2 THEN RAISE EXCEPTION 'abandoned absence round'; END IF;
			RETURN NULL;
		END $$;
		CREATE TRIGGER retry_absence BEFORE INSERT ON bindings FOR EACH STATEMENT EXECUTE FUNCTION retry_absence()`); err != nil {
		t.Fatal(err)
	}
	turn := &inventory.Turn{}
	i.turns = map[string]*inventory.Turn{"acme": turn}
	want := *turn
	for _, fail := range []bool{true, false} {
		if err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			rows, err := tx.AbsenceInTurn(now, &want).Bindings(ctx, absence.Query{Org: "acme", QuietSince: now.Add(-time.Hour), ListedSince: now.Add(-absence.StillThere), Most: atOnce})
			if err == nil && len(rows) != atOnce {
				t.Errorf("expected a full turn, got %d", len(rows))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		err := i.noticeQuiet(t.Context(), "acme", now)
		if fail {
			if err == nil || !strings.Contains(err.Error(), "abandoned absence round") {
				t.Fatalf("wanted the forced failure, got %v", err)
			}
			w.want(t, "the failed round left every binding open", `SELECT count(*) FROM bindings WHERE closed_at IS NULL`, "1700")
		} else if err != nil {
			t.Fatal(err)
		}
		if *turn != want {
			t.Errorf("after the round (failed %t) the cursor is %v, want %v", fail, *turn, want)
		}
	}
	const rounds = (left + kept + atOnce - 1) / atOnce
	for n := 1; n < rounds; n++ {
		if err := i.noticeQuiet(t.Context(), "acme", now.Add(time.Duration(n)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	var gone, proxy int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE device_id <> 'proxy'), count(*) FILTER (WHERE device_id = 'proxy') FROM bindings WHERE closed_at IS NULL`).Scan(&gone, &proxy); err != nil {
		t.Fatal(err)
	}
	if gone != 0 || proxy != kept {
		t.Errorf("after %d rounds, %d that have left are still there, and %d of %d addresses of the router", rounds, gone, proxy, kept)
	}
}

// rulesSince says since when the rules have applied, which only a migration may write.
func rulesSince(t *testing.T, d *dbtest.DB, at time.Time) {
	t.Helper()
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE rules_since SET since = $1`, at); err != nil {
		t.Fatal(err)
	}
}
