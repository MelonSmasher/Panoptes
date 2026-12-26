//go:build integration

package deletion

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Choosing what goes, and foreseeing it, doesn't count the days again for each device: among 5,000 hidden devices with 800 days that
// count, that would take minutes. The limit is far above what it takes. With 50,000, it takes some seconds each:
// ws soak -- sh -c 'PANOPTES_HIDDEN=50000 go test -tags integration -v -run ChoosingAmongMany ./internal/ingest/deletion'
func TestIntegrationChoosingAmongMany(t *testing.T) {
	devices, _ := strconv.Atoi(os.Getenv("PANOPTES_HIDDEN"))
	if devices == 0 {
		devices = 5000
	}
	f := newFixture(t)
	f.loose()
	f.settle()
	f.super(`DELETE FROM network_watches`)
	f.super(`INSERT INTO network_watches (org_id, site_id, day, address_space_id, network)
		SELECT org_id, site_id, day, 'lan', format('10.%s.0.0/16', k)::cidr FROM watched_days, generate_series(0, 19) k`)
	const mac = `('02:00:5e:' || lpad(to_hex(i >> 16), 2, '0') || ':' || lpad(to_hex(i >> 8 & 255), 2, '0') || ':' || lpad(to_hex(i & 255), 2, '0'))::macaddr`
	// A third is old enough, with 731 to 1100 days, and the others will be.
	f.super(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM generate_series(0, $1::integer - 1) i, LATERAL (SELECT now() - (i * 7919 % 1100 + 1) * interval '1 day' AS at) x`, devices)
	f.super(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', `+mac+`, '', 'd' || i FROM generate_series(0, $1::integer - 1) i`, devices)
	f.super(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, relevant_until)
		SELECT org_id, 'b' || device_id, 'lan', '10.0.0.0'::inet + substr(device_id, 2)::integer * 26, device_id, 1, last_seen, last_seen, 'absent', last_seen, '5 minutes', last_seen FROM devices`)
	// All of them were known elsewhere once, and that's over.
	f.super(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, confirmed_at) SELECT 'acme', 'one', '10.0.0.0'::inet + row_number() OVER (), mac, 'active', now() - interval '40 days' FROM device_macs`)
	f.super(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) SELECT 'acme', 'one', mac, 'computer', '', '', now(), now() - interval '40 days', true, '{}' FROM device_macs`)
	f.super(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) SELECT 'acme', device_id, 'dhcp', 'host-' || device_id, now(), now() FROM devices`)
	f.super(`INSERT INTO directory_computers (org_id, source_id, object_id, dn, cn, account_name, last_logon_at, first_read_at, last_read_at) SELECT 'acme', 'ad', device_id, '', 'host-' || device_id, 'host-' || device_id || '$', now() - interval '40 days', now(), now() FROM devices`)
	f.super(`ANALYZE`)

	r := Rules{Kept: 800 * day, Randomized: 450 * day}
	clock := time.Now()
	measure := func(what string, ask func(tx pgx.Tx) (any, error)) {
		start := time.Now()
		var got any
		err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) (err error) {
			if _, err := tx.Exec(t.Context(), `SET LOCAL statement_timeout = '10s'`); err != nil {
				return err
			}
			got, err = ask(tx)
			return err
		})
		if at, ok := got.(*time.Time); ok && at != nil {
			got = at.Sub(clock).Round(time.Hour)
		}
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
		t.Logf("%-14s %8s  %v %v", what, time.Since(start).Round(time.Millisecond), got, err)
	}
	measure("first", func(tx pgx.Tx) (any, error) {
		return First(t.Context(), tx, "acme", "", clock, r)
	})
	measure("of one device", func(tx pgx.Tx) (any, error) {
		return First(t.Context(), tx, "acme", "d7", clock, r)
	})
	measure("choosing", func(tx pgx.Tx) (any, error) {
		orders, err := Old(t.Context(), tx, "acme", clock, BatchLimit)
		return len(orders), err
	})
	for _, ahead := range []time.Duration{0, Notice, 365 * day, 3 * 365 * day} {
		measure(fmt.Sprintf("in %d days", ahead/day), func(tx pgx.Tx) (any, error) {
			return many(Foresee(t.Context(), tx, "acme", clock.Add(ahead), clock, r))
		})
	}
}

func many(o *Outlook, err error) (string, error) {
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d go, %d stay", len(o.Goes), o.Meant+len(o.Alerted)+len(o.Known)), nil
}
