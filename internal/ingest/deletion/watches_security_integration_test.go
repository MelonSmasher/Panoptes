//go:build integration

package deletion

import (
	"testing"
	"time"
)

func watchGateway(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.device("acme", "quiet", "retired", false, 900*day, nil)
	f.super(`DELETE FROM network_watches`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		VALUES ('acme', 'gateway', 'gateway', '198.51.100.1', 'hq', 'lan')`)
	return f
}

// Router interfaces wider than /16 (IPv4) or /48 (IPv6) must not vouch for watched networks;
// /16 and /48 and narrower still count, and configured ARP sweeps are unchanged.
func TestIntegrationRouterWideNetworksDoNotCount(t *testing.T) {
	t.Parallel()
	f := watchGateway(t)

	// Device quiet is on 192.0.2.90; quiet6 is on 2001:db8:1::10.
	f.device("acme", "quiet6", "retired", false, 900*day, nil)
	f.exec(`UPDATE bindings SET ip = '2001:db8:1::10' WHERE org_id = 'acme' AND device_id = 'quiet6'`)

	watched := func(device string) int {
		t.Helper()
		var got int
		if err := f.app.QueryRow(t.Context(), `SELECT coalesce(watched_since(org_id, site_id, last_seen, device_id), 0) FROM devices WHERE org_id = 'acme' AND device_id = $1`, device).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	// IPv4 /1, /8, /15 are too wide and must be ignored.
	for i, prefix := range []int{1, 8, 15} {
		f.exec(`DELETE FROM infrastructure_addresses WHERE org_id = 'acme' AND infrastructure_device_id = 'gateway'`)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
			VALUES ('acme', 'gateway', 'lan', '192.0.2.1', 1, $1)`, prefix)
		f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', now() - interval '1 day' + $1 * interval '1 minute')`, i)
	}
	if got := watched("quiet"); got != 0 {
		t.Errorf("IPv4 /1../15 counted %d day(s) for quiet, want 0", got)
	}

	// IPv4 /16 counts.
	f.exec(`DELETE FROM infrastructure_addresses WHERE org_id = 'acme' AND infrastructure_device_id = 'gateway'`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
		VALUES ('acme', 'gateway', 'lan', '192.0.2.1', 1, 16)`)
	f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', now() - interval '1 day' + interval '10 minutes')`)
	if got := watched("quiet"); got != 1 {
		t.Errorf("IPv4 /16 counted %d day(s) for quiet, want 1", got)
	}

	// IPv6 /1, /32, /47 are too wide and must be ignored.
	for i, prefix := range []int{1, 32, 47} {
		f.exec(`DELETE FROM infrastructure_addresses WHERE org_id = 'acme' AND infrastructure_device_id = 'gateway'`)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
			VALUES ('acme', 'gateway', 'lan', '2001:db8:1::1', 1, $1)`, prefix)
		f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', now() - interval '1 day' + $1 * interval '1 minute')`, 20+i)
	}
	if got := watched("quiet6"); got != 0 {
		t.Errorf("IPv6 /1../47 counted %d day(s) for quiet6, want 0", got)
	}

	// IPv6 /48 counts.
	f.exec(`DELETE FROM infrastructure_addresses WHERE org_id = 'acme' AND infrastructure_device_id = 'gateway'`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
		VALUES ('acme', 'gateway', 'lan', '2001:db8:1::1', 1, 48)`)
	f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', now() - interval '1 day' + interval '30 minutes')`)
	if got := watched("quiet6"); got != 1 {
		t.Errorf("IPv6 /48 counted %d day(s) for quiet6, want 1", got)
	}
}

// A router that keeps inventing new addresses is capped at 1,024 network_watches rows per device and day,
// and the application has DELETE permission to prune old days.
func TestIntegrationNetworkWatchesPerRouterDayLimit(t *testing.T) {
	t.Parallel()
	f := watchGateway(t)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		VALUES ('acme', 'gateway-2', 'gateway-2', '198.51.100.2', 'hq', 'lan')`)

	const perPoll = 20000
	const capPerDay = 1024
	for poll := range 3 {
		f.exec(`DELETE FROM infrastructure_addresses WHERE org_id = 'acme' AND infrastructure_device_id = 'gateway'`)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
			SELECT 'acme', 'gateway', 'lan', '10.0.0.0'::inet + $1::bigint + n, 1, 32 FROM generate_series(1, $2::bigint) n`, poll*perPoll, perPoll)
		f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', now() - interval '1 day' + $1 * interval '1 minute')`, poll)
		var rows int
		if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM network_watches WHERE org_id = 'acme'`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != capPerDay {
			t.Fatalf("after poll %d of gateway on same day: %d rows in network_watches, want %d", poll+1, rows, capPerDay)
		}
	}

	// A second router on the same day gets its own quota.
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
		VALUES ('acme', 'gateway-2', 'lan', '192.0.2.1', 1, 24)`)
	f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway-2', '', now() - interval '1 day')`)
	var total int
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM network_watches WHERE org_id = 'acme'`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != capPerDay+1 {
		t.Errorf("with second router on same day: %d rows, want %d", total, capPerDay+1)
	}

	// The first router gets a fresh quota on another day.
	f.exec(`DELETE FROM infrastructure_addresses WHERE org_id = 'acme' AND infrastructure_device_id = 'gateway'`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
		VALUES ('acme', 'gateway', 'lan', '198.51.100.1', 1, 24)`)
	f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', now() - interval '2 days')`)
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM network_watches WHERE org_id = 'acme'`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != capPerDay+2 {
		t.Errorf("on another day: %d rows, want %d", total, capPerDay+2)
	}

	// The application can delete old network_watches rows.
	if _, err := f.app.Exec(t.Context(), `DELETE FROM network_watches WHERE org_id = 'acme' AND day < current_date - 1000`); err != nil {
		t.Errorf("panoptes_app cannot delete from network_watches: %v", err)
	}
}

// Deleting "again" after a restore is only allowed while that restore is unfinished (replayed_at IS NULL).
func TestIntegrationFinishedRestoreRefusesAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "during", "active", false, time.Hour, nil)
	f.device("acme", "after", "active", false, time.Hour, nil)
	f.super(`INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $2)`, now.Add(-day), now.Add(-10*day))

	if why := f.delete(Order{Org: "acme", Device: "during", How: Again, At: now.Add(-5 * day)}); why != "" {
		t.Fatalf("while restore is unfinished: got %q, want empty", why)
	}
	f.super(`UPDATE restores SET replayed_at = now() WHERE org_id = 'acme'`)
	if why := f.delete(Order{Org: "acme", Device: "after", How: Again, At: now.Add(-5 * day)}); why != NotBefore {
		t.Errorf("after restore finished (replayed_at set): got %q, want %q", why, NotBefore)
	}
}

// A day on which somebody was watching lets a device be deleted later. So a clock that jumps by a year makes none, whoever was watching. In a
// new installation, the first day counts already.
func TestIntegrationAClockThatJumpsWatchesNothing(t *testing.T) {
	t.Parallel()
	f := watchGateway(t)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'gateway', 'lan', '192.0.2.1', 1, 24)`)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'watcher', 'hq', 'Watcher', 'lan')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'watched', 'hq', 'lan', 'watcher', 'attached', '203.0.113.0/24', 'eno1')`)
	for n, test := range []struct {
		what, clock string
		want        int
	}{
		{"in the first days", `UPDATE clock_state SET trusted = NULL, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 0, person = false`, 3},
		{"after a jump in the first days", `UPDATE clock_state SET trusted = NULL, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 364, person = true`, 0},
		{"after a jump by a year", `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 365, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 364, person = true`, 0},
		{"once the date is right", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, 3},
	} {
		f.super(test.clock)
		f.super(`DELETE FROM network_watches`)
		at := time.Now().Add(-time.Duration(n+1) * time.Second)
		f.exec(`INSERT INTO router_polls VALUES ('acme', 'gateway', '', $1)`, at)
		f.exec(`INSERT INTO forwarding_polls (org_id, infrastructure_device_id, polled_at, received_at) VALUES ('acme', 'gateway', $1, $1)`, at)
		f.exec(`INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES ('acme', $2, 'watched', 'lan', '203.0.113.0/24', $1, $1)`, at, test.what)
		var got int
		if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM network_watches WHERE org_id = 'acme'`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != test.want {
			t.Errorf("%s, %d watches count, want %d", test.what, got, test.want)
		}
	}
}
