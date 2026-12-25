//go:build integration

package api

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

// An eye names its gateway. The device that has the address gets to be it, and nobody who takes the address over does.
func TestIntegrationDefaultGateways(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.ranged("acme", "r", "lan", "192.0.2.0/24", "eth0")
	eye := f.enrolled("acme", "east")
	at := func(org, device, ip, mac string) { // this device was seen there, and whoever was before isn't any more
		f.exec(`DELETE FROM bindings WHERE org_id = $1 AND ip = $2::text::inet`, org, ip)
		f.device(org, device, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ($1, $2::text::macaddr, $3, '') ON CONFLICT DO NOTHING`, org, mac, device)
		f.bind(org, device, "lan", ip, f.clock.now(), "", time.Time{})
	}
	says := func(ip, mac string) {
		t.Helper()
		f.clock.advance(30 * time.Minute)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) {
			if ip == "" {
				return // as an older eye does
			}
			hw, err := net.ParseMAC(mac)
			if err != nil {
				t.Fatal(err)
			}
			h.DefaultGateways = []*eyev1.DefaultGateway{{Interface: "eth0", Ip: netip.MustParseAddr(ip).AsSlice(), Mac: hw}}
		}))
	}
	is := func(what string, want ...string) {
		t.Helper()
		rows, _ := f.pool.Query(t.Context(), `SELECT org_id || ' ' || host(ip) || ' ' || coalesce(device_id, '-') || ' ' || coalesce(next_mac::text, '-') FROM eye_gateways ORDER BY 1`)
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s, the gateways are %q, want %q", what, got, want)
		}
	}
	call(t, f.as("acme-admin").settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // which gives it a config

	says("", "")
	is("from an older eye")
	at("other", "gw", "192.0.2.1", router) // another organization's
	says("192.0.2.1", router)
	is("before anybody was seen there", "acme 192.0.2.1 - -")
	at("acme", "gw", "192.0.2.1", router)
	says("192.0.2.1", router)
	is("once it was", "acme 192.0.2.1 gw -")

	var bindings int
	count := func() (n int) {
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) + (SELECT count(*) FROM devices) * 1000 FROM bindings`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	at("acme", "thief", "192.0.2.1", attacker)
	bindings = count()
	for range 20 {
		says("192.0.2.1", attacker)
	}
	is("after somebody took the address over", "acme 192.0.2.1 gw "+attacker)
	says("", "")
	is("without a word", "acme 192.0.2.1 gw "+attacker)
	if n := count(); n != bindings {
		t.Errorf("what the eye said has changed the devices or their addresses: %d, and before %d", n, bindings)
	}

	// The eye has no range there, so it has nothing to say about it.
	f.exec(`DELETE FROM eye_gateways`)
	at("acme", "far", "203.0.113.1", "00:00:5e:00:53:07")
	says("203.0.113.1", "00:00:5e:00:53:07")
	is("in a network that isn't its own", "acme 203.0.113.1 - -")

	call(t, f.as("acme-admin").eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: "east"})
	is("once the eye is shut out")
}

// An eye that names other gateways each time doesn't fill the table, and one that has already is cleaned up. What it
// doesn't name now isn't looked up, but follows its device.
func TestIntegrationManyDefaultGateways(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.ranged("acme", "r", "lan", "192.0.2.0/24", "eth0")
	eye := f.enrolled("acme", "east")
	f.device("acme", "gw", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, 'gw', '')`, router)
	f.bind("acme", "gw", "lan", "192.0.2.1", f.clock.now(), "", time.Time{})
	hw, err := net.ParseMAC(router)
	if err != nil {
		t.Fatal(err)
	}
	says := func(ips ...netip.Addr) {
		t.Helper()
		f.clock.advance(time.Minute)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) {
			for _, ip := range ips {
				h.DefaultGateways = append(h.DefaultGateways, &eyev1.DefaultGateway{Interface: "eth0", Ip: ip.AsSlice(), Mac: hw})
			}
		}))
	}
	is := func(what, sql string, want int) {
		t.Helper()
		var got int
		if err := f.pool.QueryRow(t.Context(), sql).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %d, %v, want %d", what, got, err, want)
		}
	}
	says(netip.MustParseAddr("192.0.2.1"))
	is("the gateway's device", `SELECT count(*) FROM eye_gateways WHERE device_id = 'gw'`, 1)
	f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, said_at) SELECT 'acme', 'east', 'eth0', '10.0.0.0'::inet + n, $1::timestamptz - n * interval '1 second' FROM generate_series(1, 3000) n`, f.clock.now())
	says(netip.MustParseAddr("192.0.2.7"))
	is("after one heartbeat", `SELECT count(*) FROM eye_gateways`, 64)
	is("the gateway that counts", `SELECT count(*) FROM eye_gateways WHERE ip = '192.0.2.1' AND device_id = 'gw'`, 1)

	// Its device becomes a part of another one, while the eye names somebody else.
	f.device("acme", "whole", "active")
	f.exec(`UPDATE device_macs SET device_id = 'whole' WHERE device_id = 'gw'`)
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'gw', 'whole', $1)`, f.clock.now())
	says(netip.MustParseAddr("192.0.2.7"))
	is("the gateway after a merge", `SELECT count(*) FROM eye_gateways WHERE ip = '192.0.2.1' AND device_id = 'whole'`, 1)
}

// While the heartbeat of one eye waits for something, those of the others go on. Its own next one waits for its turn.
func TestIntegrationOneEyeDoesntHoldUpTheOthers(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	f.mustHear("acme", "east", beat(east.applied()))
	hold, err := f.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := hold.Exec(t.Context(), `SELECT FROM eye_heartbeats WHERE eye_id = 'east' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}

	h := newHeartbeats(f.srv)
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { h.work(ctx); close(ended) }()
	defer func() { stop(); <-ended }()
	look := uint64(0)
	hear := func(id string, eye *keyedEye) {
		f.clock.advance(time.Second)
		look++
		h.hear(bus.Heard{Subject: bus.HeartbeatSubject("acme", id), Look: look, Data: envelope(t, bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: id}, beat(eye.applied()), f.clock.now())})
	}
	wait := func(what string, is func() bool) {
		t.Helper()
		for range 100 {
			if is() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s didn't happen", what)
	}
	says := func(sql string) func() bool {
		return func() (is bool) {
			if err := f.pool.QueryRow(t.Context(), sql).Scan(&is); err != nil {
				t.Fatal(err)
			}
			return is
		}
	}
	first := bus.HeartbeatSubject("acme", "east")
	taking := func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.taking[first] }
	next := func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.taking[first] && h.waiting[first].data != nil }
	hear("east", east)
	wait("the first one being stored", taking)
	hear("east", east)
	hear("west", west)
	wait("the heartbeat of the other eye", says(`SELECT EXISTS (SELECT 1 FROM eye_heartbeats WHERE eye_id = 'west')`))
	if !next() {
		t.Error("the first eye's next heartbeat didn't wait for the one before")
	}
	if err := hold.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	wait("the newest one of the first eye", says(`SELECT received_at = (SELECT received_at - interval '1 second' FROM eye_heartbeats WHERE eye_id = 'west') FROM eye_heartbeats WHERE eye_id = 'east'`))
}
