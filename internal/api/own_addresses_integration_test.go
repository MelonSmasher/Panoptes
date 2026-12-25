//go:build integration

package api

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// What an eye says its computer has is kept, as it was said last. What can't be true isn't.
func TestIntegrationAnEyesOwnAddresses(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	call(t, f.as("acme-admin").settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // which gives it a config
	own := func(iface, prefix string, up, containers bool) *eyev1.HostAddress {
		p := netip.MustParsePrefix(prefix)
		return &eyev1.HostAddress{Interface: iface, Ip: p.Addr().AsSlice(), PrefixLength: uint32(p.Bits()), Up: up, Containers: containers} //nolint:gosec // at most 128
	}
	says := func(all ...*eyev1.HostAddress) time.Time {
		t.Helper()
		f.clock.advance(time.Minute)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) { h.HostAddresses = all }))
		return f.clock.now()
	}
	known := func(what string, want ...string) {
		t.Helper()
		rows, _ := f.pool.Query(t.Context(), `SELECT concat_ws(' ', interface, host(ip) || '/' || prefix_length, CASE WHEN up THEN 'up' ELSE 'down' END, CASE WHEN containers THEN 'containers' END, extract(epoch FROM since)::bigint - $1)
			FROM eye_addresses WHERE org_id = 'acme' AND eye_id = 'east' ORDER BY ip, interface`, noon.Unix())
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if diff := cmp.Diff(append([]string{}, want...), got); err != nil || diff != "" {
			t.Errorf("%s (-want +got), %v:\n%s", what, err, diff)
		}
	}
	start := f.clock.now()
	if start.Unix() != noon.Unix() {
		t.Fatalf("the clock starts at %v", start)
	}
	says(
		own("eth0", "10.0.0.5/24", true, false), own("vlan30", "10.0.30.5/24", false, false), own("docker0", "172.17.0.1/16", true, true), own("eth0", "2001:db8::5/64", true, false),
		// None of these is an address that anybody else could be sent to.
		own("lo", "127.0.0.1/8", true, false), own("eth0", "fe80::5/64", true, false), own("eth0", "224.0.0.1/4", true, false),
		&eyev1.HostAddress{Interface: "eth0", Ip: []byte{10, 0, 0}, PrefixLength: 24}, &eyev1.HostAddress{Interface: "eth0", Ip: []byte{10, 0, 0, 6}, PrefixLength: 64},
		&eyev1.HostAddress{Interface: "", Ip: []byte{10, 0, 0, 7}, PrefixLength: 24}, own("eth0", "10.0.0.5/8", false, true), // it's there already
	)
	known("at first", "eth0 10.0.0.5/24 up 60", "vlan30 10.0.30.5/24 down 60", "docker0 172.17.0.1/16 up containers 60", "eth0 2001:db8::5/64 up 60")
	says()
	known("from an eye that doesn't say", "eth0 10.0.0.5/24 up 60", "vlan30 10.0.30.5/24 down 60", "docker0 172.17.0.1/16 up containers 60", "eth0 2001:db8::5/64 up 60")
	says(own("eth0", "10.0.0.5/24", true, false), own("vlan30", "10.0.30.5/24", true, false), own("vlan40", "10.0.40.5/24", true, false))
	known("once some have changed", "eth0 10.0.0.5/24 up 60", "vlan30 10.0.30.5/24 up 180", "vlan40 10.0.40.5/24 up 180")
	call(t, f.as("acme-admin").eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: "east"})
	known("once it's been shut out")
}
