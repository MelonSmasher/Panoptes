//go:build integration

package inventory

import (
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Each thing that speaks against an address being free is told apart, and another address space doesn't matter.
func TestIntegrationTakenAddresses(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	seed(t, pool)
	const mac = "00:00:5e:00:53:77"
	before := start.Add(-time.Hour)
	must(t, pool, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'provisional', 'active', $1, false, $1, $1, $1)`, start)
	must(t, pool, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'far', 'hq', 'lan', 'east', 'routed', '198.51.100.0/26', '198.51.100.62')`)
	must(t, pool, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval) VALUES ('acme', 'b1', 'lan', '198.51.100.1', 'd', 1, $1, $1, '5 minutes'), ('acme', 'b2', 'lab', '198.51.100.9', 'd', 1, $1, $1, '5 minutes')`, start)
	must(t, pool, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, relevant_until, last_observed, source_interval) VALUES ('acme', 'b3', 'lan', '198.51.100.2', 'd', 1, $1, $1, 'expired', $1, $1, '5 minutes')`, before)
	must(t, pool, `INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ('acme', 'lan', '198.51.100.3', $1, $1, $1)`, start)
	must(t, pool, `INSERT INTO address_probes (org_id, address_space_id, ip, tcp_port, answered_at) VALUES ('acme', 'lan', '198.51.100.4', 0, $1)`, start)
	must(t, pool, `INSERT INTO named_dns_servers (org_id, address_space_id, ip, named_at) VALUES ('acme', 'lan', '198.51.100.5', $1)`, start)
	must(t, pool, `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '198.51.100.6/32')`)
	must(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'r', 'r', '198.51.100.7', 'hq', 'lan', 'east')`)
	must(t, pool, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'r', 'lan', '198.51.100.7', 1, 28)`)
	must(t, pool, `INSERT INTO infrastructure_named_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'r', 'lan', '198.51.100.33', 2, 29)`)
	must(t, pool, `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, last_at, end_at, poll_interval) VALUES
		('acme', 'l1', 'r', 'lan', '198.51.100.8', $1::text::macaddr, $2, NULL, NULL, '5 minutes'), ('acme', 'l2', 'r', 'lan', '198.51.100.10', $1::text::macaddr, $2, $2, $3, '5 minutes')`, mac, before, start)

	must(t, pool, `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth9', '198.51.100.11', 26, true, false, $1)`, start)

	want := map[string]Taken{
		"198.51.100.0": {Edge: true}, "198.51.100.1": {Bound: true}, "198.51.100.2": {LastBound: before}, "198.51.100.3": {Claimed: true}, "198.51.100.4": {Answered: start},
		"198.51.100.5": {Named: true}, "198.51.100.6": {Excluded: true}, "198.51.100.7": {Router: true}, "198.51.100.8": {Listed: true, Known: true}, "198.51.100.9": {},
		"198.51.100.10": {Known: true}, "198.51.100.11": {Eye: true}, "198.51.100.15": {Edge: true}, "198.51.100.32": {Edge: true}, "198.51.100.33": {Router: true}, "198.51.100.39": {Edge: true}, "198.51.100.62": {Router: true}, "198.51.100.63": {Edge: true}, "2001:db8::1": {},
	}
	var ips []netip.Addr
	for ip := range want {
		ips = append(ips, netip.MustParseAddr(ip))
	}
	got, err := TakenAddresses(t.Context(), pool, org, "lan", ips)
	if err != nil || len(got) != len(want) {
		t.Fatalf("%d addresses, %v; want %d", len(got), err, len(want))
	}
	for ip, w := range want {
		g := got[netip.MustParseAddr(ip)]
		if !g.LastBound.Equal(w.LastBound) || !g.Answered.Equal(w.Answered) {
			t.Errorf("%s: %+v, want %+v", ip, g, w)
		}
		if g.LastBound, g.Answered, w.LastBound, w.Answered = (time.Time{}), (time.Time{}), (time.Time{}), (time.Time{}); g != w {
			t.Errorf("%s: %+v, want %+v", ip, g, w)
		}
	}
}
