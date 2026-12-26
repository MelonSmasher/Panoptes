//go:build integration

package api

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestIntegrationHowFullDhcpNetworksAre(t *testing.T) {
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'one', 'DHCP 1', 'lan'), ('acme', 'two', 'DHCP 2', 'lan')`)
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, read_at) VALUES
		('acme', 'one', '203.0.113.0/24', '203.0.113.10', '203.0.113.250', true, false, 1, 9, 0, $1),
		('acme', 'one', '198.51.100.0/24', '198.51.100.1', '198.51.100.9', false, false, 9, 0, 0, $1),
		('acme', 'one', '10.0.0.0/24', '10.0.0.10', '10.0.0.250', true, true, 90, 10, 95, $1),
		('acme', 'two', '10.0.0.0/24', '10.0.0.10', '10.0.0.250', true, true, 80, 20, 95, $1::timestamptz - interval '1 minute')`, f.clock.now())
	f.exec(`INSERT INTO dhcp_scopes_full (org_id, address_space_id, network, since) VALUES ('acme', 'lan', '10.0.0.0/24', $1)`, f.clock.now())
	f.exec(`INSERT INTO dhcp_scope_days (org_id, address_space_id, network, day, in_use, free) SELECT 'acme', 'lan', '10.0.0.0/24', ($1::timestamptz AT TIME ZONE 'UTC')::date - n, 90 - n, 10 + n FROM generate_series(0, 2) n`, f.clock.now())
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office', 'hq', 'lan', 'east', 'attached', '10.0.0.0/24', 'eth0')`)
	ask := func(req *apiv1.ListDhcpNetworksRequest) []*apiv1.DhcpNetwork {
		t.Helper()
		resp := call(t, f.as("acme-viewer").dhcpLeases().ListDhcpNetworks, req)
		if int(resp.GetTotal()) != len(resp.GetNetworks()) {
			t.Errorf("%d in all, and %d are there", resp.GetTotal(), len(resp.GetNetworks()))
		}
		return resp.GetNetworks()
	}
	all := ask(&apiv1.ListDhcpNetworksRequest{Days: 2})
	if len(all) != 2 || all[0].GetNetwork() != "10.0.0.0/24" || all[1].GetNetwork() != "203.0.113.0/24" || all[1].GetFullSince() != nil || len(all[1].GetServers()) != 1 || len(all[1].GetDays()) != 0 {
		t.Fatal(all)
	}
	n := all[0]
	if n.GetInUse() != 90 || n.GetFree() != 10 || n.GetReserved() != 95 || n.GetFirst() != "10.0.0.10" || n.GetLast() != "10.0.0.250" || n.GetFullSince() == nil || !n.GetReadAt().AsTime().Equal(f.clock.now()) ||
		len(n.GetServers()) != 2 || n.GetServers()[1].GetName() != "DHCP 2" || n.GetAddressSpace().GetName() != "acme LAN" {
		t.Error(protojson.Format(n))
	}
	if d := n.GetDays(); len(d) != 2 || d[0].GetInUse() != 89 || d[1].GetInUse() != 90 || d[1].GetFree() != 10 || !strings.HasPrefix(f.clock.now().UTC().Format("2006-01-02T"), d[1].GetDay()) {
		t.Error(d)
	}
	if days := ask(&apiv1.ListDhcpNetworksRequest{})[0].GetDays(); len(days) != 0 {
		t.Error(days)
	}
	if one := ask(&apiv1.ListDhcpNetworksRequest{RangeId: "office"}); len(one) != 1 || one[0].GetNetwork() != "10.0.0.0/24" || one[0].GetRangeId() != "office" {
		t.Error(one)
	}
	if none := ask(&apiv1.ListDhcpNetworksRequest{RangeId: "nowhere"}); len(none) != 0 {
		t.Error(none)
	}
}
