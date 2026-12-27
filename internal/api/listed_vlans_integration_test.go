//go:build integration

package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func (b *browser) vlans(site string) []*apiv1.Vlan {
	b.f.t.Helper()
	resp, err := b.ports().ListVlans(b.f.t.Context(), connect.NewRequest(&apiv1.ListVlansRequest{SiteId: site}))
	if err != nil {
		b.f.t.Fatal(err)
	}
	return resp.Msg.GetVlans()
}

func TestIntegrationListVlans(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	f.viewer()
	b := f.as("acme-viewer")
	check := func(what, site string, want ...*apiv1.Vlan) {
		t.Helper()
		got := b.vlans(site)
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
		// Whoever goes from here to its ports finds as many as were promised.
		for _, v := range got {
			ports, err := b.ports().ListPorts(t.Context(), connect.NewRequest(&apiv1.ListPortsRequest{Vlan: v.GetId(), SiteId: site}))
			if err != nil {
				t.Fatal(err)
			}
			if n := ports.Msg.GetTotal(); n != v.GetUntaggedPorts()+v.GetTaggedPorts() {
				t.Errorf("%s: VLAN %d is on %d and %d ports, and the list has %d", what, v.GetId(), v.GetUntaggedPorts(), v.GetTaggedPorts(), n)
			}
		}
	}
	// The member of a LAG has what the LAG does, and somebody with two addresses in a VLAN is one device.
	one := &apiv1.Vlan{Id: 1, UntaggedPorts: 6, Switches: 2}
	thirty := &apiv1.Vlan{Id: 30, Names: []string{"acme"}, UntaggedPorts: 2, TaggedPorts: 2, Switches: 2, Devices: 1, Query: "vlan:30"}
	forty := &apiv1.Vlan{Id: 40, TaggedPorts: 2, Switches: 1, Devices: 1, Query: "vlan:40"}
	check("two switches", "", one, thirty, forty)
	check("a site", "hq",
		one,
		&apiv1.Vlan{Id: 30, Names: []string{"acme"}, UntaggedPorts: 2, TaggedPorts: 2, Switches: 2, Devices: 1, Query: "site:hq vlan:30"},
		&apiv1.Vlan{Id: 40, TaggedPorts: 2, Switches: 1, Devices: 1, Query: "site:hq vlan:40"})

	// Another site has the same number for something else, one that's on no port, and a device in one that no switch tells of.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'barn', 'barn', '192.0.2.3', 'annex', 'lan'), ('acme', 'loft', 'loft', '192.0.2.4', 'annex', 'lan')`)
	f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ('acme', 'barn', 30, 'Guests'), ('acme', 'loft', 30, 'Guests'), ('acme', 'barn', 99, 'Old')`)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, admin_status, oper_status, pvid, tagged_vlans, untagged_vlans) VALUES
		('acme', 'barn', '1', 1, 6, true, 'up', 'up', 30, '{30,40}', '{30}'), ('acme', 'barn', 'Vlan40', 2, 53, false, 'up', 'up', 40, '{}', '{40}')`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
		('acme', '00:00:5e:00:53:02', 77, 'barn', 'edge-dev', '1', $1, $1, true), ('acme', '00:00:5e:00:53:01', 40, 'barn', 'edge-dev', '1', $1, $1, true)`, noon)
	annex := []*apiv1.Vlan{
		{Id: 30, Names: []string{"Guests"}, UntaggedPorts: 1, Switches: 2},
		{Id: 40, TaggedPorts: 1, Switches: 1, Devices: 1, Query: "site:annex vlan:40"},
		{Id: 77, Devices: 1, Query: "site:annex vlan:77"},
		{Id: 99, Names: []string{"Old"}, Switches: 1},
	}
	check("another site", "annex", annex...)
	check("both sites", "",
		one,
		&apiv1.Vlan{Id: 30, Names: []string{"Guests", "acme"}, UntaggedPorts: 3, TaggedPorts: 2, Switches: 4, Devices: 1, Query: "vlan:30"},
		&apiv1.Vlan{Id: 40, TaggedPorts: 3, Switches: 2, Devices: 1, Query: "vlan:40"}, // the same device at both
		&apiv1.Vlan{Id: 77, Devices: 1, Query: "vlan:77"},
		&apiv1.Vlan{Id: 99, Names: []string{"Old"}, Switches: 1})

	// What isn't in use any more says nothing about now.
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'barn'`, noon)
	check("one is out of service", "annex", &apiv1.Vlan{Id: 30, Names: []string{"Guests"}, Switches: 1})

	_, err := b.ports().ListVlans(t.Context(), connect.NewRequest(&apiv1.ListVlansRequest{SiteId: "nowhere"}))
	wantCode(t, err, connect.CodeNotFound, "a site that isn't there")
	_, err = f.browser().ports().ListVlans(t.Context(), connect.NewRequest(&apiv1.ListVlansRequest{}))
	wantCode(t, err, connect.CodeUnauthenticated, "without signing in")
}

// A VLAN number is local to a site. A Wi-Fi name alone cannot put the site on the VLAN list.
func TestIntegrationVlanWifiNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	b := f.as("acme-member")
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'barn', 'barn', '192.0.2.3', 'annex', 'lan')`)
	f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ('acme', 'barn', 30, 'Visitors')`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
    ('acme', '00:00:5e:00:53:02', 77, 'barn', 'edge-dev', '1', $1, $1, true)`, noon)
	f.exec(`INSERT INTO wifi_names (org_id,site_id,vlan,name) VALUES
    ('acme','hq',30,'Staff'), ('acme','hq',30,'Guests'), ('acme','annex',30,'Guests'),
    ('acme','annex',40,'Wrong site'), ('acme','annex',77,'Barn'), ('acme','hq',99,'Unlisted'), ('other','hq',30,'Other')`)
	f.exec(`INSERT INTO wifi_learned (org_id,site_id,vlan,name,signed,taught) VALUES
    ('acme','hq',30,'Guests',true,false), ('acme','hq',40,'Library',false,true), ('acme','annex',30,'Annex',true,false), ('other','hq',40,'Others',true,true)`)
	check := func(site string, want map[uint32]string) {
		t.Helper()
		got := map[uint32]string{}
		for _, v := range b.vlans(site) {
			got[v.GetId()] = strings.Join(v.GetWifiNames(), ", ")
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("site %q (-want +got):\n%s", site, diff)
		}
	}
	hq := map[uint32]string{1: "", 30: "Guests, Staff", 40: "Library"}
	check("hq", hq)
	check("annex", map[uint32]string{30: "Annex, Guests", 77: "Barn"})
	check("", map[uint32]string{1: "", 30: "Annex, Guests, Staff", 40: "Library", 77: "Barn"})
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'barn'`, noon)
	check("", hq)
}

func TestIntegrationVlanWifiNamesStayBatched(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ending()
	f.exec(`INSERT INTO wifi_names (org_id, site_id, vlan, name)
  SELECT 'acme', 'hq', 30, 'wifi-' || lpad(n::text, 2, '0') FROM generate_series(1, $1::integer) n`, maxVLANNames+3)
	f.exec(`INSERT INTO wifi_learned (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 30, 'wifi-01')`)
	queries := 0
	cfg := f.pool.Config()
	cfg.ConnConfig.Tracer = countsQueries{&queries}
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx := context.WithValue(t.Context(), progressKey{}, &inProgress{who: user{orgID: "acme"}})
	service := portService{&Server{pool: pool}}
	queries = 0
	resp, err := service.ListVlans(ctx, connect.NewRequest(&apiv1.ListVlansRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if queries != 2 {
		t.Errorf("listing VLANs and their addresses took %d queries, want 2", queries)
	}
	vlans := resp.Msg.GetVlans()
	if len(vlans) != 3 {
		t.Fatalf("got %d VLANs, want 3", len(vlans))
	}
	v := vlans[1]
	names := v.GetWifiNames()
	if len(names) != maxVLANNames || names[0] != "wifi-01" || names[len(names)-1] != fmt.Sprintf("wifi-%02d", maxVLANNames) || v.GetMoreWifiNames() != 3 {
		t.Errorf("got %v and %d more", names, v.GetMoreWifiNames())
	}
}

// Four switches use one number for three networks, each with its own name for it. Whoever looks for a name finds its network.
func TestIntegrationNetworksOfAVlan(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, device_id, name, address, site_id, address_space_id, out_of_service_at) VALUES
		('acme', 'c1', NULL, 'core 1', '192.0.2.1', 'hq', 'lan', NULL), ('acme', 'c2', NULL, 'core 2', '192.0.2.2', 'hq', 'lan', NULL), ('acme', 'c3', NULL, 'core 3', '192.0.2.3', 'hq', 'lan', NULL),
		('acme', 'c4', NULL, 'core 4', '192.0.2.4', 'hq', 'lan', NULL), ('acme', 'c5', NULL, 'core 5', '192.0.2.5', 'hq', 'lan', $1)`, noon)
	f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ('acme', 'c1', 4001, 'xlink'), ('acme', 'c2', 4001, 'xlink'), ('acme', 'c3', 4001, 'ylink'), ('acme', 'c4', 4001, ''),
		('acme', 'c5', 4001, 'zlink'), ('acme', 'c1', 5, 'plain')`)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, admin_status, oper_status) VALUES
		('acme', 'c1', 'xlink rtif(198.51.100.18/29)', 1, 136, false, 'up', 'up'), ('acme', 'c1', 'gone rtif(203.0.113.200/30)', 2, 136, false, 'up', 'up'), ('acme', 'c2', 'xlink rtif(198.51.100.19/29)', 1, 136, false, 'up', 'down'),
		('acme', 'c3', 'ylink rtif(203.0.113.1/25)', 1, 136, false, 'up', 'up'), ('acme', 'c4', 'Vlan4001', 1, 53, false, 'up', 'up'), ('acme', 'c5', 'zlink rtif(203.0.113.129/25)', 1, 136, false, 'up', 'up')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'c2', 'lan', '198.51.100.19', 1, 29), ('acme', 'c4', 'lan', '10.20.0.1', 1, 16), ('acme', 'c4', 'lan', 'fe80::1', 1, 64), ('acme', 'c4', 'lan', '10.30.0.1', 1, NULL), ('acme', 'c4', 'lan', '2001:db8::1', 1, 64)`)
	f.exec(`INSERT INTO infrastructure_named_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'c1', 'lan', '198.51.100.18', 1, 29), ('acme', 'c1', 'lan', '203.0.113.200', 2, 30), ('acme', 'c3', 'lan', '203.0.113.1', 1, 25), ('acme', 'c5', 'lan', '203.0.113.129', 1, 25)`)
	got := f.as("acme-member").vlans("hq")
	want := []*apiv1.Vlan{
		{Id: 5, Names: []string{"plain"}, Switches: 1},
		{Id: 4001, Names: []string{"xlink", "ylink"}, Switches: 4, Networks: []*apiv1.Vlan_Network{
			{Cidr: "198.51.100.16/29", Name: "xlink"}, {Cidr: "203.0.113.0/25", Name: "ylink"}, {Cidr: "10.20.0.0/16"}, {Cidr: "2001:db8::/64"},
		}},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("the VLANs' networks (-want +got):\n%s", diff)
	}
	// Only so many are sent.
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) SELECT 'acme', 'c4', 'lan', '10.40.0.1'::inet + 256 * n, 1, 24 FROM generate_series(1, $1::integer) n`, maxVLANNetworks)
	if v := f.as("acme-member").vlans("")[1]; len(v.GetNetworks()) != maxVLANNetworks || v.GetMoreNetworks() != 4 || v.GetNetworks()[0].GetName() != "xlink" {
		t.Errorf("of many networks, %d are sent, and %d more: %v", len(v.GetNetworks()), v.GetMoreNetworks(), v.GetNetworks()[0])
	}
}

// Each of many switches can call a VLAN something else.
func TestIntegrationVlanOfManyNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const switches = maxVLANNames + 5
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) SELECT 'acme', 'p' || n, 'switch ' || n, '10.0.0.0'::inet + n, 'hq', 'lan' FROM generate_series(1, $1::integer) n`, switches)
	f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) SELECT 'acme', 'p' || n, 5, CASE WHEN n < 3 THEN 'zebra' ELSE 'name ' || lpad(n::text, 2, '0') END FROM generate_series(1, $1::integer) n`, switches)
	got := f.as("acme-member").vlans("")
	if len(got) != 1 || len(got[0].GetNames()) != maxVLANNames || got[0].GetNames()[0] != "zebra" || got[0].GetNames()[1] != "name 03" || got[0].GetMoreNames() != switches-1-maxVLANNames {
		t.Fatalf("got %v", got)
	}
}

// A college has 130 switches, 200 VLANs on most of them, and 6,500 ports. Postgres looks at each port, and at each VLAN of a
// port, only a few times, with statistics and without them.
func TestIntegrationManyVlans(t *testing.T) {
	t.Parallel()
	const switches, ports, vlans = 130, 130 * 50, 200
	for name, statistics := range map[string]bool{"with statistics": true, "without statistics": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := dbtest.New(t)
			leaveAlone(t, d)
			f := newFixtureOn(t, d.App)
			f.manyPorts(switches, 2)
			f.exec(`UPDATE infrastructure_interfaces SET tagged_vlans = (SELECT array_agg(v) FROM generate_series(31, 30 + $1::integer) v) WHERE if_index > 48`, vlans)
			f.exec(`UPDATE infrastructure_interfaces SET pvid = 31 + if_index % 40, untagged_vlans = ARRAY[31 + if_index % 40]::integer[] WHERE if_index <= 48`)
			f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) SELECT 'acme', 'p' || n, v, 'net ' || v || CASE WHEN n % 40 = 0 THEN ' old' ELSE '' END FROM generate_series(1, $1::integer) n, generate_series(31, 30 + $2::integer) v`, switches, vlans)
			f.exec(`INSERT INTO wifi_learned (org_id, site_id, vlan, name) SELECT 'acme', 'hq', v, 'wifi ' || v FROM generate_series(31, 30 + $1::integer) v`, vlans)
			// Somebody is on each port that isn't a cable to another switch.
			f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
				SELECT 'acme', 'd' || n, 1, 'mac', 'active', $1, false, 'hq', $1, $1, $1 FROM generate_series(0, $2::integer * 48 - 1) n`, noon, switches)
			const mac = `('02:00:5f:' || to_hex(n / 65536) || ':' || to_hex(n / 256 % 256) || ':' || to_hex(n % 256))::macaddr`
			f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, presence) SELECT 'acme', `+mac+`, '', 'd' || n, '[]' FROM generate_series(0, $1::integer * 48 - 1) n`, switches)
			f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
				SELECT 'acme', `+mac+`, 31 + (n % 48 + 1) % 40, 'p' || (n / 48 + 1), 'sw1', '1/0/' || (n % 48 + 1), $1, $1, true FROM generate_series(0, $2::integer * 48 - 1) n`, noon, switches)
			if statistics {
				analyze(t, d)
			}
			got := f.as("acme-member").vlans("")
			if len(got) != vlans+1 {
				t.Fatalf("there are %d VLANs, want %d", len(got), vlans+1)
			}
			// 30 is the one that the cables have untagged. 33 is on ports 2 and 42, and on the two cables.
			if v := got[0]; v.GetId() != 30 || v.GetUntaggedPorts() != 2*switches || v.GetDevices() != 0 {
				t.Errorf("got %v", v)
			}
			if v := got[3]; v.GetId() != 33 || strings.Join(v.GetWifiNames(), ", ") != "wifi 33" || strings.Join(v.GetNames(), ", ") != "net 33, net 33 old" || v.GetUntaggedPorts() != 2*switches || v.GetTaggedPorts() != 2*switches || v.GetSwitches() != switches || v.GetDevices() != 2*switches {
				t.Errorf("got %v", v)
			}
			each := ports + switches*vlans + 2*switches*vlans + switches*48
			if n := work(t, f.pool, vlansOf, "acme", "", maxVLANNames); n > 12*each {
				t.Errorf("Postgres looks at %d rows for %d ports, VLANs and devices, want at most %d", n, each, 12*each)
			} else {
				t.Logf("Postgres looks at %d rows for %d ports, VLANs and devices", n, each)
			}
			// What the page of all ports asks for each time that it's opened, and this. The numbers are for people: a busy machine takes longer.
			since := noon.AddDate(0, 0, -90)
			page := map[string]portsWanted{"the first page": {orgID: "acme"}, "free ones": {orgID: "acme", freeSince: &since}, "mismatches": {orgID: "acme", mismatches: []int32{1, 2, 3}}}
			var took []string
			for what, w := range page {
				size := 1
				if what == "the first page" {
					size = defaultListed
				}
				sql, args := w.sql(0, size)
				took = append(took, fmt.Sprintf("%s %v", what, f.took(sql, args...)))
			}
			t.Logf("all VLANs %v, %s", f.took(vlansOf, "acme", "", maxVLANNames), strings.Join(took, ", "))
		})
	}
}

// took is how long a query takes, at best.
func (f *fixture) took(sql string, args ...any) time.Duration {
	f.t.Helper()
	best := time.Hour
	for range 3 {
		start := time.Now()
		f.exec(sql, args...)
		best = min(best, time.Since(start))
	}
	return best.Round(time.Millisecond)
}
