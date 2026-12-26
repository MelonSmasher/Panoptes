//go:build integration

package api

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestIntegrationVisitorNetworks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'second', 'hq', 'Second', 'lan')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'guests', 'hq', 'lan', 'east', 'attached', '10.50.0.0/24', 'vlan50'), ('acme', 'guests-2', 'hq', 'lan', 'second', 'attached', '10.50.0.0/25', 'vlan50'),
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '10.10.0.0/24', 'vlan10')`)
	now := f.clock.now()
	list := func(sql string) (out []string) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(array_agg(x::text), '{}') FROM (`+sql+`) q (x)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	n := 0
	there := func(id, ip string, since time.Duration, vlan int) {
		n++
		mac := fmt.Sprintf("02:00:5e:00:10:%02x", n)
		var known bool
		if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM devices WHERE device_id = $1)`, id).Scan(&known); err != nil {
			t.Fatal(err)
		}
		if !known {
			f.device("acme", id, "active")
			f.exec(`UPDATE devices SET first_seen = $2, last_seen = $3 WHERE device_id = $1`, id, now.Add(-since), now)
		}
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
		f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
			VALUES ('acme', $1::text || ' ' || $2::text, 'lan', $2::text::inet, $3::text::macaddr, $1, 1, $4, $4, $4, '1 minute')`, id, ip, mac, now)
		if vlan > 0 {
			f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1::text::macaddr, $2, 'sw', 'sw-dev', '1', $3, $3, true)`, mac, vlan, now)
		}
	}
	const day = 24 * time.Hour
	f.device("acme", "sw-dev", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'sw', 'Core', '10.10.0.250', 'hq', 'lan', 'sw-dev')`)
	there("phone", "10.50.0.20", day, 50)
	there("tablet", "10.50.0.21", 2*day, 50)
	there("tv", "10.50.0.22", 200*day, 50)
	there("gate", "10.50.0.1", 3*day, 50)
	there("badge", "10.50.0.23", 300*day, 50)
	f.exec(`UPDATE devices SET known = true WHERE device_id = 'badge'`)
	there("laptop", "10.50.0.24", 100*day, 0) // it's in the office now and then
	there("laptop", "10.10.0.24", 100*day, 10)
	there("desk", "10.10.0.30", 100*day, 10)

	b := f.as("acme-admin")
	s := b.settings()
	if !call(t, s.ListVisitorNetworks, &apiv1.ListVisitorNetworksRequest{}).GetCanMark() {
		t.Error("an administrator should be able to mark a network")
	}
	for _, c := range []struct {
		what, space, cidr string
		code              connect.Code
	}{
		{"no network", "lan", "guests", connect.CodeInvalidArgument},
		{"half of the internet", "lan", "0.0.0.0/1", connect.CodeInvalidArgument}, {"nobody looks at it", "lan", "10.60.0.0/24", connect.CodeInvalidArgument},
		{"another address space", "lab", "10.50.0.0/24", connect.CodeInvalidArgument}, {"no such address space", "nowhere", "10.50.0.0/24", connect.CodeInvalidArgument},
		{"somebody else's address space", "o-lan", "10.50.0.0/24", connect.CodeInvalidArgument},
	} {
		refused(t, "checking "+c.what, s.CheckVisitorNetwork, &apiv1.CheckVisitorNetworkRequest{AddressSpaceId: c.space, Cidr: c.cidr}, c.code, "")
		refused(t, c.what, s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: c.space, Cidr: c.cidr}, c.code, "")
	}

	// What marking it would do.
	check := call(t, s.CheckVisitorNetwork, &apiv1.CheckVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.7/24"})
	if check.GetVisitors() != 4 || check.GetOrdinary() != 1 || !slices.Equal(check.GetVlans(), []uint32{50}) || len(check.GetEyes()) != 2 {
		t.Errorf("the check says %v", check)
	}
	var residents []string
	for _, r := range check.GetResidents() {
		residents = append(residents, fmt.Sprintf("%s %s %v", r.GetDevice().GetId(), r.GetIp(), r.GetPerhapsGateway()))
	}
	if want := []string{"gate 10.50.0.1 true", "tv 10.50.0.22 false", "laptop 10.50.0.24 false"}; !slices.Equal(residents, want) {
		t.Errorf("who may be at home there: %q, want %q", residents, want)
	}

	refused(t, "a VLAN that can't be", s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/24", Vlans: []uint32{4095}}, connect.CodeInvalidArgument, "")
	refused(t, "somebody who isn't there", s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/24", KnownDeviceIds: []string{"tv", "nobody"}}, connect.CodeNotFound, "")
	east := f.enrolled("acme", "east")
	made := call(t, s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/24", Vlans: []uint32{50, 7, 50}, KnownDeviceIds: []string{"tv", "gate", "tv"}}).GetNetwork()
	if made.GetCidr() != "10.50.0.0/24" || !slices.Equal(made.GetVlans(), []uint32{7, 50}) || made.GetReviewed() || made.GetScan() || made.GetAskNames() || made.GetMarkedAt() == nil || made.GetAddressSpace().GetId() != "lan" || len(made.GetEyes()) != 2 {
		t.Errorf("it's %v", made)
	}
	if got := list(`SELECT device_id FROM devices WHERE known ORDER BY 1`); !slices.Equal(got, []string{"badge", "gate", "tv"}) {
		t.Errorf("known are %q", got)
	}
	for _, i := range east.config().GetInterfaces() {
		if quiet := i.GetListening().GetQuiet(); quiet != (i.GetName() == "vlan50") {
			t.Errorf("%s: quiet is %v", i.GetName(), quiet)
		}
	}
	for what, r := range map[string]string{"the same again": "10.50.0.0/24", "a part of it": "10.50.0.0/25"} {
		refused(t, what, s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: r}, connect.CodeAlreadyExists, "")
	}

	// Once ingest has gone through them, the numbers are there.
	f.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id IN ('phone', 'tablet', 'tv')`, now)
	f.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE device_id = 'tablet'`, now)
	f.exec(`UPDATE visitor_networks SET reviewed_at = $1`, now)
	// Two have come since: one is hidden by now, and a switch has seen the other one.
	there("new-guest", "10.50.0.77", 0, 0)
	f.exec(`UPDATE devices SET visitor_since = first_seen, status = 'retired' WHERE device_id = 'new-guest'`)
	there("new-watch", "10.50.0.78", 0, 50)
	f.exec(`UPDATE devices SET visitor_since = first_seen WHERE device_id = 'new-watch'`)
	f.exec(`DELETE FROM bindings WHERE device_id = 'new-watch'`)
	f.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'retired', relevant_until = $1, last_observed = $2 WHERE device_id = 'new-guest'`, now, now.Add(-8*day)) // only so that it isn't one of this week's
	there("new-laptop", "10.10.0.77", 0, 0)                                                                                                                             // and somebody in the office
	marked := call(t, s.ListVisitorNetworks, &apiv1.ListVisitorNetworksRequest{}).GetNetworks()
	if len(marked) != 1 || marked[0].GetCameSince() != 2 || marked[0].GetNow() != 1 || marked[0].GetThisWeek() != 2 || !marked[0].GetReviewed() {
		t.Errorf("the list is %v", marked)
	}
	d := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "phone"}).GetDevice()
	if !d.GetVisitorSince().AsTime().Equal(now) || d.GetJoinedAt() != nil {
		t.Errorf("the phone is %v", d)
	}
	if tv := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "tv"}).GetDevice(); tv.GetVisitorSince() != nil {
		t.Errorf("what somebody knows is a visitor since %v", tv.GetVisitorSince())
	}

	// A new range in it says that nobody will hear of new devices there.
	for cidr, want := range map[string]string{"10.50.0.0/24": "10.50.0.0/24", "10.50.1.0/24": ""} {
		if got := call(t, s.CheckRange, &apiv1.CheckRangeRequest{RangeId: "guests-2", Settings: onVLAN("second", "vlan50", cidr)}).GetVisitorNetwork(); got != want {
			t.Errorf("a range %s is in the visitors' network %q, want %q", cidr, got, want)
		}
	}

	// Other VLANs can make visitors of others.
	id := made.GetVisitorNetworkId()
	if got := call(t, s.UpdateVisitorNetwork, &apiv1.UpdateVisitorNetworkRequest{VisitorNetworkId: id, Vlans: []uint32{7, 50}, Scan: true, AskNames: true}).GetNetwork(); !got.GetScan() || !got.GetAskNames() || !got.GetReviewed() || !got.GetMarkedAt().AsTime().Equal(made.GetMarkedAt().AsTime()) {
		t.Errorf("changed, it's %v", got)
	}
	if got := call(t, s.UpdateVisitorNetwork, &apiv1.UpdateVisitorNetworkRequest{VisitorNetworkId: id, Vlans: []uint32{50}}).GetNetwork(); got.GetReviewed() {
		t.Error("with other VLANs, nobody goes through the devices again")
	}
	refused(t, "changing one that isn't there", s.UpdateVisitorNetwork, &apiv1.UpdateVisitorNetworkRequest{VisitorNetworkId: "x"}, connect.CodeNotFound, "")
	refused(t, "changing none", s.UpdateVisitorNetwork, &apiv1.UpdateVisitorNetworkRequest{}, connect.CodeNotFound, "")
	refused(t, "somebody else's", f.as("other-admin").settings().UnmarkVisitorNetwork, &apiv1.UnmarkVisitorNetworkRequest{VisitorNetworkId: id}, connect.CodeNotFound, "")

	call(t, s.UnmarkVisitorNetwork, &apiv1.UnmarkVisitorNetworkRequest{VisitorNetworkId: id})
	if left := call(t, s.ListVisitorNetworks, &apiv1.ListVisitorNetworksRequest{}).GetNetworks(); len(left) != 0 {
		t.Errorf("without the mark, there's %v", left)
	}
	if got := list(`SELECT count(*) FROM visitor_networks WHERE removed_at IS NOT NULL`); !slices.Equal(got, []string{"1"}) {
		t.Error("ingest can't tell that it's gone")
	}
	refused(t, "twice", s.UnmarkVisitorNetwork, &apiv1.UnmarkVisitorNetworkRequest{VisitorNetworkId: id}, connect.CodeNotFound, "")
	small := call(t, s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/24", Vlans: []uint32{50, 7}, Scan: true}).GetNetwork() // again, before ingest got to it

	// A larger one takes it in, with its VLANs. All else is as it was said last.
	call(t, s.CheckVisitorNetwork, &apiv1.CheckVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/16"})
	large := call(t, s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/16", Vlans: []uint32{60}, AskNames: true}).GetNetwork()
	if !slices.Equal(large.GetVlans(), []uint32{7, 50, 60}) || large.GetScan() || !large.GetAskNames() || large.GetReviewed() {
		t.Errorf("the larger one is %v", large)
	}
	if left := call(t, s.ListVisitorNetworks, &apiv1.ListVisitorNetworksRequest{}).GetNetworks(); len(left) != 1 || left[0].GetCidr() != "10.50.0.0/16" {
		t.Errorf("beside the larger one, there's %v", left)
	}
	if got := list(`SELECT object_id FROM audit_log WHERE action = 'visitor_network.unmarked' ORDER BY at, entry_id`); !slices.Equal(got, []string{id, small.GetVisitorNetworkId()}) {
		t.Errorf("the log says that these are gone: %q", got)
	}
	refused(t, "a part of the larger one", s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.50.0.0/24"}, connect.CodeAlreadyExists, "a part of 10.50.0.0/16")
}

// What the log says of the changes here. See rowsOfChanges.
func init() {
	maps.Copy(rowsOfChanges, map[string]string{
		"SettingsService/MarkVisitorNetwork":   `visitor_network.marked visitor_network * "10.0.0.0/25" {"scan": "no", "vlans": {"added": 1, "removed": 0}, "ask_names": "no", "address_space": "acme LAN"}`,
		"SettingsService/UpdateVisitorNetwork": `visitor_network.changed visitor_network {visitors} "10.0.0.128/25" {"scan": ["no", "yes"]}`,
		"SettingsService/UnmarkVisitorNetwork": `visitor_network.unmarked visitor_network {visitors} "10.0.0.128/25" {"scan": "yes", "ask_names": "no", "address_space": "acme LAN"}`,
	})
}

// Whoever scans a visitor differently, or says that a port is its own, means something by it: it's no visitor any more, and
// searches have to hear of that.
func TestIntegrationNoVisitorAnyMore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "phone", "active")
	f.exec(`UPDATE devices SET visitor_since = $1`, noon)
	b := f.as("acme-admin")
	for _, tt := range []struct {
		what string
		call func() error
		want []string
	}{
		{"scanned less often", func() error {
			_, err := b.scans().UpdateScanSettings(t.Context(), connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "phone", Settings: &apiv1.ScanSettings{EveryHours: 48}}))
			return err
		}, []string{"phone"}},
		{"the same again", func() error {
			_, err := b.scans().UpdateScanSettings(t.Context(), connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "phone", Settings: &apiv1.ScanSettings{EveryHours: 48}}))
			return err
		}, []string{}},
		{"scanned as usual", func() error {
			_, err := b.scans().UpdateScanSettings(t.Context(), connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "phone", Settings: &apiv1.ScanSettings{}}))
			return err
		}, []string{"phone"}},
		{"a port of its own", func() error {
			_, err := b.scans().SetOwnPort(t.Context(), connect.NewRequest(&apiv1.SetOwnPortRequest{DeviceId: "phone", Transport: "udp", Port: 53, Own: true}))
			return err
		}, []string{"phone"}},
		{"which it is already", func() error {
			_, err := b.scans().SetOwnPort(t.Context(), connect.NewRequest(&apiv1.SetOwnPortRequest{DeviceId: "phone", Transport: "udp", Port: 53, Own: true}))
			return err
		}, []string{}},
	} {
		if err := tt.call(); err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		if got := f.reindexed("acme"); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v are indexed again, want %v", tt.what, got, tt.want)
		}
	}
}
