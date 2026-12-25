//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// A router is read, and knows networks that nobody looks at. They're offered as ranges, and adding one takes what was
// shown.
func TestIntegrationRangeOffers(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // any change gives the eye a config
	f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) {
		h.Guard.VlanInterfaces, h.Guard.ManagementInterfaces = []string{"vlan10"}, []string{"eno1"}
		h.HostAddresses = []*eyev1.HostAddress{{Interface: "eno1", Ip: []byte{10, 0, 1, 5}, PrefixLength: 24, Up: true}, {Interface: "vlan20", Ip: []byte{10, 0, 20, 5}, PrefixLength: 24, Up: true}}
		h.DefaultGateways = []*eyev1.DefaultGateway{{Interface: "eno1", Ip: []byte{10, 0, 1, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 2}}}
	}))
	router := func(org, id string) {
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ($1, $2, $2, '10.0.1.1', 'hq', 'lan', 'east')`, org, id)
		for i, x := range []struct{ name, alias, ip string }{{"eth0", "", "192.168.1.1"}, {"eth1", "", "10.0.1.1"}, {"eth1.20", "Cameras <b>", "10.0.20.1"}, {"eth1.30", "", "10.0.30.1"}} {
			f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, alias, if_index, if_type, physical, oper_status, mac) VALUES ($1, $2, $3, $4, $5, 6, false, 'up', $6::text::macaddr)`,
				org, id, x.name, x.alias, i+1, fmt.Sprintf("00:00:5e:00:53:%02x", i+1))
			f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ($1, $2, 'lan', $3, $4, 24)`, org, id, x.ip, i+1)
		}
		f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ($1, $2, 30, 'Printers')`, org, id)
		f.exec(`INSERT INTO infrastructure_default_routes (org_id, infrastructure_device_id, address_space_id, if_index, next_hop, last_seen) VALUES ($1, $2, 'lan', 1, '192.168.1.254', $3)`, org, id, f.clock.now())
	}
	router("acme", "gw")
	list := func() *apiv1.ListRangeOffersResponse {
		t.Helper()
		return call(t, b.settings().ListRangeOffers, &apiv1.ListRangeOffersRequest{})
	}
	want := func(what string, lines ...string) {
		t.Helper()
		var got []string
		for _, o := range list().GetOffers() {
			kind := "routed"
			if o.GetSettings().GetAttached() != nil {
				kind = "attached " + o.GetSettings().GetAttached().GetInterface()
			}
			line := fmt.Sprintf("%s %s, %s %s %q vlan %d %q, %d addresses, chosen %v", o.GetSettings().GetCidr(), kind, o.GetRouter().GetName(), o.GetInterface(), o.GetAlias(), o.GetVlan(), o.GetVlanName(), o.GetAddresses(), o.GetChosen())
			for _, d := range o.GetDoubts() {
				line += " " + strings.TrimPrefix(d.String(), "DOUBT_")
			}
			if o.GetDismissedAt() != nil {
				line += ", not wanted"
			}
			got = append(got, line+changeText(o.GetEyeGuard()))
		}
		if !slices.Equal(got, lines) {
			t.Errorf("%s:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(lines, "\n"))
		}
	}
	const (
		first  = `10.0.1.0/24 attached eno1, gw eth1 "" vlan 0 "", 256 addresses, chosen true`
		second = `10.0.20.0/24 attached vlan20, gw eth1.20 "Cameras <b>" vlan 20 "", 256 addresses, chosen false SAME_NETWORK, eye_vlan on "": "vlan20" ""`
		third  = `10.0.30.0/24 routed, gw eth1.30 "" vlan 30 "Printers", 256 addresses, chosen true`
	)
	want("what the router knows", first, second, third)
	if sides := list().GetProviderNetworks(); !slices.Equal(sides, []string{"192.168.1.0/24"}) {
		t.Errorf("the provider's side is %v", sides)
	}
	if o := list().GetOffers()[2]; scanText(o.GetPortScan()) != "no_worker" || o.GetEye().GetName() != "acme East" || o.GetAddressSpace().GetName() != "acme LAN" {
		t.Errorf("the last one says %v", o)
	}

	// Its own MAC address at the router's address, from an eye's own sight, is as good as the gateway.
	f.device("acme", "dev", "active")
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', '10.0.20.1', 1)`)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_observed, source_interval, sources)
		VALUES ('acme', 'b', 'lan', '10.0.20.1', '00:00:5e:00:53:03', 'dev', 1, $1, $1, '30 minutes', '[{"method": "arp", "reporter": "east"}]')`, f.clock.now())
	met := strings.Replace(second, "chosen false SAME_NETWORK", "chosen true", 1)
	want("once the eye has met it there", first, met, third)
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:99' WHERE binding_id = 'b'`)
	want("somebody else has the address there", first, second, third)

	// Nobody wants one of them, and somebody takes that back.
	say := &apiv1.DismissRangeOfferRequest{AddressSpaceId: "lan", Cidr: "10.0.30.0/24"}
	call(t, b.settings().DismissRangeOffer, say)
	call(t, b.settings().DismissRangeOffer, say)
	want("one that nobody wants", first, second, strings.Replace(third, "chosen true", "chosen false, not wanted", 1))
	call(t, b.settings().RestoreRangeOffer, &apiv1.RestoreRangeOfferRequest{AddressSpaceId: "lan", Cidr: "10.0.30.0/24"})
	want("taken back", first, second, third)
	refused(t, "an address space that isn't there", b.settings().DismissRangeOffer, &apiv1.DismissRangeOfferRequest{AddressSpaceId: "x", Cidr: "10.0.30.0/24"}, connect.CodeNotFound, "")

	// An eye that nobody has let in yet can say whatever it likes.
	f.exec(`UPDATE eye_keys SET approved = false WHERE org_id = 'acme'`)
	want("with an eye that waits")
	f.exec(`UPDATE eye_keys SET approved = true WHERE org_id = 'acme'`)

	// Each can be added as it was shown, and then it's gone from the list.
	for _, o := range list().GetOffers() {
		got := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: o.GetSettings()}).GetRange()
		if got.GetSettings().GetCidr() != o.GetSettings().GetCidr() || got.GetEye().GetId() != "east" {
			t.Errorf("adding %v made %v", o.GetSettings(), got)
		}
	}
	want("once all of them are ranges")

	// Another organization's router is none of our business, and ours isn't of theirs.
	f.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) SELECT 'other', 'east', 'U' || k, 'X' || k, true FROM (SELECT repeat('OTHER', 11) AS k)`)
	router("other", "theirs")
	want("with another organization's router")
	if theirs := call(t, f.as("other-admin").settings().ListRangeOffers, &apiv1.ListRangeOffersRequest{}).GetOffers(); len(theirs) != 3 || theirs[0].GetRouter().GetName() != "theirs" {
		t.Errorf("the other organization is offered %v", theirs)
	}
}
