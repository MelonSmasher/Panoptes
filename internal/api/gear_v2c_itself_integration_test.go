//go:build integration

package api

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// itself is a network whose gear only takes SNMPv2c, and what's found there, by the end of its address.
type itself struct {
	*pressing
	set *apiv1.ManagementNetworkSettings
}

func newItself(t *testing.T) *itself {
	t.Helper()
	p := &itself{pressing: newPressing(t, false)}
	p.exec(`DELETE FROM bindings`)
	p.set = &apiv1.ManagementNetworkSettings{Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{p.login}, EyeIds: []string{"east"}}
	return p
}

// there puts a device at 10.0.0.x. says is whether it says over LLDP that it's a switch, and typ is what the network shows it to be.
func (p *itself) there(x, mac, typ string, says bool) string {
	p.t.Helper()
	id, ip := "there-"+x, "10.0.0."+x
	p.device("acme", id, "active")
	p.bind("acme", id, "lan", ip, noon.Add(-time.Hour), "", time.Time{})
	p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, mac, ip)
	p.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, $2, 0.85, 'r', '[]', 1, $3)`, id, typ, noon)
	if says {
		p.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
			VALUES ('acme', 'east', 'eno2', 'lldp', $1, '1', $4, $1, '{bridge}', ARRAY[$2::inet], $3, $3)`, id, ip, p.clock.now().Add(-time.Hour), mac)
	}
	return ip
}

func (p *itself) save(by bool) {
	p.t.Helper()
	p.set.ReadV2CByItself = by
	call(p.t, p.b.infrastructure().UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: p.network, Settings: p.set})
}

const (
	extreme = "00:04:96:00:53:" // makes little else than network gear
	cisco   = "00:00:0c:00:53:" // makes phones and cameras too
	unheard = "00:00:5e:00:54:"
	stack   = "02:04:96:00:53:" // Extreme's stacks make theirs from a member's
	phones  = "02:00:0c:00:53:" // made up, and by chance like a maker's
)

// Without a word from an administrator, nobody gets a community string by itself. With it, network gear does without a press, and only
// that.
func TestIntegrationV2CByItself(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.srv.cfg.FirstLooks = 20
	p.there("20", unheard+"20", "", true)
	p.there("21", extreme+"21", "", false)
	p.there("22", cisco+"22", "switch", false)
	p.there("23", cisco+"23", "", false)         // its maker makes much else
	p.there("24", unheard+"24", "switch", false) // only what it looks like
	p.there("25", extreme+"25", "printer", true) // it says so, and is something else
	left := p.there("26", extreme+"26", "", true)
	p.there("27", extreme+"27", "", true)  // excluded
	p.there("28", extreme+"28", "", true)  // in a network for visitors
	p.there("29", unheard+"29", "", false) // only in the network
	p.there("30", stack+"30", "", false)
	p.there("31", phones+"31", "", false)
	p.there("32", phones+"32", "switch", false)
	p.there("33", stack+"33", "phone", false) // one that has made up just that
	p.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '10.0.0.27/32')`)
	p.exec(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at) VALUES ('acme', 'v', 'lan', '10.0.0.28/32', '{}', false, false, now())`)
	p.save(false)
	call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), Leave: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: left, Mac: extreme + "26"}}})

	p.is("nobody has said so")
	p.save(true)
	p.is("somebody has", "10.0.0.20", "10.0.0.21", "10.0.0.22", "10.0.0.30")
	p.is("once more", "10.0.0.20", "10.0.0.21", "10.0.0.22", "10.0.0.30")
	if n := len(p.east.config().GetEngineDiscoveries()); n != 0 {
		t.Error("the network has no login for SNMPv3, and its addresses are asked for that")
	}
	for _, d := range p.east.config().GetInfrastructureDevices() {
		if len(d.GetOnlyMacs()) != 1 {
			t.Errorf("the eye doesn't check who's there: %v", d)
		}
	}
	if n := call(t, p.b.infrastructure().ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0]; !n.GetSettings().GetReadV2CByItself() {
		t.Errorf("the network is %v", n)
	}
	p.exec(`UPDATE infrastructure_snmp SET first_look = false`)
	p.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices`, p.clock.now())
	p.exec(`UPDATE device_types SET type = 'computer', network_type = 'computer' WHERE device_id = 'there-20'`)
	p.is("one of them turns out later to be a computer", "10.0.0.21", "10.0.0.22", "10.0.0.30")
	p.there("40", extreme+"40", "", false)
	p.there("42", extreme+"21", "", true) // another address of one that's read
	p.there("43", unheard+"43", "", true) // nobody has worked out yet what it is
	p.exec(`DELETE FROM device_types WHERE device_id = 'there-43'`)
	p.is("something turns up later", "10.0.0.21", "10.0.0.22", "10.0.0.30", "10.0.0.40")

	// Turning it off stops nothing that's read, and nothing new begins.
	p.save(false)
	p.there("41", extreme+"41", "", false)
	p.is("it's off again", "10.0.0.21", "10.0.0.22", "10.0.0.30", "10.0.0.40")

	p.set.LoginIds = []string{call(t, p.b.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Signs", Access: v3("signs")}).GetLogin().GetLoginId()}
	p.set.ReadV2CByItself = true
	refused(t, "without a community string", p.b.infrastructure().UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: p.network, Settings: p.set}, connect.CodeInvalidArgument, "no login with SNMPv2c")
}

// What has answered as a printer, a battery backup or a storage box gets no community string by itself, also if it announces itself as a bridge
// and nothing else says any more what it is.
func TestIntegrationNoCommunityStringForWhatHasAnsweredAsAStorageBox(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.there("30", extreme+"30", "", true)
	p.there("31", extreme+"31", "", true)
	p.there("32", extreme+"32", "", true) // one that somebody has made one with such a box
	p.merged("acme", "box", "there-32")
	p.exec(`INSERT INTO single_kinds (org_id, device_id, kind, since) VALUES ('acme', 'there-30', 3, $1), ('acme', 'box', 1, $1)`, noon)
	p.save(true)
	p.is("two have answered as something else", "10.0.0.31")
}

// answers has a device say what it is: its name, a serial number, and which addresses it has besides the one where it's read.
func (p *itself) answers(x, name, serial string, own ...string) {
	p.t.Helper()
	ip := "10.0.0." + x
	p.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, system_name, system_at, interfaces_at, addresses_at) SELECT org_id, infrastructure_device_id, $2, $3, $2, $2, $2 FROM infrastructure_devices WHERE address = $1::text::inet`, ip, p.clock.now(), name)
	p.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs) SELECT org_id, infrastructure_device_id, $2, $2, ARRAY[$3::text], ARRAY[$4::text::macaddr] FROM infrastructure_devices WHERE address = $1::text::inet`, ip, p.clock.now(), serial, "00:04:96:01:00:"+serial[1:])
	for _, o := range append(own, ip) {
		p.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, address_space_id, $2::text::inet, 1 FROM infrastructure_devices WHERE address = $1::text::inet`, ip, o)
	}
}

// silentNow has a device be asked in vain, now.
func (p *itself) silentNow(x string) {
	p.t.Helper()
	p.exec(`INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) SELECT org_id, infrastructure_device_id, $2::timestamptz::date, $2 FROM infrastructure_devices WHERE address = $1::text::inet
		ON CONFLICT (org_id, infrastructure_device_id, day) DO UPDATE SET at = EXCLUDED.at`, "10.0.0."+x, p.clock.now())
}

// Only so many are looked at at once. Each is read on, is one that's read at another address, is no gear, or doesn't answer. Only the
// first is a device of its own then, and the next ones have their turn.
func TestIntegrationFirstLooksOverV2C(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.srv.cfg.FirstLooks = 3
	for _, x := range []string{"31", "32", "33", "34"} {
		p.there(x, extreme+x, "", false)
	}
	p.save(true)
	p.is("three at once", "10.0.0.31", "10.0.0.32", "10.0.0.33")
	p.clock.advance(time.Minute)
	p.answers("31", "sw-31", "S31", "192.0.2.31")
	p.answers("33", "sw-31", "S31", "192.0.2.31")
	p.silentNow("32")
	p.is("one is at two addresses, and one is silent so far", "10.0.0.31", "10.0.0.32", "10.0.0.34")
	p.clock.advance(5 * time.Minute)
	p.silentNow("32")
	p.answers("34", "copier", "S34")
	p.exec(`UPDATE device_types SET type = 'printer', network_type = 'printer' WHERE device_id = 'there-34'`)
	p.exec(`UPDATE infrastructure_devices SET device_id = 'there-34' WHERE address = '10.0.0.34'`)
	p.is("one doesn't answer, and one is a printer", "10.0.0.31")
	p.is("nothing begins again", "10.0.0.31")
	var names string
	if err := p.pool.QueryRow(t.Context(), `SELECT string_agg(name, ', ' ORDER BY name) FROM infrastructure_devices`).Scan(&names); err != nil || names != "copier, sw-31" {
		t.Errorf("the devices are %q, %v", names, err)
	}
	says := map[string]*apiv1.Gear{}
	for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		says[g.GetIpAddresses()[0]] = g
	}
	if g := says["10.0.0.32"]; g.GetState() != apiv1.GearState_GEAR_STATE_UNREACHABLE || !strings.Contains(g.GetWhy(), "hasn't answered the community string") || g.GetNextTryAt() == nil || g.GetRecord() != nil {
		t.Errorf("of the silent one, the list says %v", g)
	}
	if g := says["10.0.0.33"]; g.GetState() != apiv1.GearState_GEAR_STATE_READ || g.GetRecord().GetName() != "sw-31" {
		t.Errorf("of the other address of the first one, the list says %v", g)
	}
	if g := says["10.0.0.34"]; g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || !strings.Contains(g.GetWhy(), "no switch") {
		t.Errorf("of the printer, the list says %v", g)
	}

	// The silent one is asked again after a day, and then only once a week.
	p.clock.advance(23 * time.Hour)
	p.is("less than a day later", "10.0.0.31")
	p.clock.advance(2 * time.Hour)
	p.is("a day later", "10.0.0.31", "10.0.0.32")
	p.clock.advance(6 * time.Minute)
	p.silentNow("32")
	p.is("it's silent again", "10.0.0.31")
	p.clock.advance(6 * 24 * time.Hour)
	p.is("less than a week later", "10.0.0.31")
	p.clock.advance(25 * time.Hour)
	p.is("a week later", "10.0.0.31", "10.0.0.32")

	// Nobody has asked it, because its eye is off. That isn't silence, and it doesn't hold up the others for ever.
	p.clock.advance(31 * time.Minute)
	p.there("35", extreme+"35", "", false)
	p.is("its eye hasn't asked it", "10.0.0.31", "10.0.0.32", "10.0.0.35")
}

// is tends the gear, and compares which addresses the eye has a community string for.
func (p *itself) is(what string, want ...string) {
	p.t.Helper()
	if err := p.srv.TendGear(p.t.Context()); err != nil {
		p.t.Fatal(err)
	}
	var got []string
	for _, d := range p.east.config().GetInfrastructureDevices() {
		if d.GetCredentials() != nil {
			got = append(got, net.IP(d.GetIp()).String())
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		p.t.Errorf("%s: the eye has a community string for %v, want %v", what, got, want)
	}
}

// A switch that was added by itself gets into trouble, and somebody leaves nobody to read it. Its eye forgets it at once, nobody gives it
// another one, and it isn't found again: not at its address, not at another one of its own, and not by a MAC address of its ports.
func TestIntegrationLeftWithoutAnEyeItStaysSo(t *testing.T) {
	t.Parallel()
	for name, settled := range map[string]bool{"once it's read": true, "during its first look": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newItself(t)
			p.there("31", extreme+"31", "", true)
			p.save(true)
			p.is("it's found", "10.0.0.31")
			if settled {
				p.clock.advance(time.Minute)
				p.answers("31", "sw-31", "S32", "10.0.0.33")
				p.is("it's read", "10.0.0.31")
			}
			s := p.b.infrastructure()
			d := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
			set := d.GetSettings()
			set.PollerEyeId = ""
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
			if d := p.east.config().GetInfrastructureDevices(); len(d) != 0 {
				t.Errorf("its eye still has %v", d)
			}
			if settled { // that's what it has said about itself
				p.there("32", "00:04:96:01:00:32", "", true)
				p.there("33", unheard+"33", "", true)
			}
			for range 3 {
				p.clock.advance(3 * time.Hour)
				p.is("nobody reads it")
			}
			var records, eyes int
			if err := p.pool.QueryRow(t.Context(), `SELECT count(*), count(poller_eye_id) FROM infrastructure_devices`).Scan(&records, &eyes); err != nil || records != 1 || eyes != 0 {
				t.Errorf("there are %d records, %d with an eye, %v", records, eyes, err)
			}
			// Whoever wants it read again says so, with the password.
			set.PollerEyeId = "east"
			s = p.as("acme-admin").infrastructure()
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
			p.is("somebody wants it read again", "10.0.0.31")
		})
	}
}

// A switch that's read by itself gets another address. It's found there, its hardware says that it's that one, and it goes on with its
// history.
func TestIntegrationV2CGearMoves(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.there("31", extreme+"31", "switch", true)
	p.save(true)
	p.is("it's found", "10.0.0.31")
	p.clock.advance(time.Minute)
	p.answers("31", "sw-31", "S31")
	p.exec(`UPDATE infrastructure_devices SET device_id = 'there-31'`)
	p.is("it's read", "10.0.0.31")
	var id string
	if err := p.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices`).Scan(&id); err != nil {
		t.Fatal(err)
	}

	p.clock.advance(time.Hour)
	p.silentNow("31")
	p.exec(`UPDATE bindings SET ip = '10.0.0.51', last_observed = $1`, p.clock.now())
	p.exec(`UPDATE eye_neighbors SET addresses = '{10.0.0.51}', last_seen = $1`, p.clock.now())
	p.is("it's somewhere else", "10.0.0.31", "10.0.0.51")
	p.clock.advance(time.Minute)
	p.answers("51", "sw-31", "S31")
	p.is("it's that one", "10.0.0.51")
	var is string
	if err := p.pool.QueryRow(t.Context(), `SELECT string_agg(infrastructure_device_id || ' ' || name || ' ' || host(address), ', ') FROM infrastructure_devices`).Scan(&is); err != nil || is != id+" sw-31 10.0.0.51" {
		t.Errorf("there's %q, %v, want %s", is, err, id+" sw-31 10.0.0.51")
	}
}

// Somebody says that a switch is to be left alone. It still is once it has another address, also one in another
// network that has a community string too, until somebody says there that it's to be read.
func TestIntegrationLeftAloneItStaysSoElsewhere(t *testing.T) {
	t.Parallel()
	for name, to := range map[string]string{"in the same network": "10.0.0.51", "in another network": "10.0.0.151"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newItself(t)
			p.set.Cidr = "10.0.0.0/25"
			p.save(true)
			second := call(t, p.b.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
				Cidr: "10.0.0.128/25", AddressSpaceId: "lan", LoginIds: p.set.GetLoginIds(), EyeIds: []string{"east"}, ReadV2CByItself: true,
			}}).GetNetwork()
			p.there("31", extreme+"31", "", true)
			call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), Leave: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: "10.0.0.31", Mac: extreme + "31"}}})
			p.is("somebody has left it alone")

			p.exec(`UPDATE bindings SET ip = $1::text::inet, last_observed = $2`, to, p.clock.now())
			p.exec(`UPDATE eye_neighbors SET addresses = ARRAY[$1::text::inet], last_seen = $2`, to, p.clock.now())
			for range 3 {
				p.is("it has another address")
				p.clock.advance(3 * time.Hour)
			}
			if to == "10.0.0.151" {
				said := func(wanted string) {
					p.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES ('acme', $1, $2, $3::text::inet, $2::text::macaddr, $4, $5, 'ann')
						ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET wanted = EXCLUDED.wanted, chosen_at = EXCLUDED.chosen_at`, second.GetManagementNetworkId(), extreme+"31", to, wanted, p.clock.now().Add(-time.Hour))
				}
				p.exec(`UPDATE management_networks SET widened_at = $1`, p.clock.now())
				said("read")
				p.is("somebody wanted it read there, before a login could go to more")
				said("wait")
				p.is("nobody has decided anything about it there")
			}
			p.there("52", extreme+"52", "", true)
			p.there("152", extreme+"53", "", true)
			p.is("others turn up in both networks", "10.0.0.152", "10.0.0.52")

			network := p.network
			if to == "10.0.0.151" {
				network = second.GetManagementNetworkId()
			}
			p.exec(`UPDATE management_networks SET widened_at = NULL`)
			p.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES ('acme', $1, $2, $3::text::inet, $2::text::macaddr, 'read', $4, 'ann')
				ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET wanted = 'read', chosen_at = EXCLUDED.chosen_at`, network, extreme+"31", to, p.clock.now())
			want := []string{"10.0.0.152", "10.0.0.52", to}
			slices.Sort(want)
			p.is("somebody wants it read there", want...)
		})
	}
}

// A person has made two devices one, and each is in another network. One of them was left alone, so nothing goes to the other either, although
// somebody wanted that one read before. A newer word there settles it.
func TestIntegrationLeftAloneAsAWholeElsewhere(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.set.Cidr = "10.0.0.0/25"
	p.save(true)
	second := call(t, p.b.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.128/25", AddressSpaceId: "lan", LoginIds: p.set.GetLoginIds(), EyeIds: []string{"east"}, ReadV2CByItself: true,
	}}).GetNetwork().GetManagementNetworkId()
	p.exec(`UPDATE management_networks SET widened_at = NULL`)
	left := p.there("21", extreme+"21", "", true)
	p.there("152", extreme+"52", "", true)
	p.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT org_id, mac, device_id FROM bindings ON CONFLICT DO NOTHING`)
	read := func(at time.Time) {
		p.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES ('acme', $1, $2, '10.0.0.152', $2::text::macaddr, 'read', $3, 'ann')
			ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET chosen_at = EXCLUDED.chosen_at`, second, extreme+"52", at)
	}
	read(p.clock.now().Add(-time.Hour))
	call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), Leave: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: left, Mac: extreme + "21"}}})
	call(t, p.as("acme-member").same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "there-152", OtherDeviceId: "there-21"})
	p.exec(`DELETE FROM classify_queue`)
	p.is("one of them was left alone in the other network")
	p.clock.advance(time.Minute)
	read(p.clock.now())
	p.is("somebody wants the other one read since", "10.0.0.152")
}

// The list says of gear that has its turn soon that it takes nobody for that, and only of that.
func TestIntegrationWhatIsSaidOfItsTurn(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.srv.cfg.FirstLooks = 1
	p.there("31", extreme+"31", "", true)
	p.there("32", extreme+"32", "", true)
	p.there("33", cisco+"33", "", false)  // its maker makes much else
	p.there("34", extreme+"34", "", true) // a visitor's
	p.exec(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at) VALUES ('acme', 'v', 'lan', '10.0.0.34/32', '{}', false, false, now())`)
	const soon, press = "its turn is soon", "somebody has to say that it may be read"
	says := func(what string, want map[string]string) {
		t.Helper()
		list := call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network})
		got := map[string]string{}
		for _, g := range list.GetGear() {
			got[strings.TrimPrefix(g.GetIpAddresses()[0], "10.0.0.")] = g.GetWhy()
		}
		for x, words := range want {
			if !strings.Contains(got[x], words) {
				t.Errorf("%s: of %s, the list says %q, want %q", what, x, got[x], words)
			}
		}
		if by := strings.Contains(list.GetCannotRead(), "is read by itself"); by != p.set.GetReadV2CByItself() {
			t.Errorf("%s: of the network, it says %q", what, list.GetCannotRead())
		}
	}
	p.save(false)
	says("it takes a press", map[string]string{"31": press, "32": press, "33": press, "34": press})
	p.save(true)
	says("it goes by itself", map[string]string{"31": soon, "32": soon, "33": press, "34": press})
	p.is("one at a time", "10.0.0.31")
	says("the first one has its turn", map[string]string{"32": soon, "33": press, "34": press})
}

// If nothing in a network answers its community string, it's probably the wrong one, and it isn't sent to everybody else there right away.
// Once somebody enters another one, all of them are asked again.
func TestIntegrationAWrongCommunityString(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.srv.cfg.FirstLooks = nobodyAnswers
	var first []string
	for x := 11; x < 11+nobodyAnswers+2; x++ {
		at := p.there(fmt.Sprint(x), fmt.Sprintf("%s%02x", extreme, x), "", false)
		if len(first) < nobodyAnswers {
			first = append(first, at)
		}
	}
	p.save(true)
	p.is("the first ones", first...)
	p.clock.advance(6 * time.Minute)
	for x := 11; x < 11+nobodyAnswers; x++ {
		p.silentNow(fmt.Sprint(x))
	}
	p.is("nobody has answered")
	for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		if g.GetIpAddresses()[0] == "10.0.0.21" && (g.GetNextTryAt() == nil || g.GetNeedsPerson() || g.GetScheduled()) {
			t.Errorf("the next one doesn't say that it's asked by itself after an hour: %v", g)
		}
	}
	p.clock.advance(50 * time.Minute)
	p.is("within the hour")
	p.clock.advance(11 * time.Minute)
	p.is("after an hour", "10.0.0.21", "10.0.0.22")
	p.exec(`DELETE FROM infrastructure_devices`)
	p.exec(`UPDATE snmp_logins SET entered_at = $1`, p.clock.now())
	// Those that nobody has asked before come first.
	p.is("somebody has entered another one", append(slices.Clone(first[:nobodyAnswers-2]), "10.0.0.21", "10.0.0.22")...)
}

// A switch is gone, its announcement is still remembered, and a laptop that nobody can tell anything about has its address. It gets nothing, and
// the list says why. Once the switch is back, it's read without anybody saying so. A switch that announces itself by the MAC address of its
// chassis, and has another one where it's managed, doesn't wait at all.
func TestIntegrationAnnouncedByWhoeverIsThere(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	at := p.there("61", unheard+"61", "", true)
	p.exec(`UPDATE bindings SET mac = '00:03:93:00:53:61' WHERE ip = $1`, at)
	p.there("62", cisco+"62", "", true)
	p.exec(`UPDATE eye_neighbors SET mac = '00:00:0c:00:53:10' WHERE neighbor = 'there-62'`)
	p.there("63", unheard+"63", "", true) // in the inventory, it's known by both
	p.exec(`UPDATE eye_neighbors SET mac = '00:00:5e:00:53:63' WHERE neighbor = 'there-63'`)
	// The same announcement without ownership of the management MAC cannot
	// identify whoever is at the old address now.
	p.there("64", unheard+"64", "", true)
	p.exec(`UPDATE eye_neighbors SET mac = '00:00:5e:00:53:64' WHERE neighbor = 'there-64'`)
	p.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES
		('acme', '00:00:5e:00:53:63', '', 'there-63', ''),
		('acme', $1::text::macaddr, 'lan', 'there-63', ''),
		('acme', '00:00:5e:00:53:64', '', 'there-64', '')`, unheard+"63")
	p.save(true)
	p.is("the switch is gone", "10.0.0.62", "10.0.0.63")
	for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		if g.GetIpAddresses()[0] == at && (g.GetWhy() != somethingElse || g.GetHelp() == "") {
			t.Errorf("of the laptop, the list says %v", g)
		}
	}
	p.exec(`UPDATE bindings SET mac = $2 WHERE ip = $1`, at, unheard+"61")
	p.is("it's back", at, "10.0.0.62", "10.0.0.63")
}

// A network has two logins for SNMPv3 and a community string. One of the two is paused, and a switch says nothing to the other one. The string isn't
// encrypted, so it only follows once the switch has had both.
func TestIntegrationNoCommunityStringBeforeAPausedLogin(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	var logins []string
	for _, user := range []string{"first", "second"} {
		logins = append(logins, call(t, p.b.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: user, Access: v3(user)}).GetLogin().GetLoginId())
	}
	p.set.LoginIds = append(logins, p.login)
	p.save(true)
	p.exec(`UPDATE management_networks SET reads_since = $1`, p.clock.now())
	ip, until := p.there("31", extreme+"31", "switch", true), p.clock.now().Add(time.Hour)
	p.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', $1, 'east', $2, 3, $3, $3, $3)`, ip, []byte(engineNo(1)), p.clock.now())
	p.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, p.network, logins[0], p.clock.now(), until)
	gets := func(what, want string) {
		t.Helper()
		if err := p.srv.TendGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := "nothing"
		for _, d := range p.east.config().GetInfrastructureDevices() {
			if c := d.GetCredentials(); c.GetCommunity() != nil {
				got = "the community string"
			} else if c != nil {
				got = c.GetUser().GetName()
			}
		}
		if got != want {
			t.Errorf("%s, it gets %s, want %s", what, got, want)
		}
	}
	silent := func() {
		p.exec(`UPDATE gear_tries SET state = 'silent', ended_at = $1 WHERE state = 'trying'`, p.clock.now())
		p.clock.advance(betweenTries + time.Minute)
	}
	gets("while the first login is paused", "second")
	silent()
	gets("it hasn't had the first one yet", "nothing")
	g := call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear()[0]
	if g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || g.GetWhy() != "it hasn't answered with the login second, so first is next once that isn't paused any more" || !g.GetNextTryAt().AsTime().Equal(until) {
		t.Errorf("it's %v because %q, until %v", g.GetState(), g.GetWhy(), g.GetNextTryAt().AsTime())
	}
	p.clock.advance(time.Hour)
	gets("the pause is over", "first")
	silent()
	gets("it has had both", "the community string")
}
