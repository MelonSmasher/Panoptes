//go:build integration

package api

import (
	"fmt"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// That two are one device takes no password, so nothing gets a login for it: neither while it stands, nor right after somebody
// has taken it back. Where an eye sees a MAC address that a device lists itself, it's still worth a look.
func TestIntegrationWhatPeopleMakeOneGetsNoLogin(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		n     int // the one that the other is made one with
		is    func(*yard)
		heard bool // the other one is announced as a switch
	}{
		"with one that its network looks after": {n: 1, is: func(*yard) {}},
		"with one that was set by hand": {n: 1, is: func(y *yard) {
			y.exec(`UPDATE infrastructure_devices SET by_network = false`)
		}},
		"with one that nobody reads":                {n: 2, is: func(*yard) {}},
		"with one that nobody reads, and announced": {n: 2, is: func(*yard) {}, heard: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1'`)
			y.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'dev-1'`)
			c.is(y)
			y.there(2, "10.0.0.2", true) // it doesn't answer over SNMPv3
			if c.heard {
				y.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
					VALUES ('acme', 'east', 'eno2', 'lldp', 'sw-2', '1', '00:00:5e:00:02:01', 'sw-2', '{bridge}', '{10.0.0.2}', $1, $1)`, y.clock.now())
			}
			y.there(9, "10.0.0.9", false)
			y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:01:01', 'dev-1'), ('acme', '00:00:5e:00:02:01', 'dev-2'), ('acme', '00:00:5e:00:09:01', 'dev-9') ON CONFLICT DO NOTHING`)
			y.answers("10.0.0.9", engineNo(9))
			y.tend()
			y.tries("nothing says that it's gear")

			editor := y.as("acme-member").same()
			with := map[int]string{1: "dev-1", 2: "dev-2"}[c.n]
			made := call(t, editor.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: with, OtherDeviceId: "dev-9"})
			later := func(what string, want ...string) {
				t.Helper()
				y.clock.advance(time.Minute)
				y.answered()
				y.answers("10.0.0.9", engineNo(9))
				y.tend()
				y.tries(what, want...)
			}
			later("somebody has made it one with another")
			if g := y.gear("10.0.0.9"); sure(g) || g.GetState() == apiv1.GearState_GEAR_STATE_READ {
				t.Errorf("in the list, it's %v", g)
			}
			y.exec(`DELETE FROM classify_queue`)
			later("it has been worked out what the two of them are together")

			call(t, editor.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: made.GetDecisionId()})
			// What it's known as is from when they were one.
			y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'dev-9', 'WAP', 'WAP', 0.85, 'r', '{}', 1, $1)
				ON CONFLICT (org_id, device_id) DO UPDATE SET type = 'WAP', network_type = 'WAP'`, y.clock.now())
			later("that was taken back")
			y.exec(`DELETE FROM classify_queue`)
			later("it's one by itself", "10.0.0.9")
		})
	}
}

// The same for a community string that's sent by itself.
func TestIntegrationWhatPeopleMakeOneGetsNoCommunityString(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.there("24", unheard+"24", "switch", false) // only what it looks like, which isn't enough
	p.there("23", cisco+"23", "", false)         // its maker makes much else
	p.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '` + unheard + `24', 'there-24'), ('acme', '` + cisco + `23', 'there-23') ON CONFLICT DO NOTHING`)
	p.save(true)
	p.is("neither is enough")
	editor := p.as("acme-member").same()
	made := call(t, editor.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "there-24", OtherDeviceId: "there-23"})
	p.clock.advance(time.Minute)
	p.is("somebody has made them one")
	p.exec(`DELETE FROM classify_queue`)
	p.is("it has been worked out what they are together")
	call(t, editor.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: made.GetDecisionId()})
	p.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'there-23', 'switch', 'switch', 0.85, 'r', '[]', 1, $1)
		ON CONFLICT (org_id, device_id) DO UPDATE SET type = 'switch', network_type = 'switch'`, p.clock.now())
	p.is("that was taken back")
	p.exec(`DELETE FROM classify_queue`)
	p.is("it's one by itself", "10.0.0.23")
}

// What somebody has only said to be a switch is in the list, and that alone never has anything sent to it. It turns up after the
// press, so nobody has left it out.
func TestIntegrationWhatIsOnlyChosenIsNeverTried(t *testing.T) {
	t.Parallel()
	choose := func(f *fixture, id string) {
		call(t, f.as("acme-member").devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: id, Type: new("switch")})
	}
	only := func(what string, g *apiv1.Gear) {
		t.Helper()
		if m := g.GetMarks(); len(m) != 1 || m[0] != apiv1.GearMark_GEAR_MARK_CHOSEN {
			t.Errorf("%s: it has the marks %v", what, m)
		}
	}
	y := newYard(t)
	y.first()
	y.there(9, "10.0.0.9", false)
	y.answers("10.0.0.9", engineNo(9))
	choose(y.fixture, "dev-9")
	y.tend()
	y.tries("over SNMPv3")
	only("over SNMPv3", y.gear("10.0.0.9"))

	p := newItself(t)
	p.there("24", unheard+"24", "", false)
	p.save(true)
	choose(p.fixture, "there-24")
	p.is("over SNMPv2c")
	for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		only("over SNMPv2c", g)
	}
}

// Whoever leaves something alone means all of it: also an address of it that has only been made one with it since, and that says
// itself that it's a switch. That one address is to be read says nothing about the others.
func TestIntegrationWhatPeopleMakeOneIsLeftAloneAsAWhole(t *testing.T) {
	t.Parallel()
	says := func(f *fixture, id, ip string) {
		f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
			VALUES ('acme', 'east', 'eno2', 'lldp', $1, '1', (SELECT mac FROM bindings WHERE ip = $2::inet AND closed_at IS NULL), $1, '{bridge}', ARRAY[$2::inet], $3, $3)`, id, ip, f.clock.now())
	}
	for _, c := range []struct {
		name        string
		left, other int
		stays       int
		unseen      bool // nobody knew its MAC address when it was left alone
	}{
		{"the first one, by its MAC address", 8, 9, 8, false},
		{"the second one, by its MAC address", 9, 8, 8, false},
		{"the first one, by its address", 8, 9, 8, true},
		{"the second one, by its address", 9, 8, 8, true},
		{"the one that becomes a part of the other", 8, 9, 9, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1'`)
			y.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'dev-1'`)
			at := func(n int) string { return fmt.Sprintf("10.0.0.%d", n) }
			dev := func(n int) string { return fmt.Sprintf("dev-%d", n) }
			turnsUp := func(n int) {
				y.there(n, at(n), true)
				y.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT org_id, mac, device_id FROM bindings WHERE device_id = $1 ON CONFLICT DO NOTHING`, dev(n))
				says(y.fixture, dev(n), at(n))
				y.answers(at(n), engineNo(n))
			}
			turnsUp(c.left)
			if c.unseen {
				y.exec(`UPDATE bindings SET mac = NULL WHERE device_id = $1`, dev(c.left))
			}
			y.press(y.list(), at(c.left))
			about := y.one(`SELECT about FROM gear_choices WHERE wanted = 'leave'`)
			if (about == at(c.left)) != c.unseen {
				t.Errorf("what's left alone is remembered as %s", about)
			}
			y.exec(`UPDATE bindings SET mac = $2::text::macaddr WHERE device_id = $1`, dev(c.left), macs(c.left)[1:18])

			turnsUp(c.other)
			part := c.left + c.other - c.stays
			call(t, y.as("acme-member").same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: dev(c.stays), OtherDeviceId: dev(part)})
			later := func(what string, want ...string) {
				t.Helper()
				y.clock.advance(time.Minute)
				y.answered()
				y.answers(at(8), engineNo(8))
				y.answers(at(9), engineNo(9))
				y.tend()
				y.tries(what, want...)
			}
			later("one of them was left alone")
			y.exec(`DELETE FROM classify_queue`)
			later("it has been worked out what they are together")
			for _, n := range []int{8, 9} {
				if g := y.gear(at(n)); g.GetState() != apiv1.GearState_GEAR_STATE_NOT_WANTED || g.GetTicked() {
					t.Errorf("in the list, %s is %v", at(n), g)
				}
			}
			// An administrator looks at the list, and has one of them read all the same.
			y.press(y.list(), at(c.other))
			y.answered()
			y.tries("the other one is to be read", at(c.other))
			// Leaving the first one alone once more is newer than that, and means the other one too.
			y.ends(at(c.other), "dropped")
			y.clock.advance(time.Minute)
			y.exec(`UPDATE gear_choices SET chosen_at = $1 WHERE wanted = 'leave'`, y.clock.now())
			later("the first one is left alone again")
			y.press(y.list(), at(c.other))
			y.answered()
			y.tries("the other one is to be read again", at(c.other))
			// Then a login can go somewhere new, so that doesn't count any more. That the first one is to be left alone does.
			y.ends(at(c.other), "dropped")
			y.exec(`UPDATE management_networks SET widened_at = $1`, y.clock.now())
			later("the network has been changed since")
			if g := y.gear(at(c.other)); g.GetState() != apiv1.GearState_GEAR_STATE_NOT_WANTED {
				t.Errorf("after that, %s is %v", at(c.other), g)
			}
		})
	}

	// The same for a community string that's sent by itself.
	p := newItself(t)
	left := p.there("21", extreme+"21", "", true)
	p.there("22", extreme+"22", "", true)
	p.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT org_id, mac, device_id FROM bindings ON CONFLICT DO NOTHING`)
	call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), Leave: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: left, Mac: extreme + "21"}}})
	call(t, p.as("acme-member").same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "there-22", OtherDeviceId: "there-21"})
	p.exec(`DELETE FROM classify_queue`)
	p.save(true)
	p.is("one of them was left alone, and it's asked over SNMPv2c")
}
