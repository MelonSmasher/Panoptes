//go:build integration

package api

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// While a login is being changed, each device is still read with the old one until it has answered to the new one. That it's read well then says
// nothing for the new one, and that's what a network would send.

// changesLogin enters another passphrase for the login that all of them share.
func (y *yard) changesLogin() {
	y.t.Helper()
	other := longV3()
	other.GetUser().AuthPassphrase += ", and another one"
	call(y.t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: other})
}

// takesLogin says that a device has answered its eye with the new one.
func (y *yard) takesLogin(id string) {
	y.t.Helper()
	change := y.one(`SELECT coalesce(login_change_id, '') FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, id)
	if change == "" {
		y.t.Fatal("its login isn't being changed")
	}
	eye := y.one(`SELECT poller_eye_id FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id)
	y.mustHear("acme", eye, beat(nil, func(h *eyev1.Heartbeat) {
		h.LoginChanges = []*eyev1.LoginChange{{InfrastructureDeviceId: id, ChangeId: change, Worked: true}}
	}))
	if left := y.one(`SELECT coalesce(login_change_id, '') FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, id); left != "" {
		y.t.Fatal("it still counts as one that waits for its new login")
	}
}

// hasWest adds a second eye.
func (y *yard) hasWest() {
	y.t.Helper()
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	y.enrolled("acme", "west")
	y.exec(`UPDATE eye_keys SET approved = true`)
}

func (y *yard) readByWest(id string) {
	y.t.Helper()
	y.exec(`UPDATE infrastructure_devices SET poller_eye_id = 'west' WHERE infrastructure_device_id = $1`, id)
	y.exec(`UPDATE collection_coverage SET eye_id = 'west' WHERE target = $1`, id)
}

func TestIntegrationALoginThatChangesMakesNoNetwork(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.changesLogin()
	y.tend()
	y.are("while it's still read with the old one")
	y.takesLogin(id)
	y.tend()
	y.are("once it has answered to the new one", "10.0.0.0/24 with Gear because of sw-one")
}

// The switch vouches for the login in the rest of its network. It can't do that for one that it hasn't answered to yet.
func TestIntegrationALoginThatChangesIsntTriedOnOthers(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	y.are("before", "10.0.0.0/24 with Gear because of sw-one")
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.changesLogin()
	y.tend()
	y.tries("while it's still read with the old one")
	y.are("while it's still read with the old one", "10.0.0.0/24 with Gear because of sw-one")
	y.takesLogin(id)
	y.tend()
	y.tries("once it has answered to the new one", "10.0.0.2")
}

// Two switches share a login, and each has an eye of its own. One takes the new login days before the other. Their network keeps both eyes for all
// that time, and also right after each of them has taken it, before it's read again.
func TestIntegrationALoginThatChangesKeepsItsNetwork(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	y.hasWest()
	one, two := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true), y.byHand("sw-two", "10.0.0.2", y.sharedGear(), true)
	y.readByWest(two)
	y.tend()
	is := func() string {
		return y.one(`SELECT (SELECT string_agg(eye_id, ' ' ORDER BY eye_id) FROM management_network_eyes) || ', changes in the log: ' || (SELECT count(*) FROM audit_log WHERE action LIKE 'management_network.%')`)
	}
	before := is()
	if !strings.HasPrefix(before, "east west,") {
		t.Fatalf("the network is %s", before)
	}
	y.changesLogin()
	for _, step := range []struct {
		what string
		do   func()
	}{
		{"while both change", func() {}},
		{"once one has taken it", func() { y.takesLogin(one) }},
		{"days later", func() { y.clock.advance(time.Minute) }},
		{"once both have", func() { y.takesLogin(two) }},
	} {
		step.do()
		y.tend()
		if got := is(); got != before {
			t.Errorf("%s, the network is %s, want %s", step.what, got, before)
		}
	}
}

// Another eye reads a switch from now on, while its login is being changed. That eye doesn't get to try the new one on the rest of the network.
func TestIntegrationALoginThatChangesAddsNoEye(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	y.hasWest()
	y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	two := y.byHand("sw-two", "10.0.0.2", y.sharedGear(), true)
	y.tend()
	eyes := func(what, want string) {
		t.Helper()
		y.tend()
		if got := y.one(`SELECT string_agg(eye_id, ' ' ORDER BY eye_id) FROM management_network_eyes`); got != want {
			t.Errorf("%s, the network has the eyes %s, want %s", what, got, want)
		}
	}
	y.changesLogin()
	y.readByWest(two)
	eyes("while it's still read with the old one", "east")
	y.takesLogin(two)
	eyes("once it has answered to the new one", "east west")
}

// A network takes over what was set up by hand in it, with a first look of its own. During the change, that would send the new login a second time.
func TestIntegrationALoginThatChangesIsntHandedOver(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	y.exec(`UPDATE infrastructure_devices SET hand_over_at = NULL`)
	y.changesLogin()
	planned := func() string {
		return y.one(`SELECT (hand_over_at IS NOT NULL)::text FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id)
	}
	y.clock.advance(time.Minute)
	y.tend()
	if planned() != "false" {
		t.Error("it's to be handed over while its login is being changed")
	}
	y.takesLogin(id)
	y.clock.advance(time.Minute)
	y.tend()
	if planned() != "true" {
		t.Error("it isn't handed over after the change")
	}
}

// Five others have turned the new login down, so it's paused. An access point that has signed with the old one turns up at another address. That it
// has signed doesn't end the pause for the new one, until it has answered to that.
func TestIntegrationALoginThatChangesStaysPaused(t *testing.T) {
	t.Parallel()
	for what, takes := range map[string]bool{"before it has answered to the new one": false, "after it": true} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
			y.exec(`UPDATE infrastructure_snmp SET engine_id = $1`, []byte(engineNo(1)))
			y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1'`)
			y.exec(`UPDATE infrastructure_state SET addresses_at = NULL`) // or it's known that this isn't one of its own
			y.exec(`DELETE FROM gear_choices`)                            // a press would end the pause as well
			y.changesLogin()
			if takes {
				y.takesLogin(id)
			}
			y.clock.advance(3 * time.Hour)
			y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, y.id, y.login, y.clock.now(), y.clock.now().Add(time.Hour))
			y.there(1, "10.0.0.7", true)
			y.answers("10.0.0.7", engineNo(1))
			y.tend()
			if takes {
				y.tries(what, "10.0.0.7")
			} else {
				y.tries(what)
			}
		})
	}
}

// A network was made because of two switches, and has the login of each. That of sw-one is being changed, and it turns up at another address. The
// login of the other one is none of its business, and nobody says that it has refused any.
func TestIntegrationALoginThatChangesNextToAnotherOne(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	one := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.byHand("sw-two", "10.0.0.2", v3("another"), true)
	y.tend()
	networks := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()
	if len(networks) != 1 || len(networks[0].GetLogins()) != 2 {
		t.Fatalf("the networks are %v, so this shows nothing", y.made())
	}
	y.id = networks[0].GetManagementNetworkId()
	y.exec(`UPDATE infrastructure_snmp SET engine_id = $2 WHERE infrastructure_device_id = $1`, one, []byte(engineNo(1)))
	y.changesLogin()
	y.there(1, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.tries("while its login is being changed")
	y.state("while its login is being changed", "10.0.0.9", apiv1.GearState_GEAR_STATE_LEFT_ALONE, "it looks like sw-one, whose login is being changed")
}
