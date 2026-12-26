//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// aloneYard is a yard where nobody has added a network.
func aloneYard(t *testing.T) *yard {
	t.Helper()
	return aloneYardOn(t, dbtest.New(t))
}

func aloneYardOn(t *testing.T, d *dbtest.DB) *yard {
	t.Helper()
	y := newYardOn(t, d)
	call(t, y.s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: y.id})
	return y
}

// hasRange has an eye look at a range.
func (y *yard) hasRange(cidr string) {
	y.t.Helper()
	y.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', $1, 'east', 'hq', 'lan', 'attached', $2, 'eth0')`, "r-"+strings.NewReplacer(".", "-", "/", "-").Replace(cidr), cidr)
}

// byHand sets a device up, and has its eye read it, or fail to.
func (y *yard) byHand(name, ip string, access *apiv1.SnmpAccess, works bool) string {
	y.t.Helper()
	y.exec(`UPDATE sessions SET confirmed_at = $1`, y.clock.now()) // whoever enters one has just given their password
	id := call(y.t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, ip), Access: access}).GetDevice().GetInfrastructureDeviceId()
	y.reads(id, works)
	return id
}

func (y *yard) reads(id string, works bool) {
	y.t.Helper()
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error)
		VALUES ('acme', 'east', 'snmp_system', 'device', $1, $2, $2, $2, $3, CASE WHEN $3 THEN '' ELSE 'timeout: no answer' END)
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_ok = EXCLUDED.last_ok, last_error = EXCLUDED.last_error`, id, y.clock.now(), works)
}

// networks are those with gear: where, with which logins, and because of what.
func (y *yard) made() []string {
	y.t.Helper()
	var all []string
	for _, m := range call(y.t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks() {
		var logins, because []string
		for _, l := range m.GetLogins() {
			logins = append(logins, l.GetName())
		}
		for _, d := range m.GetBecause() {
			because = append(because, d.GetName())
		}
		line := m.GetSettings().GetCidr() + " with " + strings.Join(logins, "+") + " because of " + strings.Join(because, "+")
		if m.GetSettings().GetReadV2CByItself() {
			line += ", over SNMPv2c"
		}
		if m.GetReadsByItselfSince() == nil {
			line += ", waits"
		}
		if m.GetLeftAloneAt() != nil {
			line += ", left alone"
		}
		all = append(all, line)
	}
	slices.Sort(all)
	return all
}

func (y *yard) are(what string, want ...string) {
	y.t.Helper()
	if got := y.made(); !slices.Equal(got, want) {
		y.t.Errorf("%s, the networks are\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Where gear was set up by hand and is read, its network looks for more with the same login, and nobody has to press for that.
func TestIntegrationNetworksByThemselves(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	shared := &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: y.login}}
	y.hasRange("10.0.0.0/24")
	y.hasRange("10.4.0.0/16")
	one := y.byHand("sw-one", "10.0.0.1", shared, false)
	y.tend()
	y.are("while its login hasn't worked")
	y.reads(one, true)
	y.byHand("sw-far", "10.4.7.1", shared, true)   // its range is too large
	y.byHand("sw-other", "10.9.0.1", shared, true) // in no range
	y.tend()
	y.are("once it has", "10.0.0.0/24 with Gear because of sw-one", "10.4.7.0/24 with Gear because of sw-far")
	y.tend()
	y.are("in the next round", "10.0.0.0/24 with Gear because of sw-one", "10.4.7.0/24 with Gear because of sw-far")

	// One with a community string of its own shares it from then on, and that's sent to what's found there.
	y.hasRange("10.0.8.0/22")
	y.byHand("sw-old", "10.0.9.1", v2c("for reading", nil), true)
	y.exec(`UPDATE infrastructure_snmp SET withheld = ''`)
	y.tend()
	y.are("with SNMPv2c", "10.0.0.0/24 with Gear because of sw-one", "10.0.8.0/22 with Network gear because of sw-old, over SNMPv2c", "10.4.7.0/24 with Gear because of sw-far")

	// It's looked after since: its network's login is tried on it, next to its own.
	y.clock.advance(time.Minute)
	y.tend()
	if got := y.one(`SELECT count(*)::text FROM infrastructure_devices WHERE hand_over_at IS NOT NULL AND name IN ('sw-one', 'sw-far')`); got != "2" {
		t.Errorf("%s of the two are looked after", got)
	}
}

// Gear with a login of its own shares one from then on, with whatever has the same. A login that nothing takes isn't compared: anybody with a
// session can make one, and would see here whether it's the right one.
func TestIntegrationSharedByItself(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "A guess", Access: v3("reader")})
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		y.byHand("sw "+ip, ip, v3("reader"), true)
	}
	y.byHand("sw-other", "10.0.0.4", v3("another"), true)
	y.tend()
	y.are("with two logins among four", "10.0.0.0/24 with Network gear+Network gear 2 because of sw 10.0.0.1+sw 10.0.0.2+sw 10.0.0.3+sw-other")
	for _, l := range call(t, y.s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins() {
		if want := map[string]int{"Gear": 0, "A guess": 0, "Network gear": 3, "Network gear 2": 1}[l.GetName()]; len(l.GetDevices()) != want {
			t.Errorf("%s is taken by %d devices, want %d", l.GetName(), len(l.GetDevices()), want)
		}
	}
}

// What was only found by itself is no reason to look anywhere else, or a login would go from network to network.
func TestIntegrationWhatWasFoundIsNoReason(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	id := y.byHand("sw-found", "10.0.0.1", &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: y.login}}, true)
	y.exec(`UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = $1`, id)
	y.tend()
	y.are("with gear that was found")
	y.exec(`UPDATE infrastructure_devices SET was_by_hand = true WHERE infrastructure_device_id = $1`, id)
	y.tend()
	y.are("once it's one that was set up by hand", "10.0.0.0/24 with Gear because of sw-found")
}

// A network that somebody has left alone stays so: nothing is looked for there, what was found there isn't read, and what was set up by hand is.
func TestIntegrationANetworkLeftAlone(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	shared := &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: y.login}}
	y.hasRange("10.0.0.0/24")
	hand := y.byHand("sw-hand", "10.0.0.1", shared, true)
	found := y.byHand("sw-found", "10.0.0.2", shared, true)
	y.exec(`UPDATE infrastructure_devices SET by_network = true, was_by_hand = (infrastructure_device_id = $1)`, hand)
	y.tend()
	y.are("before", "10.0.0.0/24 with Gear because of sw-hand")
	id := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0].GetManagementNetworkId()
	gets := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, d := range y.east.config().GetInfrastructureDevices() {
			if d.GetCredentials() != nil {
				got = append(got, map[string]string{hand: "sw-hand", found: "sw-found"}[d.GetInfrastructureDeviceId()])
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s, the eye has the logins of %q, want %q", what, got, want)
		}
	}
	y.exec(`UPDATE infrastructure_devices SET device_id = NULL`)
	gets("before", "sw-found", "sw-hand")
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: true})
	gets("left alone", "sw-hand")
	y.tend()
	y.tend()
	y.are("left alone", "10.0.0.0/24 with Gear because of sw-hand, waits, left alone")
	if d := y.east.config(); len(d.GetEngineDiscoveries()) != 0 {
		t.Error("its eye still asks there who takes SNMPv3")
	}
	for _, d := range call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if d.GetSettings().GetName() == "sw-found" && (d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF || d.GetMessage() != "Its network is left alone.") {
			t.Errorf("what was found is %v: %q", d.GetState(), d.GetMessage())
		}
	}
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id})
	gets("looked at again", "sw-found", "sw-hand")
	// Somebody has said so with the password, so it doesn't go by sw-hand any more.
	y.are("looked at again", "10.0.0.0/24 with Gear because of ")
}

// A login and its networks are saved together, or not at all, and looked at right away.
func TestIntegrationAddNetworks(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	add := func(access *apiv1.SnmpAccess, cidrs ...string) *apiv1.AddManagementNetworksRequest {
		req := &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_NewLogin_{NewLogin: &apiv1.AddManagementNetworksRequest_NewLogin{Name: "Office", Access: access}}}
		for _, c := range cidrs {
			req.Networks = append(req.Networks, &apiv1.AddManagementNetworksRequest_Network{Cidr: c, AddressSpaceId: "lan"})
		}
		return req
	}
	refused(t, "one of them on the internet", y.s.AddManagementNetworks, add(longV3(), "10.0.0.0/24", "192.88.99.0/24"), connect.CodeInvalidArgument, "192.88.99.0/24")
	refused(t, "none", y.s.AddManagementNetworks, add(longV3()), connect.CodeInvalidArgument, "choose the networks")
	y.are("after that")
	if n := len(call(t, y.s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()); n != 1 {
		t.Errorf("there are %d logins, though nothing was saved", n)
	}
	open := v3("reader")
	open.GetUser().PrivProtocol, open.GetUser().PrivPassphrase = "none", ""
	got := call(t, y.s.AddManagementNetworks, add(open, "10.0.0.0/24", "10.0.5.0/24")).GetNetworks()
	if len(got) != 2 || got[0].GetEyes()[0].GetId() != "east" || got[0].GetReadsByItselfSince() == nil {
		t.Errorf("what was added is %v", got)
	}
	y.are("with a login that isn't encrypted", "10.0.0.0/24 with Office because of ", "10.0.5.0/24 with Office because of ")
	if n := len(y.east.config().GetEngineDiscoveries()); n != 2 {
		t.Errorf("its eye asks in %d networks", n)
	}
	// What's changed later goes on, and doesn't wait for anybody.
	set := got[0].GetSettings()
	set.LoginIds = append(set.LoginIds, y.login)
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: got[0].GetManagementNetworkId(), Settings: set})
	y.are("with one more login", "10.0.0.0/24 with Office+Gear because of ", "10.0.5.0/24 with Office because of ")
}

// Somebody can have left a network alone since the backup, or taken a login away. So for an hour after a restore, no login goes to new gear by
// itself, and then all goes on, also the community string that the restore has stopped.
func TestIntegrationAnHourAfterARestore(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := aloneYardOn(t, d)
	y.hasRange("10.0.0.0/24")
	old := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old", Access: v2c("for reading", nil)}).GetLogin().GetLoginId()
	add := func(login string, cidrs ...string) {
		req := &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: login}}
		for _, c := range cidrs {
			req.Networks = append(req.Networks, &apiv1.AddManagementNetworksRequest_Network{Cidr: c, AddressSpaceId: "lan"})
		}
		call(t, y.s.AddManagementNetworks, req)
	}
	add(old, "10.0.1.0/24", "10.0.2.0/24")
	add(y.login, "10.0.3.0/24", "10.0.5.0/24")
	found := y.byHand("sw-found", "10.0.5.1", y.sharedGear(), true)
	y.exec(`UPDATE infrastructure_devices SET by_network=true WHERE infrastructure_device_id=$1`, found)
	waits := y.settings("10.0.4.0/24") // from before, and nobody has pressed
	waits.LoginIds = []string{old}
	call(t, y.s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: waits})
	for _, m := range call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks() {
		if m.GetSettings().GetCidr() == "10.0.2.0/24" {
			call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: m.GetManagementNetworkId(), Alone: true})
		}
	}
	y.byHand("sw-one", "10.0.0.1", &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: y.login}}, true)
	y.exec(`UPDATE management_networks SET reads_since = NULL, v2c_sent_by_itself_since = NULL`) // as restore.sh does
	if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $1)`, y.clock.now()); err != nil {
		t.Fatal(err)
	}
	alone, waiting := "10.0.2.0/24 with Old because of , waits, left alone", "10.0.4.0/24 with Old because of , waits"
	// A decision during the grace period must also reach the eye immediately.
	id := y.one(`SELECT management_network_id FROM management_networks WHERE cidr='10.0.5.0/24'`)
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: false})
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: true})
	stopped := "10.0.5.0/24 with Gear because of , waits, left alone"
	check := func() {
		t.Helper()
		for _, device := range y.east.config().GetInfrastructureDevices() {
			if device.GetInfrastructureDeviceId() == found && device.GetCredentials() != nil {
				t.Error("the eye still reads the stopped network")
			}
		}
	}
	check()
	y.clock.advance(50 * time.Minute)
	y.tend()
	y.are("within the hour", "10.0.1.0/24 with Old because of , waits", alone, "10.0.3.0/24 with Gear because of , waits", waiting, stopped)
	check()
	y.clock.advance(15 * time.Minute)
	y.tend()
	y.are("after it", "10.0.0.0/24 with Gear because of sw-one", "10.0.1.0/24 with Old because of , over SNMPv2c", alone, "10.0.3.0/24 with Gear because of ", waiting, stopped)
	check()
}
