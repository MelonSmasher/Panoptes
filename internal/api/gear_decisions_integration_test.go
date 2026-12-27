//go:build integration

package api

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

func (y *yard) sharedGear() *apiv1.SnmpAccess {
	return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: y.login}}
}

func (y *yard) handToNetwork() string {
	y.t.Helper()
	id := y.byHand("sw-one", "10.0.0.3", y.sharedGear(), true)
	y.there(3, "10.0.0.3", true)
	y.answers("10.0.0.3", engineNo(3))
	y.exec(`UPDATE infrastructure_devices SET device_id='dev-3' WHERE infrastructure_device_id=$1`, id)
	y.exec(`UPDATE infrastructure_snmp SET approved_macs='{00:00:5e:00:03:01}' WHERE infrastructure_device_id=$1`, id)
	y.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs) VALUES('acme',$1,$2,$2,'{SN3}',$3::text::macaddr[])`, id, y.clock.now(), macs(3))
	y.exec(`UPDATE management_networks SET goes_on=true,reads_since=$1,widened_at=$1`, y.clock.now().Add(-time.Minute))
	y.clock.advance(time.Minute)
	y.tend()
	y.says(3, "10.0.0.3", "10.0.0.3")
	y.tend()
	if y.one(`SELECT by_network::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id) != "true" {
		y.t.Fatal("the network did not take over")
	}
	return id
}

func TestIntegrationNetworkDecisionAfterHandover(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"delete", "edit", "leave"} {
		t.Run(what, func(t *testing.T) {
			y := newYard(t)
			y.hasRange("10.0.0.0/24")
			id := y.handToNetwork()
			if got := y.one(`SELECT approved_macs::text FROM infrastructure_snmp WHERE infrastructure_device_id=$1`, id); got != "{00:00:5e:00:03:01}" {
				t.Errorf("approved MACs after handover: %s", got)
			}
			old := y.pressing(y.list())
			switch what {
			case "delete":
				call(t, y.s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: y.id})
			case "edit":
				call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: y.settings("10.0.0.128/25")})
			case "leave":
				req := &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: y.id, Alone: true}
				call(t, y.s.LeaveManagementNetworkAlone, req)
				call(t, y.s.LeaveManagementNetworkAlone, req)
				if rev := y.list().GetNetworkRevision(); rev == old.GetNetworkRevision() {
					t.Error("leaving the network alone did not change its revision")
				}
				refused(t, "older window", y.s.ReadGear, old, connect.CodeAborted, "look at the list again")
				refused(t, "older network settings", y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: y.settings("10.0.0.0/24")}, connect.CodeFailedPrecondition, "left this network alone")
				refused(t, "older asking action", y.s.StartAskingManagementNetwork, &apiv1.StartAskingManagementNetworkRequest{ManagementNetworkId: y.id}, connect.CodeAborted, "look at the list again")
			}
			y.tend()
			if got := y.one(`SELECT by_network::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); got != "false" {
				t.Errorf("still under network control after %s", what)
			}
			if got := y.one(`SELECT count(*)::text FROM management_networks WHERE cidr >>= '10.0.0.3'::inet AND left_alone_at IS NULL`); got != "0" {
				t.Errorf("a network is reading this range again after %s", what)
			}
			if got := y.east.config().GetInfrastructureDevices(); len(got) != 1 || got[0].GetCredentials() == nil {
				t.Errorf("the manual device lost its login after %s", what)
			}
		})
	}
}

func TestIntegrationNetworkDecisionVisitors(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.exec(`UPDATE management_networks SET reads_since=$1,goes_on=true`, y.clock.now())
	for _, n := range []int{2, 3} {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.exec(`INSERT INTO visitor_networks (org_id,visitor_network_id,address_space_id,cidr,vlans,scan,ask_names,marked_at) VALUES('acme','visitors','lan','10.0.0.2/32','{}',false,false,now())`)
	y.tend()
	y.tries("only the non-visitor", "10.0.0.3")
	y.exec(`UPDATE management_networks SET left_alone_at=now()`)
	tries, err := mayuse.Tries(t.Context(), y.pool, "acme", "east")
	if err != nil || len(tries) != 1 || !tries[0].LeftAlone {
		t.Errorf("permission for the pending read: %v, %v", tries, err)
	}
	y.tend()
	if y.one(`SELECT count(*)::text FROM gear_tries WHERE state='trying'`) != "0" {
		t.Error("a left-alone network still has tries")
	}
}

func TestIntegrationNetworkDecisionManualDeletion(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	id := y.byHand("sw-one", "10.0.0.3", y.sharedGear(), true)
	y.there(3, "10.0.0.3", true)
	y.answers("10.0.0.3", engineNo(3))
	y.exec(`UPDATE management_networks SET reads_since=$1,goes_on=true`, y.clock.now())
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	y.tend()
	y.tries("deleted by hand")
	if y.one(`SELECT count(*)::text FROM deleted_gear`) != "1" {
		t.Error("the deletion was forgotten")
	}
}

// A backup brings back a switch that somebody has deleted since. It's in the settings as it was, and no reason to give its login to others there.
// Once somebody adds it again, it is.
func TestIntegrationNetworkDecisionDeletedAndRestored(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := aloneYardOn(t, d)
	added := func(sql, id string) { // the application itself can't change that
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), `UPDATE infrastructure_devices SET created_at = (`+sql+`) WHERE infrastructure_device_id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	y.hasRange("10.0.0.0/24")
	y.hasRange("10.5.0.0/24")
	y.byHand("sw-far", "10.5.0.1", y.sharedGear(), true) // deletions are only kept where there's a network
	y.tend()
	id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.clock.advance(time.Minute)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	far := "10.5.0.0/24 with Gear because of sw-far"
	again := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.exec(`UPDATE deleted_gear SET records = records || $1::text`, again) // as if it were the same entry
	added(`SELECT min(deleted_at) - interval '1 day' FROM deleted_gear`, again)
	y.tend()
	y.are("with an entry from before the deletion", far)
	added(`SELECT max(deleted_at) + interval '1 minute' FROM deleted_gear`, again)
	y.tend()
	y.are("once somebody has added it again", "10.0.0.0/24 with Gear because of sw-one", far)
}

func TestIntegrationNetworkDecisionPrinter(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/22")
	y.there(1, "10.0.0.1", true)
	y.exec(`UPDATE device_types SET type='printer',network_type='printer' WHERE device_id='dev-1'`)
	y.byHand("printer", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	y.are("a printer cannot start a network")
}

func TestIntegrationNetworkDecisionFollowsManualGear(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/22")
	// The unencrypted login comes first by address. The encrypted one should still come first in the network.
	open := v3("plain")
	open.GetUser().PrivProtocol, open.GetUser().PrivPassphrase = "none", ""
	id := y.byHand("sw-open", "10.0.0.2", open, true)
	y.byHand("sw-main", "10.0.0.3", y.sharedGear(), true)
	y.tend()
	all := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()
	if len(all) != 1 || len(all[0].GetLogins()) != 2 || all[0].GetLogins()[0].GetId() != y.login {
		t.Errorf("encrypted login first: %v", all)
	}
	y.exec(`UPDATE ranges SET cidr='10.0.0.0/24' WHERE cidr='10.0.0.0/22'`)
	y.exec(`UPDATE infrastructure_devices SET poller_eye_id=NULL WHERE infrastructure_device_id=$1`, id)
	y.tend()
	got := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0].GetSettings()
	if got.GetCidr() != "10.0.0.0/24" || !slices.Equal(got.GetLoginIds(), []string{y.login}) {
		t.Errorf("after the range shrinks and a login goes away: %v", got)
	}
}

func TestIntegrationNetworkDecisionKeepsV2COff(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := aloneYardOn(t, d)
	old := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old", Access: v2c("for reading", nil)}).GetLogin()
	req := &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: old.GetLoginId()}, Networks: []*apiv1.AddManagementNetworksRequest_Network{{Cidr: "10.0.0.0/24", AddressSpaceId: "lan"}}}
	m := call(t, y.s.AddManagementNetworks, req).GetNetworks()[0]
	settings := m.GetSettings()
	settings.ReadV2CByItself = false
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: m.GetManagementNetworkId(), Settings: settings})
	y.tend()
	req.Networks[0].Cidr = "10.0.1.0/24"
	on := call(t, y.s.AddManagementNetworks, req).GetNetworks()[0]
	want := []string{"10.0.0.0/24 with Old because of ", "10.0.1.0/24 with Old because of , over SNMPv2c"}
	y.are("an older client disabled SNMPv2c", want...)
	// What was chosen stays, whatever interrupts it.
	for _, alone := range []bool{true, false} {
		for _, id := range []string{m.GetManagementNetworkId(), on.GetManagementNetworkId()} {
			call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: alone})
		}
	}
	y.tend()
	y.are("left alone, and looked at again", want...)
	revision := func() string {
		return call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[1].GetRevision()
	}
	before := revision()
	y.exec(`UPDATE management_networks SET reads_since = NULL, v2c_sent_by_itself_since = NULL`) // as restore.sh does
	if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $1)`, y.clock.now()); err != nil {
		t.Fatal(err)
	}
	if revision() != before {
		t.Error("the hour after a restore looks like a change by somebody")
	}
	y.clock.advance(65 * time.Minute)
	y.tend()
	y.are("after a restore", want...)
}

func TestIntegrationNetworkDecisionUpgrade(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	owner := d.Owner(t)
	run := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	files, err := fs.Glob(db.Migrations(), "*_api_gear_without_a_press.sql")
	if err != nil || len(files) != 1 {
		t.Fatal(err, files)
	}
	raw, err := fs.ReadFile(db.Migrations(), files[0])
	if err != nil {
		t.Fatal(err)
	}
	up, down, _ := strings.Cut(string(raw), "-- +goose Down")
	id := y.handToNetwork()
	call(t, y.s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: y.settings("10.0.1.0/24")})
	run(down)
	// The previous version retained an ordinary by_network row and its completed handover.
	run(`UPDATE infrastructure_devices SET by_network=true; UPDATE management_networks SET asks=false, reads_since=now() WHERE cidr='10.0.1.0/24';`)
	run(up)
	if y.one(`SELECT was_by_hand::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id) != "true" {
		t.Error("lost the manual origin")
	}
	if y.one(`SELECT (goes_on OR reads_since IS NOT NULL)::text FROM management_networks WHERE cidr='10.0.1.0/24'`) != "false" {
		t.Error("a silent network started")
	}
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: y.id, Alone: true})
	check := func() {
		t.Helper()
		if y.one(`SELECT count(*)::text FROM management_networks m WHERE management_network_id=$1 AND (m.asks OR reads_since IS NOT NULL OR v2c_sent_by_itself_since IS NOT NULL OR EXISTS(SELECT 1 FROM management_network_eyes e WHERE e.management_network_id=$1) OR EXISTS(SELECT 1 FROM management_network_logins l WHERE l.management_network_id=$1))`, y.id) != "0" {
			t.Error("the previous version still sees permission to read")
		}
	}
	check()
	run(down)
	check()
	run(up)
	check()
	refused(t, "no reader after rollback", y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: y.id}, connect.CodeFailedPrecondition, "choose a login and an eye")
}

func TestIntegrationNetworkDecisionOldCommunityChoice(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	ip := p.there("20", extreme+"20", "switch", true)
	p.save(true)
	req := &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), LoginId: p.login, Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: ip, Mac: extreme + "20", EyeId: "east"}}}
	s := p.b.infrastructure()
	call(t, s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: p.network, Alone: true})
	refused(t, "previous list", s.ReadGearOverV2C, req, connect.CodeAborted, "look at the list again")
}

func TestIntegrationNetworkDecisionBatch(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	req := &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: y.login}}
	for i := 0; i <= 250; i++ {
		req.Networks = append(req.Networks, &apiv1.AddManagementNetworksRequest_Network{Cidr: fmt.Sprintf("10.1.%d.0/24", i), AddressSpaceId: "lan"})
	}
	refused(t, "over the limit", y.s.AddManagementNetworks, req, connect.CodeInvalidArgument, "250")
	y.are("no partial save")
	req.Networks = req.Networks[:250]
	if n := len(call(t, y.s.AddManagementNetworks, req).GetNetworks()); n != 250 {
		t.Fatalf("saved %d networks", n)
	}
}

func TestIntegrationNetworkDecisionReader(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("while a manual device has this login", "10.0.0.2")
	// A different eye now reads the manual device. Never send the login to
	// the former one, even while it still has a pending read.
	y.exec(`INSERT INTO eyes (org_id,eye_id,site_id,name,routed_address_space_id) VALUES ('acme','west','hq','West','lan')`)
	y.exec(`UPDATE infrastructure_devices SET poller_eye_id='west' WHERE name='sw-one'`)
	tries, err := mayuse.Tries(t.Context(), y.pool, "acme", "east")
	if err != nil || len(tries) != 1 || mayuse.MayTry(tries[0]) == mayuse.Yes {
		t.Fatalf("old reader still allowed: %v (%v)", tries, err)
	}
	y.tend()
	y.tries("after losing the manual device")
}

// That a switch was read well says nothing about another address, or about another login. A mistyped address would send the login to
// everything around it.
func TestIntegrationNetworkDecisionAfterAChange(t *testing.T) {
	t.Parallel()
	other := func(y *yard) string {
		return call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Other", Access: v3("other")}).GetLogin().GetLoginId()
	}
	for what, change := range map[string]func(y *yard, id string){
		"address": func(y *yard, id string) {
			call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "sw-one", "10.0.1.1")})
		},
		"login": func(y *yard, id string) {
			call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "sw-one", "10.0.0.1"), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: other(y)}}})
		},
		"passphrase": func(y *yard, _ string) {
			call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: v3("another"), ShortPassphrasesAccepted: true})
		},
	} {
		t.Run(what, func(t *testing.T) {
			y := aloneYard(t)
			y.hasRange("10.0.0.0/24")
			y.hasRange("10.0.1.0/24")
			id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
			change(y, id)
			y.tend()
			y.are("before anything was read like that")
			y.reads(id, false)
			y.tend()
			y.are("while it isn't read")
			y.reads(id, true)
			if what == "passphrase" { // or it's still read with the old one
				y.tend()
				y.are("while it hasn't answered to the new one")
				y.takesLogin(id)
			}
			y.tend()
			if n := len(y.made()); n != 1 {
				t.Errorf("once it's read, there are %d networks", n)
			}
		})
	}
}

// Whoever has an older form open doesn't take back what somebody else has done since. That would send the login to more devices.
func TestIntegrationNetworkDecisionOlderForm(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	get := func() *apiv1.ManagementNetwork {
		return call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0]
	}
	opened := get()
	narrow := get().GetSettings()
	narrow.Cidr = "10.0.0.0/25"
	now := call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Revision: opened.GetRevision(), Settings: narrow}).GetNetwork()
	older := opened.GetSettings()
	older.EyeIds = append(older.EyeIds, "north")
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'hq', 'North', 'lan')`)
	y.enrolled("acme", "north")
	y.exec(`UPDATE eye_keys SET approved = true`)
	refused(t, "an older form", y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Revision: opened.GetRevision(), Settings: older}, connect.CodeAborted, "since you opened it")
	if got := get(); got.GetSettings().GetCidr() != "10.0.0.0/25" || len(got.GetSettings().GetEyeIds()) != 1 {
		t.Errorf("after an older form was saved: %v", got.GetSettings())
	}
	wider := now.GetSettings()
	wider.EyeIds = append(wider.EyeIds, "north")
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Revision: now.GetRevision(), Settings: wider})
}

// An eye that has gone is only followed by one that already uses its login there. Anything else would take a person and the password.
func TestIntegrationNetworkDecisionAnotherEye(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	y.enrolled("acme", "west")
	y.exec(`UPDATE eye_keys SET approved = true`)
	one := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	two := y.byHand("sw-two", "10.0.0.2", v3("other"), true)
	readByWest := func(id string) {
		y.exec(`UPDATE infrastructure_devices SET poller_eye_id = 'west' WHERE infrastructure_device_id = $1`, id)
		y.exec(`UPDATE collection_coverage SET eye_id = 'west' WHERE target = $1`, id)
	}
	readByWest(two)
	found := y.byHand("sw-found", "10.0.0.3", y.sharedGear(), true)
	y.exec(`UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = $1`, found)
	y.tend()
	reader := func() string {
		return y.one(`SELECT coalesce(poller_eye_id, '') FROM infrastructure_devices WHERE infrastructure_device_id = $1`, found)
	}
	y.exec(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'east'`)
	y.tend()
	if got := reader(); got != "east" {
		t.Errorf("%s reads it now, with a login that it was never given", got)
	}
	readByWest(one)
	y.tend()
	if got := reader(); got != "west" {
		t.Errorf("%s reads it, although West uses that login there", got)
	}
	// Left alone, and looked at again with the password: it's read on by the same eye, with the same login.
	network := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0]
	for _, alone := range []bool{true, false} {
		call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: network.GetManagementNetworkId(), Alone: alone})
		y.tend()
	}
	if got := y.one(`SELECT poller_eye_id || ' ' || (s.login_id = $2) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = $1`, found, y.login); got != "west true" {
		t.Errorf("after it was left alone and looked at again: %s", got)
	}
	// And it still goes by who uses which login there.
	if network = call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0]; len(network.GetBecause()) == 0 {
		t.Error("it's a network like any other now")
	}
}

// In the hour after a restore, a decision about one device is only about that one. Neither do the others wait for a press after it, nor does the
// hour end sooner.
func TestIntegrationNetworkDecisionInTheHour(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	y.exec(`UPDATE management_networks SET goes_on = true, reads_since = NULL`)
	if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $1)`, y.clock.now()); err != nil {
		t.Fatal(err)
	}
	for n := 2; n <= 5; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	only := func(ip string, read bool) {
		t.Helper()
		if resp := call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear(ip).GetKey(), Read: read}}}); len(resp.GetChanged()) != 0 {
			t.Errorf("the others count as changed: %v", resp.GetChanged())
		}
	}
	only("10.0.0.2", false)
	y.tend()
	y.tries("after one was left out")
	only("10.0.0.3", true)
	y.tend()
	y.tries("after somebody wants one read", "10.0.0.3")
	if got := y.one(`SELECT string_agg(wanted, ' ' ORDER BY ip) FROM gear_choices`); got != "leave read" {
		t.Errorf("the choices are %q", got)
	}
	if y.gear("10.0.0.4").GetNeedsPerson() {
		t.Error("in this hour, nobody has to do anything")
	}
	// An older version has made the others wait at a first press.
	y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, as_new, chosen_at, chosen_by, despite) VALUES ('acme', $1, '00:00:5e:00:05:01', '10.0.0.5', '00:00:5e:00:05:01', 'wait', false, $2, 'x', '{}')`, y.id, y.clock.now())
	y.ends("10.0.0.3", "refused")
	y.clock.advance(65 * time.Minute)
	for n := 2; n <= 5; n++ {
		y.answers(fmt.Sprintf("10.0.0.%d", n), engineNo(n))
	}
	y.tend()
	y.tries("after the hour", "10.0.0.4", "10.0.0.5")
}

// A backup from before networks went on by themselves has the first press in it. The hour after a restore holds there too.
func TestIntegrationNetworkDecisionInTheHourOfAnOlderBackup(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	y.exec(`UPDATE management_networks SET goes_on = true, reads_since = $1`, y.clock.now()) // as the migration leaves it
	if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $1)`, y.clock.now()); err != nil {
		t.Fatal(err)
	}
	for n := 2; n <= 4; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	only := func(ip string, read bool) {
		call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear(ip).GetKey(), Read: read}}})
	}
	only("10.0.0.2", false)
	y.tries("after one was left out")
	only("10.0.0.3", true)
	y.tries("after somebody wants one read", "10.0.0.3")
	if g := y.gear("10.0.0.4"); g.GetScheduled() || g.GetNeedsPerson() || strings.Contains(g.GetWhy(), "visitors") {
		t.Errorf("the other one: %v", g)
	}
}

// Gear that doesn't answer the community string is asked again after a day, and then once a week. After the second time, somebody has to look.
func TestIntegrationNetworkDecisionSilentTwice(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	at := p.there("20", extreme+"20", "switch", true)
	p.save(true)
	needs := func() bool {
		t.Helper()
		for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
			if g.GetIpAddresses()[0] == at {
				return g.GetNeedsPerson()
			}
		}
		t.Fatal("it isn't in the list")
		return false
	}
	for _, want := range []bool{false, true} {
		p.is("it's asked", at)
		p.clock.advance(6 * time.Minute)
		p.silentNow("20")
		p.is("it hasn't answered")
		if got := needs(); got != want {
			t.Errorf("a person is needed: %v, want %v", got, want)
		}
		p.clock.advance(silentAgain + time.Hour)
	}
}

// A switch that was read well for months stops answering, or somebody changes its login there. The eye only reports the table that was due, and
// the other seven stay as they were. Its network doesn't give out the login for that any more.
func TestIntegrationNetworkDecisionReasonGone(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		error string
		after time.Duration
		still bool
	}{
		"the login is refused":         {"auth: wrong digest", time.Minute, false},
		"something else is there":      {"other_device: 80007ed904", time.Minute, false},
		"it hasn't answered for hours": {"timeout: no answer", 2 * time.Hour, false},
		"one table takes too long":     {"timeout: it took too long", time.Minute, true},
		"it lacks a table":             {"unsupported: no such table", 2 * time.Hour, true},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := aloneYard(t)
			y.hasRange("10.0.0.0/24")
			id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
			y.tend()
			y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error)
				SELECT 'acme', 'east', m, 'device', $1, $2, $2, $2, true, '' FROM unnest(ARRAY['snmp_interfaces', 'snmp_addresses', 'snmp_fdb', 'snmp_arp', 'snmp_lldp', 'snmp_vlans', 'snmp_neighbors']) m`, id, y.clock.now())
			y.id = call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0].GetManagementNetworkId()
			y.clock.advance(tt.after)
			y.exec(`UPDATE collection_coverage SET last_ok = false, last_error = $2, last_started_at = $3 WHERE target = $1 AND method = 'snmp_fdb'`, id, tt.error, y.clock.now())
			y.there(2, "10.0.0.2", true)
			y.answers("10.0.0.2", engineNo(2))
			y.tend()
			if tt.still {
				y.tries(what, "10.0.0.2")
			} else {
				y.tries(what)
			}
			if got := y.list().GetStopped(); got == tt.still {
				t.Errorf("the page says that it has stopped: %v", got)
			}
		})
	}
}

// Two switches with a login each. Whatever becomes of one of them, what was found with its login is read on, as long as that works. Nothing new gets
// that login, because nobody vouches for it any more. Once nothing takes it, the network loses it.
func TestIntegrationNetworkDecisionKeepsWhatWorks(t *testing.T) {
	t.Parallel()
	reads := func(y *yard, id, error string) {
		y.exec(`UPDATE collection_coverage SET first_ok_started_at = since, first_ok_completed_at = since, last_ok_started_at = last_started_at, last_ok_completed_at = last_started_at, last_ok = false, last_error = $2, last_started_at = $3 WHERE target = $1`, id, error, y.clock.now())
	}
	for what, tt := range map[string]struct {
		do      func(y *yard, one, found string)
		forgets bool
		eye     bool // both have the same login, and an eye of their own that has come with this one
	}{
		"it's off, and it had an eye of its own": {eye: true, do: func(y *yard, one, _ string) { reads(y, one, "timeout: no answer") }},
		"both refuse, and had an eye of their own": {eye: true, forgets: true, do: func(y *yard, one, found string) {
			reads(y, one, "auth: wrong digest")
			reads(y, found, "auth: wrong digest")
		}},
		"it's off":            {do: func(y *yard, one, _ string) { reads(y, one, "timeout: no answer") }},
		"it refuses":          {do: func(y *yard, one, _ string) { reads(y, one, "auth: wrong digest") }},
		"it's something else": {do: func(y *yard, one, _ string) { reads(y, one, "other_device: 80007ed904") }},
		"both are off": {do: func(y *yard, one, found string) {
			reads(y, one, "timeout: no answer")
			reads(y, found, "timeout: no answer")
		}},
		"it's out of service": {do: func(y *yard, one, _ string) {
			call(y.t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: one})
		}},
		"it's deleted": {do: func(y *yard, one, _ string) {
			call(y.t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: one})
		}},
		"it's read with another login": {do: func(y *yard, one, _ string) {
			call(y.t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: one, Settings: readBy("east", "sw-one", "10.0.0.1"), Access: v3("third")})
		}},
		"its address is excluded": {do: func(y *yard, _, _ string) {
			y.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '10.0.0.1/32')`)
			y.written("east") // as the settings do
		}},
		"both refuse": {forgets: true, do: func(y *yard, one, found string) {
			reads(y, one, "auth: wrong digest")
			reads(y, found, "auth: wrong digest")
		}},
		"both are out of service": {forgets: true, do: func(y *yard, one, found string) {
			for _, id := range []string{one, found} {
				call(y.t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
			}
		}},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := aloneYard(t)
			y.hasRange("10.0.0.0/24")
			one := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
			other := v3("other")
			if tt.eye {
				y.hasWest()
				y.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '10.0.0.251', 24, true, false, now())`)
				y.readByWest(one)
				other = y.sharedGear()
			}
			y.byHand("sw-two", "10.0.0.2", other, true)
			y.tend()
			found := y.byHand("sw-found", "10.0.0.3", y.sharedGear(), true)
			y.exec(`UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = $1`, found)
			y.exec(`UPDATE infrastructure_snmp SET engine_id = $2 WHERE infrastructure_device_id = $1`, found, []byte(engineNo(3)))
			if tt.eye {
				y.readByWest(found)
			}
			y.tend()
			has := func() bool {
				if tt.eye {
					return y.one(`SELECT count(*)::text FROM management_network_eyes WHERE eye_id = 'west'`) == "1"
				}
				return y.one(`SELECT count(*)::text FROM management_network_logins WHERE login_id = $1`, y.login) == "1"
			}
			if !has() {
				t.Fatal("the network doesn't have its login and its eye")
			}
			goesOn := func(when string) {
				t.Helper()
				if tt.eye {
					y.written("west")
				} else {
					y.gets(when, found, true)
				}
				if got := y.one(`SELECT withheld FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, found); got != "" {
					t.Errorf("%s, what was found isn't read: %s", when, got)
				}
			}
			goesOn("before")
			y.clock.advance(3 * time.Hour)
			y.again() // that takes the password
			tt.do(y, one, found)
			y.there(4, "10.0.0.4", true)
			y.answers("10.0.0.4", engineNo(4))
			y.tend()
			y.tend()
			if has() == tt.forgets {
				t.Errorf("the network has its login and its eye: %t", has())
			}
			if !tt.forgets {
				goesOn("afterwards")
			}
			if got := y.one(`SELECT count(*)::text FROM gear_tries WHERE login_id = $1 AND (eye_id = 'west' OR NOT $2)`, y.login, tt.eye); got != "0" {
				t.Errorf("its login goes to something new, %s times", got)
			}
		})
	}
}

// Once nothing that was set up by hand is read there any more, nothing new gets the login. It hasn't refused that, so nobody says so. Whoever
// edits the network has gear looked for all the same.
func TestIntegrationNetworkDecisionWithoutReason(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	hand := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	network := func() *apiv1.ManagementNetwork {
		return call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0]
	}
	y.id = network().GetManagementNetworkId()
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.reads(hand, false)
	y.state("while it isn't read", "10.0.0.2", apiv1.GearState_GEAR_STATE_LEFT_ALONE, "before sw-one is read with it")
	call(t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: hand})
	y.tend()
	y.tries("without a reason")
	y.state("without a reason", "10.0.0.2", apiv1.GearState_GEAR_STATE_LEFT_ALONE, "isn't read any more")
	if list := y.list(); !list.GetStopped() || list.GetCanRead() || !strings.Contains(list.GetCannotRead(), "Edit the network") || !y.gear("10.0.0.2").GetNeedsPerson() {
		t.Errorf("the list says %v %v %q", list.GetStopped(), list.GetCanRead(), list.GetCannotRead())
	}
	if q := y.questions(); slices.Contains(q, "refused") {
		t.Errorf("people were told %v", q)
	}
	is := network()
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Revision: is.GetRevision(), Settings: is.GetSettings()})
	if y.list().GetStopped() {
		t.Error("it's still stopped after somebody has edited it")
	}
	y.tend()
	y.tries("after somebody has edited it", "10.0.0.2")
}

// The page counts what needs a person, and nothing that goes on by itself.
func TestIntegrationNetworkDecisionNeedsAPerson(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.exec(`UPDATE management_networks SET goes_on = true, reads_since = $1`, y.clock.now())
	y.there(1, "10.0.0.1", true) // nobody has asked it yet
	y.there(2, "10.0.0.2", true)
	y.there(3, "10.0.0.3", true)
	y.answers("10.0.0.2", engineNo(2))
	y.answers("10.0.0.3", engineNo(3))
	is := func(what, ip string, needs, gaveUp bool) {
		t.Helper()
		if g := y.gear(ip); g.GetNeedsPerson() != needs || g.GetGaveUp() != gaveUp {
			t.Errorf("%s: a person is needed: %v, given up: %v (%v, %q)", what, g.GetNeedsPerson(), g.GetGaveUp(), g.GetState(), g.GetWhy())
		}
	}
	is("not asked yet", "10.0.0.1", false, false)
	is("its turn is next", "10.0.0.2", false, false)
	if why := y.gear("10.0.0.2").GetWhy(); why != withinAMinute {
		t.Errorf("before its turn, it says %q", why)
	}
	for try := 1; try <= 3; try++ {
		y.tend()
		is("being tried", "10.0.0.2", false, false)
		if try == 1 {
			y.ends("10.0.0.3", "refused")
		}
		y.ends("10.0.0.2", "silent")
		is(fmt.Sprintf("after %d silent tries", try), "10.0.0.2", try == 3, try == 3)
		y.clock.advance(10 * time.Minute)
		y.answers("10.0.0.2", engineNo(2))
		y.answers("10.0.0.3", engineNo(3))
	}
	is("refused", "10.0.0.3", true, false)
	// A login that's paused goes on by itself. Those that have refused it are what somebody has to look at.
	y.there(5, "10.0.0.5", true)
	y.answers("10.0.0.5", engineNo(5))
	until := y.clock.now().Add(time.Hour)
	y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, y.id, y.login, y.clock.now(), until)
	is("while its login is paused", "10.0.0.5", false, false)
	if next := y.gear("10.0.0.5").GetNextTryAt().AsTime(); !next.Equal(until.Truncate(time.Microsecond)) {
		t.Errorf("it goes on at %v, want %v", next, until)
	}
	y.srv.cfg.ReadsGear = false
	is("while it's paused, and nothing is read by itself", "10.0.0.5", true, false)
	y.srv.cfg.ReadsGear = true
	y.exec(`DELETE FROM gear_pauses`)
	// The overview says the same as the lists.
	all := call(t, y.s.ListAllGear, &apiv1.ListAllGearRequest{}).GetNetworks()
	list := y.list().GetGear()
	if len(all) != 1 || all[0].GetManagementNetworkId() != y.id || len(all[0].GetGear()) != len(list) {
		t.Fatalf("the overview has %v", all)
	}
	for i, g := range all[0].GetGear() {
		if o := list[i]; g.GetIpAddresses()[0] != o.GetIpAddresses()[0] || g.GetState() != o.GetState() || g.GetNeedsPerson() != o.GetNeedsPerson() || g.GetScheduled() != o.GetScheduled() || (g.GetKey() == "") != (o.GetKey() == "") {
			t.Errorf("the overview has %v for %v", g, o)
		}
	}

	// Where nothing is read by itself, or for a visitor's, nobody promises that.
	y.there(4, "10.0.0.4", true)
	y.answers("10.0.0.4", engineNo(4))
	y.exec(`INSERT INTO visitor_networks (org_id,visitor_network_id,address_space_id,cidr,vlans,scan,ask_names,marked_at) VALUES('acme','visitors','lan','10.0.0.4/32','{}',false,false,now())`)
	is("a visitor's", "10.0.0.4", false, false)
	if why := y.gear("10.0.0.4").GetWhy(); !strings.Contains(why, "visitors") {
		t.Errorf("a visitor's says %q", why)
	}
	y.srv.cfg.ReadsGear = false
	is("only listed", "10.0.0.4", true, false)
	if why := y.gear("10.0.0.4").GetWhy(); why != "" {
		t.Errorf("where gear is only listed, it says %q", why)
	}
}

// While a network is left alone, its eye can move away. Looking there again takes one that gets there, and doesn't put the other one back.
func TestIntegrationNetworkDecisionAgainWithAnotherEye(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	alone := func(on bool) *apiv1.ManagementNetwork {
		return call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: y.id, Alone: on}).GetNetwork()
	}
	alone(true)
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	y.enrolled("acme", "west")
	y.exec(`UPDATE eye_keys SET approved = true`)
	y.exec(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'east'`)
	if got := alone(false).GetSettings().GetEyeIds(); !slices.Equal(got, []string{"west"}) {
		t.Errorf("looked at again by %v", got)
	}
	// An older version has shown it without a login, and somebody has entered the same one.
	alone(true)
	y.exec(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', $1, $2, 0)`, y.id, y.login)
	if got := alone(false).GetSettings().GetLoginIds(); !slices.Equal(got, []string{y.login}) {
		t.Errorf("looked at again with %v", got)
	}
}

// A network that's left alone isn't made again around what was set up by hand there, also if an older version has deleted it meanwhile.
func TestIntegrationNetworkDecisionDeletedElsewhere(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	id := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0].GetManagementNetworkId()
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: true})
	y.exec(`DELETE FROM management_networks`)
	y.tend()
	y.are("after an older version has deleted it")
}

// What was left out by its address, because nobody sees its MAC address, still is once its network has become two.
func TestIntegrationNetworkDecisionLeftOutAfterASplit(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/22")
	y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.byHand("sw-two", "10.0.1.1", y.sharedGear(), true)
	y.tend()
	y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) SELECT 'acme', management_network_id, ip, ip::inet, 'leave', $1, 'x' FROM management_networks, unnest(ARRAY['10.0.0.9', '10.0.1.9']) ip`, y.clock.now())
	for _, n := range []int{5, 6} {
		ip := fmt.Sprintf("10.0.%d.%d", n-5, n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.tend()
	y.tries("before the split", "10.0.0.5", "10.0.1.6")
	y.ends("10.0.0.5", "refused")
	y.ends("10.0.1.6", "refused")
	y.clock.advance(time.Hour)
	y.answers("10.0.0.5", engineNo(5))
	y.answers("10.0.1.6", engineNo(6))
	y.exec(`UPDATE ranges SET cidr = '10.0.0.0/24' WHERE cidr = '10.0.0.0/22'`)
	y.hasRange("10.0.1.0/24")
	y.tend()
	y.tries("after the split, nobody who has refused it gets it again")
	y.are("after the split", "10.0.0.0/24 with Gear because of sw-one", "10.0.1.0/24 with Gear because of sw-two")
	if got := y.one(`SELECT coalesce(string_agg(about, ' '), '') FROM gear_choices c JOIN management_networks m USING (org_id, management_network_id) WHERE m.cidr = '10.0.1.0/24'`); got != "10.0.1.9" {
		t.Errorf("in the new network, %q is left out", got)
	}
}

// One that has refused every login is tried again after a day, and then once a week. It still needs a person, and people hear of it once.
func TestIntegrationNetworkDecisionTriedAgain(t *testing.T) {
	t.Parallel()
	for how, times := range map[string]int{"refused": 1, "silent": maxSilent} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.exec(`UPDATE management_networks SET goes_on = true, reads_since = $1`, y.clock.now())
			y.there(2, "10.0.0.2", true)
			y.answers("10.0.0.2", engineNo(2))
			later := func(d time.Duration) {
				y.clock.advance(d)
				y.answers("10.0.0.2", engineNo(2))
				y.tend()
			}
			y.tend()
			for n := range times {
				if n > 0 {
					later(10 * time.Minute)
				}
				y.tries(fmt.Sprintf("try %d", n+1), "10.0.0.2")
				y.ends("10.0.0.2", how)
			}
			later(silentAgain - time.Hour)
			y.tries("before a day is over")
			if g := y.gear("10.0.0.2"); !g.GetNeedsPerson() || g.GetNextTryAt() == nil {
				t.Errorf("before a day is over: %v", g)
			}
			later(2 * time.Hour)
			y.tries("after a day", "10.0.0.2")
			y.ends("10.0.0.2", how)
			later(stillSilent - time.Hour)
			y.tries("before a week is over")
			later(2 * time.Hour)
			y.tries("after a week", "10.0.0.2")
			// It ended while the clock was a month ahead, and that's set right since. Nobody waits for that month.
			y.ends("10.0.0.2", how)
			y.exec(`UPDATE gear_tries SET ended_at = ended_at + interval '30 days', made_at = made_at + interval '30 days'`)
			later(time.Hour)
			y.tries("after the clock was set right", "10.0.0.2")
			y.again() // the session is over by now
			if q := y.questions(); !slices.Equal(q, []string{"refused"}) {
				t.Errorf("people were asked %v", q)
			}
		})
	}
}

// Of two eyes, the one that has the network as a range gets there, whatever they're called.
func TestIntegrationNetworkDecisionWhichEye(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	y.enrolled("acme", "west")
	y.exec(`UPDATE eye_keys SET approved = true`)
	y.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, anchor) VALUES ('acme', 'behind', 'west', 'hq', 'lan', 'routed', '10.7.0.0/16', '10.7.0.1')`)
	req := &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: y.login}, Networks: []*apiv1.AddManagementNetworksRequest_Network{{Cidr: "10.7.3.0/24", AddressSpaceId: "lan"}, {Cidr: "10.8.3.0/24", AddressSpaceId: "lan"}}}
	for i, want := range []string{"west", "east"} {
		if got := call(t, y.s.AddManagementNetworks, req).GetNetworks()[i].GetSettings().GetEyeIds(); !slices.Equal(got, []string{want}) {
			t.Errorf("%s is read by %v, want %s", req.GetNetworks()[i].GetCidr(), got, want)
		}
		if i == 0 {
			y.exec(`DELETE FROM management_networks`)
		}
	}
}

func TestIntegrationNetworkDecisionOverlap(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.hasRange("10.0.0.0/22")
	y.hasRange("10.0.1.0/25")
	y.byHand("sw-one", "10.0.1.1", y.sharedGear(), true)
	y.byHand("sw-two", "10.0.2.1", y.sharedGear(), true)
	y.tend()
	y.are("a nested range and an overlap", "10.0.0.0/24 with Gear because of , waits", "10.0.1.0/25 with Gear because of sw-one", "10.0.2.0/24 with Gear because of sw-two")
}

func TestIntegrationNetworkDecisionLoginLimit(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("sw-%d", i)
		access := longV3()
		access.GetUser().Name = name
		y.byHand(name, fmt.Sprintf("10.0.0.%d", i), access, true)
	}
	y.tend()
	y.tend()
	all := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()
	if len(all) != 1 || len(all[0].GetLogins()) != 5 || len(all[0].GetBecause()) != 5 {
		t.Errorf("the network should only have five logins: %v", all)
	}
	if len(y.east.config().GetInfrastructureDevices()) != 6 {
		t.Error("the sixth manual device lost its own login")
	}
}
