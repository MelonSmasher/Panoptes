//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

func takes(login string) *apiv1.SnmpAccess {
	return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: login}}
}

// Three switches have the same credentials, each its own copy. They're offered to share them, and when they
// do, nothing about how any of them is read changes.
func TestIntegrationPutLoginsTogether(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})

	add := func(eye, name, address string, a *apiv1.SnmpAccess) string {
		return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy(eye, name, address), Access: a}).GetDevice().GetInfrastructureDeviceId()
	}
	core, attic, barn := add("east", "Core", "10.0.0.1", v3("reader")), add("east", "Attic", "10.0.0.2", v3("reader")), add("west", "Barn", "10.0.7.3", v3("reader"))
	router := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: func() *apiv1.InfrastructureSettings {
		set := readBy("east", "Router", "10.0.0.4")
		set.Vrfs = []*apiv1.InfrastructureSettings_Vrf{{Name: "guests", AddressSpaceId: "lab"}}
		return set
	}(), Access: v2c(hush+" all", map[string]string{"guests": hush + " guests"})}).GetDevice().GetInfrastructureDeviceId()
	add("east", "Alone", "10.0.0.5", v3("somebody else"))
	add("west", "Roof", "10.0.7.6", v2c(hush+" all", nil))

	// Nobody reads this one. It isn't offered, or somebody could try out here whether a login is in use.
	add("", "A guess", "10.0.0.9", v2c(hush+" all", nil))

	offer := call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{})
	var got [][]string
	for _, g := range offer.GetSame() {
		line := []string{g.GetAccess().GetVersion(), g.GetLogin().GetName()}
		for _, d := range g.GetDevices() {
			line = append(line, d.GetName()+" "+d.GetAddress()+" "+d.GetNetwork()+" "+d.GetPoller().GetName()+" "+d.GetAddressSpace().GetName())
		}
		got = append(got, line)
	}
	want := [][]string{
		{"v3", "", "Attic 10.0.0.2 10.0.0.0/24 acme East acme LAN", "Barn 10.0.7.3  West acme LAN", "Core 10.0.0.1 10.0.0.0/24 acme East acme LAN"},
		{"v2c", "", "Roof 10.0.7.6  West acme LAN", "Router 10.0.0.4 10.0.0.0/24 acme East acme LAN"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("these could share a login (-want +got):\n%s", diff)
	}

	configs := func() []*enrollv1.EyeConfig { return []*enrollv1.EyeConfig{east.config(), west.config()} }
	before := configs()
	together := func(name, login string, ids ...string) *apiv1.PutSnmpLoginsTogetherRequest {
		r := &apiv1.PutSnmpLoginsTogetherRequest{InfrastructureDeviceIds: ids, Into: &apiv1.PutSnmpLoginsTogetherRequest_Name{Name: name}}
		if login != "" {
			r.Into = &apiv1.PutSnmpLoginsTogetherRequest_LoginId{LoginId: login}
		}
		return r
	}
	refused(t, "different ones", s.PutSnmpLoginsTogether, together("All", "", core, router), connect.CodeFailedPrecondition, "has another login than the rest")
	refused(t, "nobody", s.PutSnmpLoginsTogether, together("All", ""), connect.CodeInvalidArgument, "choose the devices")
	refused(t, "without a name", s.PutSnmpLoginsTogether, together("", "", core, attic), connect.CodeInvalidArgument, "needs a name")
	refused(t, "one that isn't there", s.PutSnmpLoginsTogether, together("All", "", core, "nobody"), connect.CodeNotFound, "")
	refused(t, "a login that isn't there", s.PutSnmpLoginsTogether, together("", "nothing", core), connect.CodeNotFound, "no such login")
	if left := call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}); len(left.GetLogins()) != 0 || len(left.GetSame()) != 2 {
		t.Errorf("after what was refused, there are %d logins and %d offers", len(left.GetLogins()), len(left.GetSame()))
	}

	all := call(t, s.PutSnmpLoginsTogether, together("Everywhere", "", core, attic, core)).GetLogin()
	if len(all.GetDevices()) != 2 || all.GetAccess().GetUsername() != "reader" || all.GetName() != "Everywhere" {
		t.Errorf("the login is %v", all)
	}
	refused(t, "one that shares already", s.PutSnmpLoginsTogether, together("Again", "", core), connect.CodeFailedPrecondition, "takes a login already")
	refused(t, "the same name", s.PutSnmpLoginsTogether, together("Everywhere", "", router), connect.CodeAlreadyExists, "there's already a login")
	refused(t, "a login with other credentials", s.PutSnmpLoginsTogether, together("", all.GetLoginId(), router), connect.CodeFailedPrecondition, "another login")

	// The one that's left is offered to join them, and does.
	offer = call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{})
	if g := offer.GetSame(); len(g) != 2 || !slices.ContainsFunc(g, func(g *apiv1.ListSnmpLoginsResponse_Same) bool {
		return g.GetLogin().GetId() == all.GetLoginId() && len(g.GetDevices()) == 1 && g.GetDevices()[0].GetInfrastructureDeviceId() == barn
	}) {
		t.Errorf("after two of them share it, the offers are %v", g)
	}
	if n := len(call(t, s.PutSnmpLoginsTogether, together("", all.GetLoginId(), barn)).GetLogin().GetDevices()); n != 3 {
		t.Errorf("%d devices share it, want 3", n)
	}
	snmp2 := call(t, s.PutSnmpLoginsTogether, together("Old gear", "", router)).GetLogin()
	if len(snmp2.GetWarnings()) != 1 {
		t.Errorf("the warnings about a login with a community string are %v", snmp2.GetWarnings())
	}

	// No eye was told anything. If one is told now, it hears what it knows already.
	if diff := cmp.Diff(before, configs(), protocmp.Transform()); diff != "" {
		t.Errorf("sharing changed what eyes are told (-before +after):\n%s", diff)
	}
	for i, e := range []*keyedEye{east, west} {
		call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: []string{"10.0.9.1", "10.0.9.2"}[i], AddressSpaceId: "lan"})
		if diff := cmp.Diff(before[i].GetInfrastructureDevices(), e.config().GetInfrastructureDevices(), protocmp.Transform()); diff != "" {
			t.Errorf("after that, the eye %s would read something else, or otherwise (-before +after):\n%s", e.id, diff)
		}
	}
	listed := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{})
	for _, d := range listed.GetDevices() {
		if login := d.GetAccess().GetLogin().GetName(); login != map[string]string{"Core": "Everywhere", "Attic": "Everywhere", "Barn": "Everywhere", "Router": "Old gear"}[d.GetSettings().GetName()] {
			t.Errorf("%s takes the login %q", d.GetSettings().GetName(), login)
		}
	}
	f.hushed("putting logins together", offer, all, snmp2, listed)
}

// Changing a login once changes it for everybody who takes it, and for nobody else.
func TestIntegrationChangeALogin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	s := f.as("acme-admin").infrastructure()

	refused(t, "a login without anything", s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "All"}, connect.CodeInvalidArgument, "needs an SNMPv3 user")
	refused(t, "a login that takes one", s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "All", Access: takes("x")}, connect.CodeInvalidArgument, "can't take another one")
	refused(t, "a login with a VRF's", s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "All", Access: v2c("x", map[string]string{"guests": "y"})}, connect.CodeInvalidArgument, "belong to a router")
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "All", Access: v2c(hush+" old", nil)}).GetLogin()
	id := login.GetLoginId()
	add := func(eye, name, address string, a *apiv1.SnmpAccess) *apiv1.InfrastructureDevice {
		set := readBy(eye, name, address)
		set.Vrfs = []*apiv1.InfrastructureSettings_Vrf{{Name: "guests", AddressSpaceId: "lab"}}
		return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: a}).GetDevice()
	}
	refused(t, "a login that isn't there", s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "X", "10.0.0.9"), Access: takes("nothing")}, connect.CodeNotFound, "no such login")
	core, barn := add("east", "Core", "10.0.0.1", v2c(hush+" own", map[string]string{"guests": hush + " guests"})), add("west", "Barn", "10.0.0.2", takes(id))
	own := add("west", "Own", "10.0.0.3", v2c(hush+" old", nil))
	if a := barn.GetAccess(); a.GetLogin().GetId() != id || a.GetVersion() != "v2c" {
		t.Errorf("the switch that takes it has %v", a)
	}
	// This one had its own, and keeps what a VRF has.
	core = call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: core.GetInfrastructureDeviceId(), Settings: core.GetSettings(), Access: takes(id)}).GetDevice()

	// community returns what the eyes send to each switch.
	sent := func() map[string]string {
		out := map[string]string{}
		for _, e := range []*keyedEye{east, west} {
			for _, d := range e.config().GetInfrastructureDevices() {
				if c := d.GetLoginChange().GetNewCredentials(); c != nil {
					d.Credentials = c // it has that as soon as it has answered to it
				}
				out[d.GetInfrastructureDeviceId()] = d.GetCredentials().GetCommunity().GetCommunity() + d.GetCredentials().GetUser().GetAuthPassphrase() + "," + d.GetVrfs()[0].GetCommunity()
			}
		}
		return out
	}
	check := func(what string, wantCore, wantBarn, wantOwn string) {
		t.Helper()
		if diff := cmp.Diff(map[string]string{core.GetInfrastructureDeviceId(): wantCore, barn.GetInfrastructureDeviceId(): wantBarn, own.GetInfrastructureDeviceId(): wantOwn}, sent()); diff != "" {
			t.Errorf("%s, the switches are sent (-want +got):\n%s", what, diff)
		}
	}
	check("at first", hush+" old,"+hush+" guests", hush+" old,", hush+" old,")

	update := func(name string, a *apiv1.SnmpAccess) *apiv1.SnmpLogin {
		return call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: id, Name: name, Access: a}).GetLogin()
	}
	revision := func() (n int) {
		if err := f.pool.QueryRow(t.Context(), `SELECT revision FROM snmp_logins WHERE login_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	versions := func() [2]uint64 { return [2]uint64{east.config().GetVersion(), west.config().GetVersion()} }
	was := versions()
	if l := update("Switches", nil); l.GetName() != "Switches" || len(l.GetDevices()) != 2 {
		t.Errorf("with another name, it's %v", l)
	}
	update("Switches", v2c(hush+" old", nil))
	if versions() != was || revision() != 1 {
		t.Errorf("the eyes were told about another name, or about the same secrets: %v and then %v, revision %d", was, versions(), revision())
	}
	update("Switches", v2c(hush+" new", nil))
	check("with another community string", hush+" new,"+hush+" guests", hush+" new,", hush+" old,")
	if revision() != 2 {
		t.Errorf("the revision is %d, want 2", revision())
	}
	better := update("Switches", v3("reader"))
	// Until then, a routing table is still read with its community string.
	check("with SNMPv3", hush+" auth,"+hush+" guests", hush+" auth,", hush+" old,")
	if better.GetAccess().GetUsername() != "reader" || len(better.GetWarnings()) != 0 {
		t.Errorf("with SNMPv3, it's %v", better)
	}
	refused(t, "a login that isn't there", s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: "nothing", Name: "x"}, connect.CodeNotFound, "no such login")
	refused(t, "no name", s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: id}, connect.CodeInvalidArgument, "needs a name")

	// A switch that takes a login can move without anybody entering it again.
	barn.Settings.Address = "10.0.0.22"
	if d := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: barn.GetInfrastructureDeviceId(), Settings: barn.GetSettings()}).GetDevice(); d.GetSettings().GetAddress() != "10.0.0.22" || d.GetAccess().GetLogin().GetId() != id {
		t.Errorf("after it has moved, the switch is %v", d)
	}
	// The version before knows nothing about logins. What somebody enters there counts from then on.
	f.exec(`UPDATE infrastructure_snmp SET credentials = 'another' WHERE infrastructure_device_id = $1`, barn.GetInfrastructureDeviceId())
	if l := call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()[0]; len(l.GetDevices()) != 1 || l.GetDevices()[0].GetName() != "Core" {
		t.Errorf("after a switch was given its own with another version, these take it: %v", l.GetDevices())
	}

	refused(t, "deleting it while it's used", s.DeleteSnmpLogin, &apiv1.DeleteSnmpLoginRequest{LoginId: id}, connect.CodeFailedPrecondition, "while it's used, by Core;")
	back := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: core.GetInfrastructureDeviceId(), Settings: core.GetSettings(), Access: v3("its own")}).GetDevice()
	if back.GetAccess().GetLogin() != nil || back.GetAccess().GetUsername() != "its own" {
		t.Errorf("with its own credentials again, the switch has %v", back.GetAccess())
	}
	call(t, s.DeleteSnmpLogin, &apiv1.DeleteSnmpLoginRequest{LoginId: id})
	if l := call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}); len(l.GetLogins()) != 0 {
		t.Errorf("after deleting it, there's %v", l.GetLogins())
	}
	refused(t, "deleting it twice", s.DeleteSnmpLogin, &apiv1.DeleteSnmpLoginRequest{LoginId: id}, connect.CodeNotFound, "")
	f.hushed("changing a login", login, better, back)
}

// A stolen session adds a device at an address of its own, with a login of its own. It gives a real login the same
// secrets, and has the two shared. If that went through, the thief would only have to wait: once an administrator
// enters the real secrets again, because the switches aren't read any more, they'd also go to the thief's address.
func TestIntegrationSharingALoginTakesThePassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Switches", Access: v3("real")}).GetLogin().GetLoginId()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: login}}})

	f.clock.advance(24 * time.Hour) // nobody has confirmed anything lately
	theirs := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "A new switch", "10.0.0.66"), Access: v3("thief")}).GetDevice().GetInfrastructureDeviceId()
	same := &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Switches", Access: v3("thief")}
	refused(t, "entering other credentials for a login with a stolen session", s.UpdateSnmpLogin, same, connect.CodeFailedPrecondition, "your password again")
	// Even if it had the same, by somebody who has just signed in, sharing it takes the password too.
	signedIn := func() apiv1connect.InfrastructureServiceClient { return f.as("acme-admin").infrastructure() }
	call(t, signedIn().UpdateSnmpLogin, same)
	_, err := s.PutSnmpLoginsTogether(t.Context(), connect.NewRequest(&apiv1.PutSnmpLoginsTogetherRequest{
		InfrastructureDeviceIds: []string{theirs}, Into: &apiv1.PutSnmpLoginsTogetherRequest_LoginId{LoginId: login},
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "your password again") {
		t.Errorf("sharing it doesn't take the password: %v", err)
	}
	// The same with a new login, which the thief would name.
	if _, err := s.PutSnmpLoginsTogether(t.Context(), connect.NewRequest(&apiv1.PutSnmpLoginsTogetherRequest{
		InfrastructureDeviceIds: []string{theirs}, Into: &apiv1.PutSnmpLoginsTogetherRequest_Name{Name: "All"},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "your password again") {
		t.Errorf("sharing a new one doesn't take the password: %v", err)
	}
	call(t, signedIn().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Switches", Access: v3("real")})
	for _, d := range east.config().GetInfrastructureDevices() {
		if name := d.GetCredentials().GetUser().GetName(); d.GetInfrastructureDeviceId() == theirs && name != "thief" {
			t.Errorf("the thief's address gets the login %q", name)
		}
	}
}

// Which devices could share a login is there for an administrator who has just confirmed who they are. Everything else
// about the logins is there for each administrator.
func TestIntegrationWhoSeesWhatCouldShareALogin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	add := func(name, address string, a *apiv1.SnmpAccess) *apiv1.CreateInfrastructureDeviceResponse {
		return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, address), Access: a})
	}
	add("Core", "10.0.0.1", v3("reader"))
	add("Attic", "10.0.0.2", v3("reader"))
	add("Roof", "10.0.0.3", v2c(hush+" roof", nil))
	call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Roofs", Access: v2c(hush+" roof", nil)})
	list := func() *apiv1.ListSnmpLoginsResponse { return call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}) }
	fresh := list()
	if len(fresh.GetLogins()) != 1 || len(fresh.GetSame()) != 2 {
		t.Errorf("right after signing in, there are %d logins and %d offers, want 1 and 2", len(fresh.GetLogins()), len(fresh.GetSame()))
	}

	f.clock.advance(confirmedFor)
	later := list()
	if len(later.GetSame()) != 0 {
		t.Errorf("later, there are still the offers %v", later.GetSame())
	}
	if diff := cmp.Diff(fresh.GetLogins(), later.GetLogins(), protocmp.Transform()); diff != "" {
		t.Errorf("later, the logins are others (-before +after):\n%s", diff)
	}
	// Neither does adding something say more than what was added.
	made := add("Cellar", "10.0.0.4", v3("reader")).GetDevice()
	if a := made.GetAccess(); a.GetLogin() != nil || a.GetUsername() != "reader" {
		t.Errorf("a device with credentials of its own has the access %v", a)
	}
	one := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Readers", Access: v3("reader")}).GetLogin()
	if len(one.GetDevices()) != 0 {
		t.Errorf("a new login is taken by %v", one.GetDevices())
	}
	if again := list(); len(again.GetLogins()) != 2 || len(again.GetSame()) != 0 {
		t.Errorf("after that, there are %d logins and the offers %v", len(again.GetLogins()), again.GetSame())
	}
	call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	if again := list(); len(again.GetSame()) != 2 {
		t.Errorf("after confirming it again, there are the offers %v", again.GetSame())
	}
}
