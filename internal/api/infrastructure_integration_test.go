//go:build integration

package api

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func (b *browser) infrastructure() apiv1connect.InfrastructureServiceClient {
	return apiv1connect.NewInfrastructureServiceClient(b, b.f.web.URL)
}

// readBy are the settings of a device in the LAN of the eyes.
func readBy(eye, name, address string) *apiv1.InfrastructureSettings {
	return &apiv1.InfrastructureSettings{Name: name, Address: address, Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: eye, Profile: "auto"}
}

// hushed checks that no secret is anywhere that someone could read it.
func (f *fixture) hushed(what string, answers ...proto.Message) {
	f.t.Helper()
	for _, m := range answers {
		if raw, err := proto.Marshal(m); err != nil || bytes.Contains(raw, []byte(hush)) {
			f.t.Errorf("%s: an answer has a secret in it, or can't be encoded: %v", what, err)
		}
	}
	if strings.Contains(f.log.String(), hush) {
		f.t.Errorf("%s: the log has a secret in it", what)
	}
	for _, table := range []string{"infrastructure_devices", "infrastructure_snmp", "infrastructure_vrfs", "snmp_logins", "audit_log", "eye_configs", "outbox"} {
		var found bool
		if err := f.pool.QueryRow(f.t.Context(), `SELECT EXISTS (SELECT 1 FROM `+table+` x WHERE x::text LIKE '%' || $1 || '%' OR x::text LIKE '%' || encode($1::text::bytea, 'hex') || '%')`, hush).Scan(&found); err != nil || found {
			f.t.Errorf("%s: the table %s has a secret in it: %v, %v", what, table, found, err)
		}
	}
}

func TestIntegrationInfrastructure(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	b := f.as("acme-admin")
	s := b.infrastructure()

	// The site and the address space follow from the eye.
	set := readBy("east", "Core", "10.0.0.1")
	set.SiteId, set.AddressSpaceId, set.Port, set.Profile = "", "", 0, ""
	set.Vrfs = []*apiv1.InfrastructureSettings_Vrf{{Name: "guests", AddressSpaceId: "lab", Context: "vrf-guests"}, {Name: "voice", AddressSpaceId: "lab"}}
	set.FdbMinutes = 10
	set.Ports = []*apiv1.InfrastructureSettings_Port{{Name: "1/0/1", TreatAs: "edge"}, {Name: "1/0/2", TreatAs: "uplink"}}
	made := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: v3("reader")}).GetDevice()
	want := proto.CloneOf(set)
	want.SiteId, want.AddressSpaceId, want.Port, want.Profile = "hq", "lan", 161, "auto"
	if diff := cmp.Diff(want, made.GetSettings(), protocmp.Transform()); diff != "" {
		t.Errorf("the device isn't as it was asked for (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(&apiv1.InfrastructureDevice_Access{Version: "v3", VersionInUse: "v3", Username: "reader", AuthProtocol: "sha256", PrivProtocol: "aes128"}, made.GetAccess(), protocmp.Transform()); diff != "" {
		t.Errorf("what's shown of the credentials (-want +got):\n%s", diff)
	}
	if made.GetPoller().GetName() != "acme East" || made.GetSite().GetName() != "acme HQ" || len(made.GetWarnings()) != 0 || made.GetCreatedAt() == nil ||
		made.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING {
		t.Errorf("the device is %v", made)
	}
	id := made.GetInfrastructureDeviceId()

	told := func(e *keyedEye) []*enrollv1.InfrastructureDevice { return e.config().GetInfrastructureDevices() }
	if d := told(east); len(d) != 1 || d[0].GetInfrastructureDeviceId() != id || d[0].GetPort() != 161 || !bytes.Equal(d[0].GetIp(), []byte{10, 0, 0, 1}) ||
		d[0].GetCredentials().GetUser().GetPrivPassphrase() != hush+" priv" || len(d[0].GetVrfs()) != 2 || d[0].GetVrfs()[0].GetContext() != "vrf-guests" || len(d[0].GetSchedules()) != 1 {
		t.Errorf("the eye is told about %d devices, and not what it needs to read this one", len(d))
	}
	if len(told(west)) != 0 {
		t.Error("the other eye is told about it too")
	}

	// It moves to the other eye, and keeps its credentials.
	set = proto.CloneOf(want)
	set.Name, set.PollerEyeId, set.Vrfs = "Core router", "west", set.Vrfs[1:]
	set.Ports = []*apiv1.InfrastructureSettings_Port{{Name: "1/0/1", TreatAs: "uplink"}}
	moved := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: set}).GetDevice()
	if diff := cmp.Diff(set, moved.GetSettings(), protocmp.Transform()); diff != "" {
		t.Errorf("after the change (-want +got):\n%s", diff)
	}
	if len(told(east)) != 0 {
		t.Error("the eye that read it before still does")
	}
	if d := told(west); len(d) != 1 || d[0].GetCredentials().GetUser().GetAuthPassphrase() != hush+" auth" || len(d[0].GetVrfs()) != 1 {
		t.Errorf("the new eye is told about %d devices, and not what it needs", len(d))
	}

	// With the old credentials, someone could have them sent somewhere else.
	update := func(change func(*apiv1.UpdateInfrastructureDeviceRequest)) *apiv1.UpdateInfrastructureDeviceRequest {
		r := &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: proto.CloneOf(set)}
		change(r)
		return r
	}
	refused(t, "another address", s.UpdateInfrastructureDevice, update(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.Address = "10.0.0.66" }), connect.CodeInvalidArgument, "entered again")
	refused(t, "another port", s.UpdateInfrastructureDevice, update(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.Port = 1161 }), connect.CodeInvalidArgument, "entered again")
	changed := call(t, s.UpdateInfrastructureDevice, update(func(r *apiv1.UpdateInfrastructureDeviceRequest) {
		r.Settings.Address, r.Access = "10.0.0.2", v2c(hush+" all", map[string]string{"voice": hush + " voice"})
	})).GetDevice()
	if a := changed.GetAccess(); a.GetVersion() != "v2c" || a.GetUsername()+a.GetAuthProtocol()+a.GetPrivProtocol() != "" || !slices.Equal(a.GetVrfs(), []string{"voice"}) || len(changed.GetWarnings()) != 2 {
		t.Errorf("with a community string, it's %v", changed)
	}
	if d := told(west)[0]; d.GetCredentials().GetCommunity().GetCommunity() != hush+" all" || d.GetVrfs()[0].GetCommunity() != hush+" voice" {
		t.Error("the eye isn't told about the community strings")
	}
	// What the settings don't mention stays, and so does the VRF's own.
	set.Address, set.TopologyMinutes = "10.0.0.2", 60
	call(t, s.UpdateInfrastructureDevice, update(func(*apiv1.UpdateInfrastructureDeviceRequest) {}))
	if d := told(west)[0]; d.GetVrfs()[0].GetCommunity() != hush+" voice" || len(d.GetSchedules()) != 4 {
		t.Errorf("after another change, the eye has %d schedules, or has lost the VRF's community string", len(d.GetSchedules()))
	}

	// Whoever has read the warning can have it asked for all the same, or never, and the eye hears of it.
	for careful, want := range map[string]enrollv1.CarefulNeighbors{
		"anyway": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_ANYWAY, "never": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_NEVER, "": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_UNSPECIFIED,
	} {
		set.CarefulNeighbors = careful
		saved := call(t, s.UpdateInfrastructureDevice, update(func(*apiv1.UpdateInfrastructureDeviceRequest) {})).GetDevice()
		if got := told(west)[0].GetCarefulNeighbors(); got != want || saved.GetSettings().GetCarefulNeighbors() != careful {
			t.Errorf("with %q, the eye is told %v, and the page %q", careful, got, saved.GetSettings().GetCarefulNeighbors())
		}
	}
	set.CarefulNeighbors = ""
	refused(t, "something else about risky neighbors", s.UpdateInfrastructureDevice, update(func(r *apiv1.UpdateInfrastructureDeviceRequest) { r.Settings.CarefulNeighbors = "always" }), connect.CodeInvalidArgument, "anyway, never")

	// An exclusion in the address space of a switch is news for whoever reads it.
	before := west.config().GetVersion()
	x := call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.2", AddressSpaceId: "lan"}).GetExclusion()
	if c := west.config(); c.GetVersion() != before+1 || len(c.GetExclusions()) != 1 {
		t.Errorf("the eye isn't told to leave the switch alone: %v", c.GetExclusions())
	}
	refused(t, "an excluded address", s.UpdateInfrastructureDevice, update(func(*apiv1.UpdateInfrastructureDeviceRequest) {}), connect.CodeInvalidArgument, "is excluded")
	call(t, b.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x.GetExclusionId()})

	all := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{})
	if len(all.GetDevices()) != 1 || all.GetDevices()[0].GetSettings().GetName() != "Core router" {
		t.Errorf("the devices are %v", all)
	}
	f.hushed("while it's there", all, made, moved, changed)

	refused(t, "deleting its address space", b.settings().DeleteAddressSpace, &apiv1.DeleteAddressSpaceRequest{AddressSpaceId: "lab"}, connect.CodeFailedPrecondition, "a VRF of a router still uses")
	call(t, s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	if len(told(west)) != 0 || len(call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()) != 0 {
		t.Error("the device is still there")
	}
	refused(t, "deleting it twice", s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id}, connect.CodeNotFound, "")
}

// The same address in another address space is another device. The credentials of the first one are
// none of its business, whichever way the address space changes.
func TestIntegrationCredentialsStayInTheirAddressSpace(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'lab', 'hq', 'Lab eye', 'lab')`)
	east, lab := f.enrolled("acme", "east"), f.enrolled("acme", "lab")
	b := f.as("acme-admin")
	s := b.infrastructure()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	update := func(site, space, eye string, access *apiv1.SnmpAccess) *apiv1.UpdateInfrastructureDeviceRequest {
		set := readBy(eye, "Core", "10.0.0.1")
		set.SiteId, set.AddressSpaceId = site, space
		return &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: set, Access: access}
	}
	const again = "entered again"
	refused(t, "another address space and eye", s.UpdateInfrastructureDevice, update("hq", "lab", "lab", nil), connect.CodeInvalidArgument, again)
	refused(t, "another address space, and nobody who reads it yet", s.UpdateInfrastructureDevice, update("hq", "lab", "", nil), connect.CodeInvalidArgument, again)

	// It's in the site's address space, and that's another one now.
	call(t, s.UpdateInfrastructureDevice, update("annex", "", "east", nil))
	call(t, b.settings().UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "annex", Name: "Annex", AddressSpaceId: "lab"})
	refused(t, "the site's address space, which has changed", s.UpdateInfrastructureDevice, update("annex", "", "lab", nil), connect.CodeInvalidArgument, again)
	refused(t, "the address space of the eye's site", s.UpdateInfrastructureDevice, func() *apiv1.UpdateInfrastructureDeviceRequest {
		f.exec(`UPDATE eyes SET site_id = 'annex' WHERE org_id = 'acme' AND eye_id = 'lab'`)
		return update("", "", "lab", nil)
	}(), connect.CodeInvalidArgument, again)
	if n := len(lab.config().GetInfrastructureDevices()); n != 0 {
		t.Errorf("the eye in the other address space has %d switches", n)
	}
	if d := east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials().GetUser().GetName() != "reader" {
		t.Errorf("the first eye has %d switches, or not the credentials", len(d))
	}

	// What stays in its address space keeps them, and new ones are good for the other one.
	call(t, s.UpdateInfrastructureDevice, update("annex", "lan", "east", nil))
	call(t, s.UpdateInfrastructureDevice, update("annex", "", "lab", v3("other")))
	if d := lab.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials().GetUser().GetName() != "other" || len(east.config().GetInfrastructureDevices()) != 0 {
		t.Errorf("with new credentials, the eye in the other address space has %d switches", len(d))
	}
}

// A host sends to a network that it's attached to directly, whichever address space is meant. So an
// eye can't read a device at such an address in another address space: somebody else is there.
func TestIntegrationAttachedToAnotherAddressSpace(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	b := f.as("acme-admin")
	s := b.infrastructure()
	here := onVLAN("east", "eth0", "10.0.7.0/24")
	here.AddressSpaceId = "lab"
	attached := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: here}).GetRange()
	core := &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.7.1"), Access: v3("reader")}
	refused(t, "a device behind an interface to somewhere else", s.CreateInfrastructureDevice, core, connect.CodeInvalidArgument, "attached to 10.0.7.0/24 in another address space")
	call(t, b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: attached.GetRangeId()})
	call(t, s.CreateInfrastructureDevice, core)
	refused(t, "such an interface when there's the device already", b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: here}, connect.CodeFailedPrecondition, "acme East reads Core over SNMP")
	here.AddressSpaceId = "lan"
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: here})
}

// An eye can be attached to networks with the same addresses in two address spaces, because sweeping
// goes by the interface. SNMP goes by the host's routes, and those know nothing of address spaces.
func TestIntegrationAttachedToTwoAddressSpaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	b := f.as("acme-admin")
	s := b.infrastructure()
	add := func(eye, iface, cidr, space string) *apiv1.CreateRangeRequest {
		r := onVLAN(eye, iface, cidr)
		r.AddressSpaceId = space
		return &apiv1.CreateRangeRequest{Settings: r}
	}
	device := func(eye, name, address, space string) *apiv1.CreateInfrastructureDeviceRequest {
		set := readBy(eye, name, address)
		set.AddressSpaceId = space
		return &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: v3("reader")}
	}
	const says = "in another address space"
	for i, other := range []string{"10.0.%d.0/25", "10.0.%d.0/24", "10.0.%d.0/23"} { // a smaller one, the same and a larger one
		net := 10 + 2*i
		first, second := fmt.Sprintf("10.0.%d.0/24", net), fmt.Sprintf(other, net)
		address, name := fmt.Sprintf("10.0.%d.10", net), fmt.Sprint("Switch ", i)
		call(t, b.settings().CreateRange, add("east", fmt.Sprintf("eth%d", 2*i), first, "lan"))
		saved := call(t, s.CreateInfrastructureDevice, device("east", name, address, "lan")).GetDevice()

		// The second network comes when the switch is there already.
		refused(t, second+" later", b.settings().CreateRange, add("east", fmt.Sprintf("eth%d", 2*i+1), second, "lab"), connect.CodeFailedPrecondition, "acme East reads "+name)
		call(t, s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: saved.GetInfrastructureDeviceId()})
		call(t, b.settings().CreateRange, add("east", fmt.Sprintf("eth%d", 2*i+1), second, "lab"))
		for _, space := range []string{"lan", "lab"} {
			refused(t, second+" first, and a switch in "+space, s.CreateInfrastructureDevice, device("east", name, address, space), connect.CodeInvalidArgument, says)
		}
		// Another eye that isn't attached to both can read it.
		call(t, s.CreateInfrastructureDevice, device("west", name, address, "lan"))
	}
	// Of the larger one, only the part that isn't in both is clear.
	refused(t, "an address in both", s.CreateInfrastructureDevice, device("east", "Both", "10.0.10.20", "lan"), connect.CodeInvalidArgument, says)
	call(t, s.CreateInfrastructureDevice, device("east", "One", "10.0.10.200", "lan"))
	call(t, s.CreateInfrastructureDevice, device("east", "Other", "10.0.15.1", "lab"))
}

func TestIntegrationInfrastructureRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'lab', 'hq', 'Lab', 'lab')`)
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	create := func(change func(*apiv1.CreateInfrastructureDeviceRequest)) *apiv1.CreateInfrastructureDeviceRequest {
		r := &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")}
		change(r)
		return r
	}
	id := call(t, s.CreateInfrastructureDevice, create(func(*apiv1.CreateInfrastructureDeviceRequest) {})).GetDevice().GetInfrastructureDeviceId()

	for name, code := range map[string]connect.Code{"acme-member": connect.CodePermissionDenied, "": connect.CodeUnauthenticated} {
		other := f.browser()
		if name != "" {
			other = f.as(name)
		}
		refused(t, "the list for "+name, other.infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}, code, "")
		refused(t, "a new one by "+name, other.infrastructure().CreateInfrastructureDevice, create(func(*apiv1.CreateInfrastructureDeviceRequest) {}), code, "")
		refused(t, "a test by "+name, other.infrastructure().TestInfrastructureDevice, &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: id}, code, "")
	}
	other := f.as("other-admin").infrastructure()
	refused(t, "another organization's change", other.UpdateInfrastructureDevice,
		&apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "x", "10.0.0.1"), Access: v3("reader")}, connect.CodeNotFound, "")
	refused(t, "another organization's deletion", other.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id}, connect.CodeNotFound, "")
	refused(t, "another organization's test", other.TestInfrastructureDevice, &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: id}, connect.CodeNotFound, "")

	for says, tt := range map[string]struct {
		code   connect.Code
		change func(*apiv1.CreateInfrastructureDeviceRequest)
	}{
		`there's already a device called "Core"`: {connect.CodeAlreadyExists, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.Address = "10.0.0.9" }},
		"already a device at 10.0.0.1":           {connect.CodeAlreadyExists, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.Name = "Edge" }},
		"it needs a login":                       {connect.CodeInvalidArgument, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Access = nil }},
		"no such eye":                            {connect.CodeNotFound, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.PollerEyeId = "x" }},
		"no such site":                           {connect.CodeNotFound, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.SiteId = "x" }},
		"no such address space":                  {connect.CodeNotFound, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.AddressSpaceId = "x" }},
		"a site, or an eye":                      {connect.CodeInvalidArgument, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.PollerEyeId, r.Settings.SiteId = "", "" }},
		"192.0.2.1 is on the internet":           {connect.CodeInvalidArgument, func(r *apiv1.CreateInfrastructureDeviceRequest) { r.Settings.Address = "192.0.2.1" }},
		"Lab can't reach 10.0.0.9 in acme LAN": {connect.CodeInvalidArgument, func(r *apiv1.CreateInfrastructureDeviceRequest) {
			r.Settings.Address, r.Settings.PollerEyeId = "10.0.0.9", "lab"
		}},
	} {
		refused(t, says, s.CreateInfrastructureDevice, create(tt.change), tt.code, says)
	}

	// It's fine once the eye is in the network itself, or the network is the organization's.
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0.30", "192.0.2.0/24")})
	call(t, s.CreateInfrastructureDevice, create(func(r *apiv1.CreateInfrastructureDeviceRequest) {
		r.Settings.Name, r.Settings.Address = "Next door", "192.0.2.1"
	}))
	call(t, b.settings().AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "203.0.113.0/24"})
	call(t, s.CreateInfrastructureDevice, create(func(r *apiv1.CreateInfrastructureDeviceRequest) {
		r.Settings.Name, r.Settings.Address = "Far away", "203.0.113.1"
	}))
	call(t, s.CreateInfrastructureDevice, create(func(r *apiv1.CreateInfrastructureDeviceRequest) {
		r.Settings.Name, r.Settings.Address = "Private", "fd00::1"
	}))

	// Now none of that can change under them.
	ranges := call(t, b.settings().GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()
	smaller := proto.CloneOf(ranges[0].GetSettings())
	smaller.Cidr = "192.0.2.128/25"
	refused(t, "a smaller range", b.settings().UpdateRange, &apiv1.UpdateRangeRequest{RangeId: ranges[0].GetRangeId(), Settings: smaller},
		connect.CodeFailedPrecondition, "acme East reads Next door over SNMP, and couldn't after this: 192.0.2.1 is on the internet")
	refused(t, "no range", b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: ranges[0].GetRangeId()}, connect.CodeFailedPrecondition, "reads Next door")
	refused(t, "somebody else's network", b.settings().RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: "203.0.113.0/24"}, connect.CodeFailedPrecondition, "reads Far away")
	refused(t, "an eye with other routes", b.eyes().UpdateEye, &apiv1.UpdateEyeRequest{EyeId: "east", Name: "acme East", SiteId: "hq", RoutedAddressSpaceId: "lab"},
		connect.CodeFailedPrecondition, "acme East can't reach 10.0.0.1 in acme LAN")
	if n := len(call(t, b.settings().GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()); n != 1 {
		t.Errorf("there are %d ranges, want the one that couldn't be deleted", n)
	}
	// Once nobody reads it, the range can go.
	for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if set := d.GetSettings(); set.GetName() == "Next door" {
			set.PollerEyeId, set.Name = "", "Next door, off"
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
		}
	}
	call(t, b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: ranges[0].GetRangeId()})

	// Without the keys, nothing is saved.
	bare := newFixtureOn(t, f.pool, withKey(t))
	refused(t, "a server without a key for secrets", bare.as("acme-admin").infrastructure().CreateInfrastructureDevice,
		create(func(r *apiv1.CreateInfrastructureDeviceRequest) {
			r.Settings.Name, r.Settings.Address = "New", "10.0.0.77"
		}), connect.CodeFailedPrecondition, "PANOPTES_SECRETS_KEY")
	if n := len(call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()); n != 4 {
		t.Errorf("there are %d devices, want 4", n)
	}
	f.hushed("after all that was refused")
}

// The page shows how the eye is doing with each device.
func TestIntegrationInfrastructureStatus(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	add := func(eye, name, address string) string {
		return call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy(eye, name, address), Access: v3("reader")}).
			GetDevice().GetInfrastructureDeviceId()
	}
	good, gone, off := add("east", "Good", "10.0.0.1"), add("east", "Gone", "10.0.0.2"), add("", "Off", "10.0.0.3")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'bare', 'Bare', '10.0.0.4', 'hq', 'lan', 'east')`)
	f.mustHear("acme", "east", beat(&enrollv1.AppliedEyeConfig{Version: east.config().GetVersion()}, func(h *eyev1.Heartbeat) {
		h.Collectors = []*eyev1.CollectorStatus{
			onDevice(snmpSystem, good, colOK, ""), onDevice(snmpFDB, good, colOK, ""), onDevice(snmpSystem, gone, colError, "it doesn't answer"), onDevice(snmpFDB, gone, colError, "it doesn't answer"),
		}
	}))
	got := map[string]string{}
	for _, d := range call(t, b.infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		got[d.GetInfrastructureDeviceId()] = fmt.Sprintf("%s: %s (%d)", strings.TrimPrefix(d.GetState().String(), "INFRASTRUCTURE_STATE_"), d.GetMessage(), len(d.GetCollectors()))
	}
	want := map[string]string{
		good: "OK:  (2)", gone: "ERROR: it doesn't answer (2)", off: "OFF: Nobody reads it. Choose an eye for that. (0)", "bare": "OFF: There's no login for it yet. (0)",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the devices are (-want +got):\n%s", diff)
	}
	eye := call(t, b.eyes().GetEye, &apiv1.GetEyeRequest{EyeId: "east"}).GetEye()
	if eye.GetState() != apiv1.EyeState_EYE_STATE_DEGRADED || !slices.Equal(eye.GetProblems(), []string{"Gone can't be read: it doesn't answer"}) || eye.GetStatus().GetCollectors()[0].GetDevice().GetName() != "Good" {
		t.Errorf("the eye is %v", eye)
	}
	refused(t, "testing one that nobody reads", b.infrastructure().TestInfrastructureDevice, &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: off}, connect.CodeFailedPrecondition, "choose an eye")
	refused(t, "testing one without credentials", b.infrastructure().TestInfrastructureDevice, &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: "bare"}, connect.CodeFailedPrecondition, "no login")
	refused(t, "testing without a message bus", b.infrastructure().TestInfrastructureDevice, &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: good}, connect.CodeUnavailable, "isn't connected")
}

// Commands reach the eye that polls a device, with the permissions of a real message bus.
func TestIntegrationInfrastructureCommands(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	f := newFixtureOn(t, i.DB.App, func(c *Config) {
		c.NATS, c.Configs, c.Secrets = i.API, &server.Configs{Key: i.Configs.Key}, enrolltest.Secrets(t)
	})
	hash, err := newPasswords(cheap).hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'acme-admin', 'admin', $1)`, hash)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'home')`)
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	set := readBy("east", "Core", "10.0.0.1")
	set.AddressSpaceId = "home"
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	test, poll := &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: id}, &apiv1.PollInfrastructureDeviceRequest{InfrastructureDeviceId: id}
	refused(t, "an eye that isn't there", s.TestInfrastructureDevice, test, connect.CodeUnavailable, "East doesn't answer")

	nc := i.NATS.Eye(t, "acme", "hq", "east")
	reader, err := wire.NewConsumer(wire.Commands, "acme", f.srv.log)
	if err != nil {
		t.Fatal(err)
	}
	newest, _ := east.newest() // the relay may have sent it already
	var reply atomic.Pointer[eyev1.CommandReply]
	if _, err := nc.Subscribe(natsauth.EyeSubject(bus.CommandSubject("acme", "east")), func(m *nats.Msg) {
		got, err := reader.Decode(bus.CommandSubject("acme", "east"), m.Header, m.Data)
		if err != nil {
			t.Error(err)
			return
		}
		switch c := got.Body.(*eyev1.Command); {
		case c.GetTestDevice() != nil:
			if d := c.GetTestDevice(); d.GetInfrastructureDeviceId() != id || d.GetConfigVersion() != newest.GetVersion() || d.GetConfigVersion() == 0 {
				t.Errorf("the eye is asked to test %v", d)
			}
		case !slices.Equal(c.GetCollectNow().GetInfrastructureDeviceIds(), []string{id}) || len(c.GetCollectNow().GetRangeIds()) > 0:
			t.Errorf("the eye is asked for %v", c)
		}
		data, err := bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}.Wrap(reply.Load(), 1)
		if err == nil {
			err = m.Respond(data)
		}
		if err != nil {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	const accepted = eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED
	reply.Store(&eyev1.CommandReply{Outcome: accepted, DeviceTest: &eyev1.DeviceTest{Failure: &envelopev1.SnapshotError{
		Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, Message: "It doesn't take the passphrase.",
	}}})
	if p := call(t, s.TestInfrastructureDevice, test).GetProblem(); p.GetKind() != "credentials" || p.GetMessage() != "It doesn't take the passphrase." {
		t.Errorf("wrong credentials: %v", p)
	}
	reply.Store(&eyev1.CommandReply{Outcome: accepted, DeviceTest: &eyev1.DeviceTest{System: &envelopev1.SnmpSystemRows{SysName: proto.String("core")}, Profile: enrollv1.SnmpProfile_SNMP_PROFILE_STANDARD}})
	if r := call(t, s.TestInfrastructureDevice, test); r.GetProblem() != nil || r.GetSystem().GetName() != "core" || r.GetProfile() != "standard" {
		t.Errorf("a good device: %v", r)
	}
	reply.Store(&eyev1.CommandReply{Outcome: accepted})
	refused(t, "an answer without a result", s.TestInfrastructureDevice, test, connect.CodeFailedPrecondition, "too old")
	reply.Store(&eyev1.CommandReply{Outcome: accepted, Started: 5, AlreadyRunning: 1})
	if r := call(t, s.PollInfrastructureDevice, poll); r.GetStarted() != 5 || r.GetAlreadyRunning() != 1 {
		t.Errorf("reading it now: %v", r)
	}
	reply.Store(&eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, Message: "the device's address is excluded"})
	refused(t, "an excluded device", s.TestInfrastructureDevice, test, connect.CodeFailedPrecondition, "East can't test it: the device's address is excluded")
	reply.Store(&eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND})
	refused(t, "an old eye", s.TestInfrastructureDevice, test, connect.CodeFailedPrecondition, "too old")
}

// A switch goes out of service and comes back as it was, also if another was there in between.
func TestIntegrationSwitchOutOfService(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	add := func(name string) string {
		return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, "10.0.0.1"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	}
	take := func(id string) *apiv1.InfrastructureDevice {
		return call(t, s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id}).GetDevice()
	}
	listed := func(out bool) (names string) {
		for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{OutOfService: out}).GetDevices() {
			names += d.GetSettings().GetName() + " " + d.GetInfrastructureDeviceId() + "\n"
		}
		return names
	}
	reads := func(want ...string) {
		t.Helper()
		var got []string
		for _, d := range east.config().GetInfrastructureDevices() {
			got = append(got, d.GetInfrastructureDeviceId())
		}
		if !slices.Equal(got, want) {
			t.Errorf("the eye reads %v, want %v", got, want)
		}
	}
	first := add("Core")
	f.device("acme", "core", "active")
	f.exec(`UPDATE infrastructure_devices SET device_id = 'core'`)
	before := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
	back := &apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: first}
	refused(t, "bringing back what isn't away", s.BringInfrastructureDeviceBack, back, connect.CodeFailedPrecondition, "in service")

	d := take(first)
	if d.GetOutOfServiceAt() == nil || d.GetPoller() != nil || d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF || d.GetDeviceId() != "core" {
		t.Errorf("out of service, it's %v", d)
	}
	if again := take(first); !again.GetOutOfServiceAt().AsTime().Equal(d.GetOutOfServiceAt().AsTime()) {
		t.Error("taking it out of service twice changes when that was")
	}
	reads()
	if in, out := listed(false), listed(true); in != "" || out != "Core "+first+"\n" {
		t.Errorf("in service are %q, and out of service %q", in, out)
	}
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, now() FROM infrastructure_devices ON CONFLICT DO NOTHING`)
	if sites := call(t, f.as("acme-admin").topology().ListTopologySites, &apiv1.ListTopologySitesRequest{}).GetSites(); slices.ContainsFunc(sites, func(x *apiv1.TopologySite) bool { return x.GetPolled() > 0 }) {
		t.Errorf("the map still counts it: %v", sites)
	}
	if m := call(t, f.as("acme-admin").topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"}); strings.Contains(m.String(), "Core") {
		t.Errorf("it's still on the map: %v", m)
	}
	refused(t, "changing it", s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: first, Settings: readBy("east", "Core", "10.0.0.1")}, connect.CodeFailedPrecondition, "bring it back")
	refused(t, "reading it", s.PollInfrastructureDevice, &apiv1.PollInfrastructureDeviceRequest{InfrastructureDeviceId: first}, connect.CodeFailedPrecondition, "")

	// Another one has its name and its address. It has to go first.
	second := add("Core")
	reads(second)
	refused(t, "a name that's another's", s.BringInfrastructureDeviceBack, back, connect.CodeAlreadyExists, "Core")
	f.exec(`UPDATE infrastructure_devices SET name = 'New core' WHERE infrastructure_device_id = $1`, second)
	refused(t, "an address that's another's", s.BringInfrastructureDeviceBack, back, connect.CodeAlreadyExists, "10.0.0.1")
	take(second)
	after := call(t, s.BringInfrastructureDeviceBack, back).GetDevice()
	if diff := cmp.Diff(before, after, protocmp.Transform()); diff != "" {
		t.Errorf("once it's back, it isn't what it was (-want +got):\n%s", diff)
	}
	reads(first)
	if c := east.config().GetInfrastructureDevices()[0].GetCredentials().GetUser(); c.GetAuthPassphrase() != hush+" auth" {
		t.Error("the eye has another login for it")
	}

	// What has been excluded meanwhile isn't read again.
	take(first)
	f.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'no', '10.0.0.1/32')`)
	refused(t, "an address that's excluded by now", s.BringInfrastructureDeviceBack, back, connect.CodeInvalidArgument, "is excluded")
}

// Whoever looks at a switch that isn't read because its login isn't sent sees why, and what helps.
func TestIntegrationWhyALoginIsKeptBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")})
	is := func(why string, state apiv1.InfrastructureState, says string, v3 bool) {
		t.Helper()
		f.exec(`UPDATE infrastructure_snmp SET withheld = $1`, why)
		d := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
		if d.GetState() != state || !strings.Contains(d.GetMessage(), says) || d.GetAnsweredV3() != v3 {
			t.Errorf("%q: it's %v, %q, and has answered over SNMPv3: %v", why, d.GetState(), d.GetMessage(), d.GetAnsweredV3())
		}
	}
	is("", apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "", false)
	is("contested_address", apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "Its login isn't sent, because two devices have its address, and nobody knows which of them would get the login. Find out", false)
	is("excluded", apiv1.InfrastructureState_INFRASTRUCTURE_STATE_EXCLUDED, "", false)
	f.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id) SELECT org_id, infrastructure_device_id, now(), now(), 'engine' FROM infrastructure_devices`)
	is("", apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "", true)
}

// The page of the network gear says twice why a login isn't sent: at the device, and in the list of its network. Both say the same,
// for every reason, whether somebody has set the device up by hand or its network looks after it.
func TestIntegrationBothPlacesSayTheSame(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: v3("gear")}).GetLogin().GetLoginId()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")})
	network := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{login}, EyeIds: []string{"east"},
	}}).GetNetwork().GetManagementNetworkId()
	for _, step := range []struct{ what, sql string }{
		{"set up by hand", ""},
		{"with a community string", `UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`},
		{"with an approved MAC address", `UPDATE infrastructure_snmp SET approved_macs = '{00:00:5e:00:53:01}'`},
		{"looked after by its network", `UPDATE infrastructure_devices SET by_network = true`},
	} {
		if step.sql != "" {
			f.exec(step.sql)
		}
		for _, r := range mayuse.Reasons {
			f.exec(`UPDATE infrastructure_snmp SET withheld = $1`, string(r))
			d := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
			g := call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: network}).GetGear()[0]
			if g.GetState() != apiv1.GearState_GEAR_STATE_LEFT_ALONE || g.GetWhy() == "" || g.GetHelp() == "" {
				t.Errorf("%s, %q: in the list, it's %v: %q, %q", step.what, r, g.GetState(), g.GetWhy(), g.GetHelp())
				continue
			}
			want := fmt.Sprintf("Its login isn't sent, because %s. %s.", g.GetWhy(), strings.ToUpper(g.GetHelp()[:1])+g.GetHelp()[1:])
			if r == mayuse.Excluded { // the page has its own words for the state, and the way back is in the list
				want = ""
			}
			if r == mayuse.LeftAlone { // nothing is wrong with it
				want = "Its network is left alone."
			}
			if d.GetMessage() != want {
				t.Errorf("%s, %q: the device says %q, and the list %q", step.what, r, d.GetMessage(), want)
			}
			// Where the words say that somebody should approve a MAC address, the page has to offer it.
			if offers := d.GetMacMismatch(); d.GetAccess().GetVersion() == "v2c" && strings.Contains(strings.ToLower(want), "approve") && !offers {
				t.Errorf("%s, %q: somebody should approve a MAC address, and can't: %q", step.what, r, d.GetMessage())
			}
		}
	}
}

// With another address, another port or another login, nobody has proved yet that they're the device that the login is for.
// A new name changes nothing about that, and neither does another eye.
func TestIntegrationWhoHasSignedIsForgotten(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	f.enrolled("acme", "east")
	f.enrolled("acme", "west")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: v3("shared")}).GetLogin().GetLoginId()
	takes := &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: login}}
	set := readBy("east", "Core", "10.0.0.1")
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: set, Access: takes}).GetDevice().GetInfrastructureDeviceId()
	update := func(access *apiv1.SnmpAccess, change func(*apiv1.InfrastructureSettings)) func() {
		return func() {
			change(set)
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: set, Access: access})
		}
	}
	nothing := func(*apiv1.InfrastructureSettings) {}
	for _, step := range []struct {
		what    string
		do      func()
		forgets bool // whom the login is for
		anew    bool // what's read under the config from before doesn't say whom it's for, and what was read before says nothing any more
	}{
		{"another name", update(nil, func(s *apiv1.InfrastructureSettings) { s.Name = "Center" }), false, false},
		{"the same login, chosen again", update(takes, nothing), false, false},
		{"another eye", update(nil, func(s *apiv1.InfrastructureSettings) { s.PollerEyeId = "west" }), false, false},
		{"another address", update(nil, func(s *apiv1.InfrastructureSettings) { s.Address = "10.0.0.2" }), true, true},
		{"another port", update(nil, func(s *apiv1.InfrastructureSettings) { s.Port = 10161 }), false, true},
		// The one that worked last goes on, and so does whom that is for.
		{"other secrets for all that share the login", func() {
			call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: v3("other")})
		}, false, false},
		{"a community string for all that share it", func() {
			call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: v2c("open", nil)})
		}, false, true},
		{"another name for the login", func() { call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Everybody's"}) }, false, false},
		{"a login of its own", update(v3("own"), nothing), false, true},
	} {
		f.exec(`UPDATE infrastructure_snmp SET engine_id = 'engine', engine_after = 0, own_macs = '{00:00:5e:00:53:01}'`)
		f.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok) VALUES ('acme', 'east', 'snmp_interfaces', 'device', $1, $2, $2, $2, true) ON CONFLICT DO NOTHING`, id, noon)
		var before int64
		if err := f.pool.QueryRow(t.Context(), `SELECT max(c.version) FROM infrastructure_devices d JOIN eye_configs c ON c.eye_id = d.poller_eye_id`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		step.do()
		var known, macs bool
		var after, newest int64
		if err := f.pool.QueryRow(t.Context(), `SELECT s.engine_id IS NOT NULL, cardinality(s.own_macs) > 0, s.engine_after, (SELECT max(c.version) FROM eye_configs c WHERE c.eye_id = d.poller_eye_id)
			FROM infrastructure_snmp s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)`).Scan(&known, &macs, &after, &newest); err != nil {
			t.Fatal(err)
		}
		if known == step.forgets || macs != known {
			t.Errorf("%s: that it has signed is still known: %v, and its MAC addresses: %v", step.what, known, macs)
		}
		var read int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM collection_coverage WHERE target_kind = 'device' AND target = $1`, id).Scan(&read); err != nil || (read == 0) != step.anew {
			t.Errorf("%s: that it was read counts %d times, %v", step.what, read, err)
		}
		// What the eye still reads under the config from before says nothing about what there is now.
		if step.anew && (after != before || newest <= after) {
			t.Errorf("%s: what's read after version %d counts, and the first with the change is %d", step.what, after, newest)
		}
	}
}

// Two devices have the address where a switch is read from now on, and it was the old one that had proved itself. So the
// very first config with the change is without the login, and not only the one that somebody writes a minute later. At the same address,
// a new login is only for the engine that has signed: a stranger who has the address gets nothing.
func TestIntegrationTheFirstConfigForgetsToo(t *testing.T) {
	t.Parallel()
	type client = apiv1connect.InfrastructureServiceClient
	for name, test := range map[string]struct {
		stays bool
		do    func(*testing.T, client, string, string)
	}{
		"another address": {false, func(t *testing.T, s apiv1connect.InfrastructureServiceClient, id, _ string) {
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "Core", "10.0.0.2")})
		}},
		"a community string": {false, func(t *testing.T, s apiv1connect.InfrastructureServiceClient, _, login string) {
			call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: v2c("open", nil)})
		}},
		"back in service": {true, func(t *testing.T, s apiv1connect.InfrastructureServiceClient, id, _ string) {
			call(t, s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
			call(t, s.BringInfrastructureDeviceBack, &apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: id})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			east := f.enrolled("acme", "east")
			s := f.as("acme-admin").infrastructure()
			login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: v3("shared")}).GetLogin().GetLoginId()
			id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: login}}}).
				GetDevice().GetInfrastructureDeviceId()
			f.exec(`UPDATE infrastructure_snmp SET engine_id = 'engine'`)
			f.exec(`INSERT INTO router_states (org_id, infrastructure_device_id, told_until, shown) VALUES ('acme', $1, $2, true)`, id, noon)
			f.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok) VALUES ('acme', 'east', 'snmp_interfaces', 'device', $1, $2, $2, $2, true)`, id, noon)
			f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '10.0.0.1', 'infinity'), ('acme', 'lan', '10.0.0.2', 'infinity')`)
			test.do(t, s, id, login)
			d := east.config().GetInfrastructureDevices()
			if len(d) != 1 || (d[0].GetCredentials() != nil) != test.stays || (d[0].GetWithheldBecause() == "") != test.stays || (string(d[0].GetEngineId()) == "engine") != test.stays {
				t.Errorf("the eye is told %v", d)
			}
			// Another router can be one that calls everybody reachable.
			var states int
			if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM router_states`).Scan(&states); err != nil || states != 0 {
				t.Errorf("what's known of how the router before it told whom it reaches: %d rows, %v", states, err)
			}
			// Nor has it been read like this.
			if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM collection_coverage WHERE target_kind = 'device'`).Scan(&states); err != nil || states != 0 {
				t.Errorf("that it was read before still counts: %d rows, %v", states, err)
			}
		})
	}
}

// Two routers list a host, and only the first ever reached it. When somebody deleted that one, nobody knew of its last
// sign any more, and the host was gone two minutes later by the word of the other.
func TestIntegrationADeletedRouterTakesNobodyAlong(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	b := f.as("acme-admin")
	site := ""
	if err := f.pool.QueryRow(t.Context(), `SELECT site_id FROM sites WHERE org_id = 'acme' ORDER BY 1 LIMIT 1`).Scan(&site); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"old", "new"} {
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', $1, $1, ('203.0.113.' || $2::text)::inet, $3, 'lan')`, id, fmt.Sprint(i+1), site)
	}
	// Somebody that only the second one lists. Whom both do. And one of whom the second doesn't say how sure it is.
	f.exec(`INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval, stated_from)
		SELECT 'acme', r || n, r, 'lan', ('192.0.2.' || n)::inet, ('00:00:5e:00:53:' || n)::macaddr, $1, '5 minutes', CASE WHEN n < 12 THEN $1::timestamptz END FROM unnest('{old,new}'::text[]) r, generate_series(10, 12) n WHERE r = 'new' OR n > 10`, daysAgo(3))
	f.exec(`INSERT INTO router_reached (org_id, infrastructure_device_id, address_space_id, ip, mac, first_at, last_at) SELECT 'acme', 'old', 'lan', ('192.0.2.' || n)::inet, ('00:00:5e:00:53:' || n)::macaddr, $1, $1 FROM generate_series(11, 12) n`, noon.Add(-time.Hour))
	if _, err := b.infrastructure().DeleteInfrastructureDevice(t.Context(), connect.NewRequest(&apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: "old"})); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(host(ip) || ' ' || CASE stated_from WHEN $1 THEN 'as before' WHEN $2 THEN 'from now on' ELSE coalesce(stated_from::text, 'never') END, ', ' ORDER BY ip)
		FROM router_listings WHERE infrastructure_device_id = 'new'`, daysAgo(3), noon).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "192.0.2.10 as before, 192.0.2.11 from now on, 192.0.2.12 never"; got != want {
		t.Errorf("since when the other router has told: %s, want %s", got, want)
	}
}

// Two administrators approve a MAC address for the same switch while a reading of it is being stored. Both wait for that, so
// neither is lost, and the switch is read again.
func TestIntegrationTwoApproveDuringAReading(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ before, device, login string }{
		"it finds other hardware there": {`SELECT`, `UPDATE infrastructure_devices SET other_at = now()`, `UPDATE infrastructure_snmp SET approved_macs = '{}'`},
		"that was known before":         {`UPDATE infrastructure_devices SET other_at = now()`, `UPDATE infrastructure_devices SET device_id = NULL`, `UPDATE infrastructure_snmp SET own_macs = '{}'`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			f.enrolled("acme", "east")
			f.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'acme-member'`)
			one, two := f.as("acme-admin").infrastructure(), f.as("acme-member").infrastructure()
			id := call(t, one.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Closet", "10.0.0.5"), Access: v2c("secret-comm", nil)}).GetDevice().GetInfrastructureDeviceId()
			f.exec(test.before)

			ctx := t.Context()
			reading, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reading.Rollback(context.WithoutCancel(ctx)) }()
			for _, sql := range []string{`SELECT pg_advisory_xact_lock(hashtextextended('switches acme', 0))`, test.device} { // as ingest does
				if _, err := reading.Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			var me int32
			if err := reading.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&me); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 2)
			for mac, s := range map[string]apiv1connect.InfrastructureServiceClient{"00:00:5e:00:53:01": one, "00:00:5e:00:53:02": two} {
				go func() {
					_, err := s.ApproveInfrastructureMac(ctx, connect.NewRequest(&apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: mac}))
					done <- err
				}()
			}
			for start, waits := time.Now(), false; !waits && len(done) < 2; time.Sleep(5 * time.Millisecond) {
				if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, me).Scan(&waits); err != nil {
					t.Fatal(err)
				}
				if time.Since(start) > 20*time.Second {
					t.Fatal("nobody waits for the reading, and nobody is done")
				}
			}
			if _, err := reading.Exec(ctx, test.login); err != nil {
				t.Errorf("the reading isn't stored: %v", err)
			} else if err := reading.Commit(ctx); err != nil {
				t.Error(err)
			}
			_ = reading.Rollback(ctx)
			for range 2 {
				if err := <-done; err != nil {
					t.Errorf("a MAC address isn't approved: %v", err)
				}
			}
			var got string
			if err := f.pool.QueryRow(ctx, `SELECT coalesce((SELECT string_agg(m::text, ' ' ORDER BY m) FROM unnest(s.approved_macs) m), 'none') || CASE WHEN d.other_at IS NULL THEN '' ELSE ', and it still counts as other hardware' END
				FROM infrastructure_snmp s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)`).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if want := "00:00:5e:00:53:01 00:00:5e:00:53:02"; got != want {
				t.Errorf("approved are %s, want %s", got, want)
			}
		})
	}
}

// Approved MAC guards SNMPv2c on attached networks: a stranger taking over the IP of an offline switch
// never gets the community string, the switch's page explains what changed, and approving the new MAC
// (with password confirmation) resumes polling.
func TestIntegrationApprovedMacProtectsV2CAndCanBeUpdated(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	f.exec(`UPDATE eye_keys SET approved = true`)
	f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, true, false, now())`)
	f.device("acme", "sw-dev", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-sw', 'lan', '10.0.0.5', '00:00:5e:00:53:01', 'sw-dev', 1, now(), now(), now(), '30 minutes')`)

	admin := f.as("acme-admin")
	s := admin.infrastructure()
	created := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("east", "Closet", "10.0.0.5"),
		Access:   v2c("secret-comm", nil),
	}).GetDevice()
	id := created.GetInfrastructureDeviceId()
	if !slices.Equal(created.GetApprovedMacs(), []string{"00:00:5e:00:53:01"}) || created.GetCurrentMac() != "00:00:5e:00:53:01" || created.GetMacMismatch() {
		t.Fatalf("after create: approved=%v current=%q mismatch=%v", created.GetApprovedMacs(), created.GetCurrentMac(), created.GetMacMismatch())
	}
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || fmt.Sprintf("%x", devs[0].GetOnlyMac()) != "00005e005301" || len(devs[0].GetOnlyMacs()) != 1 {
		t.Fatalf("eye config after create: %+v", devs)
	}

	// Switch goes off and another device (or replaced hardware) takes its IP.
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:02' WHERE binding_id = 'b-sw'`)
	// Renaming the switch must NOT overwrite approved_macs!
	renamed := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: id,
		Settings:               readBy("east", "Closet-2", "10.0.0.5"),
	}).GetDevice()
	if !slices.Equal(renamed.GetApprovedMacs(), []string{"00:00:5e:00:53:01"}) || renamed.GetCurrentMac() != "00:00:5e:00:53:02" || !renamed.GetMacMismatch() {
		t.Fatalf("after rename: approved=%v current=%q mismatch=%v", renamed.GetApprovedMacs(), renamed.GetCurrentMac(), renamed.GetMacMismatch())
	}
	if renamed.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR ||
		!strings.Contains(renamed.GetMessage(), "00:00:5e:00:53:02") ||
		!strings.Contains(renamed.GetMessage(), "00:00:5e:00:53:01") ||
		!strings.Contains(renamed.GetMessage(), "approve the new MAC") {
		t.Fatalf("unexpected state/message on MAC mismatch: %v %q", renamed.GetState(), renamed.GetMessage())
	}
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || devs[0].GetCredentials() != nil {
		t.Fatalf("eye config must strip credentials on MAC mismatch: %+v", devs)
	}

	// Reject invalid MAC.
	refused(t, "invalid MAC", s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "not-a-mac"}, connect.CodeInvalidArgument, "isn't a unicast MAC address")

	// Approve the new MAC -> ADDS it (for stacks/pairs), resumes polling with both OnlyMacs, and clears withheld.
	approved := call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "00:00:5e:00:53:02"}).GetDevice()
	if !slices.Equal(approved.GetApprovedMacs(), []string{"00:00:5e:00:53:01", "00:00:5e:00:53:02"}) || approved.GetMacMismatch() || approved.GetState() == apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR {
		t.Fatalf("after approve: approved=%v mismatch=%v state=%v msg=%q", approved.GetApprovedMacs(), approved.GetMacMismatch(), approved.GetState(), approved.GetMessage())
	}
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || devs[0].GetCredentials() == nil || len(devs[0].GetOnlyMacs()) != 2 {
		t.Fatalf("eye config after approve: %+v", devs)
	}

	// Remove the old MAC -> only 53:02 remains, still polling cleanly.
	removed := call(t, s.RemoveInfrastructureMac, &apiv1.RemoveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "00:00:5e:00:53:01"}).GetDevice()
	if !slices.Equal(removed.GetApprovedMacs(), []string{"00:00:5e:00:53:02"}) || removed.GetMacMismatch() {
		t.Fatalf("after remove old: approved=%v mismatch=%v", removed.GetApprovedMacs(), removed.GetMacMismatch())
	}
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || devs[0].GetCredentials() == nil || len(devs[0].GetOnlyMacs()) != 1 || fmt.Sprintf("%x", devs[0].GetOnlyMacs()[0]) != "00005e005302" {
		t.Fatalf("eye config after remove old: %+v", devs)
	}

	// Up to 8 approved MACs are allowed; the 9th is refused.
	for i := 3; i <= 9; i++ {
		call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: fmt.Sprintf("00:00:5e:00:53:%02x", i)})
	}
	refused(t, "9th MAC", s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "00:00:5e:00:53:0a"}, connect.CodeFailedPrecondition, "at most 8")

	// Removing the active MAC withholds credentials again (OtherMAC).
	removedActive := call(t, s.RemoveInfrastructureMac, &apiv1.RemoveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "00:00:5e:00:53:02"}).GetDevice()
	if !removedActive.GetMacMismatch() || removedActive.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR {
		t.Fatalf("after removing active MAC: mismatch=%v state=%v msg=%q", removedActive.GetMacMismatch(), removedActive.GetState(), removedActive.GetMessage())
	}
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || devs[0].GetCredentials() != nil {
		t.Fatalf("eye config must strip credentials after active MAC removed: %+v", devs)
	}
}

// Orders of events around the approved MAC of a switch:
// 1) Offline v2c switch on attached network must withhold credentials until a MAC is approved.
// 2) Missing or down eye_addresses must never strip OnlyMac or bypass OtherMAC.
// 3) Another eye in the same address space seeing a different MAC in bindings must withhold even when poller_eye_id has no attached range.
// 4) Multicast MACs must be refused.
func TestIntegrationV2CApprovedMacOrdersOfEvents(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	west := f.enrolled("acme", "west")
	f.exec(`UPDATE eye_keys SET approved = true`)
	f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`)
	admin := f.as("acme-admin")
	s := admin.infrastructure()

	// 1. Add v2c switch while offline (no binding yet) on an attached IPv4 network: must NOT hand out credentials.
	offline := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("east", "Offline-SW", "10.0.0.10"),
		Access:   v2c("secret-offline", nil),
	}).GetDevice()
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || devs[0].GetCredentials() != nil {
		t.Errorf("1) offline attached v2c switch leaked credentials with no approved MAC: %+v", devs)
	}

	// 4. Multicast MAC must be refused.
	refused(t, "multicast MAC", s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{
		InfrastructureDeviceId: offline.GetInfrastructureDeviceId(), Mac: "01:00:5e:00:53:01",
	}, connect.CodeInvalidArgument, "")

	// Approve unicast MAC -> now eye_addresses is STILL empty (re-enrolled eye before first heartbeat!):
	// config MUST STILL include OnlyMac (never nil!).
	call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{
		InfrastructureDeviceId: offline.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:10",
	})
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || len(devs[0].GetOnlyMac()) == 0 {
		t.Errorf("2a) re-enrolled eye without eye_addresses lost OnlyMac: %+v", devs)
	}

	// Link down (eye_addresses.up = false) must also keep OnlyMac.
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, false, false, now())`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: offline.GetInfrastructureDeviceId(),
		Settings:               readBy("east", "Offline-SW-2", "10.0.0.10"),
	})
	if devs := east.config().GetInfrastructureDevices(); len(devs) != 1 || len(devs[0].GetOnlyMac()) == 0 {
		t.Errorf("2b) down interface lost OnlyMac: %+v", devs)
	}

	// 3. Second eye (west, no attached range) polls a switch whose approved MAC is 53:20 while east recorded attacker 53:99 in bindings:
	// west MUST NOT receive the community string!
	f.device("acme", "sw2", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-sw2', 'lan', '10.0.0.20', '00:00:5e:00:53:20', 'sw2', 1, now(), now(), now(), '30 minutes')`)
	sw2 := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("west", "Polled-By-West", "10.0.0.20"),
		Access:   v2c("secret-west", nil),
	}).GetDevice()
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:99' WHERE binding_id = 'b-sw2'`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: sw2.GetInfrastructureDeviceId(),
		Settings:               readBy("west", "Polled-By-West-2", "10.0.0.20"),
	})
	if devs := west.config().GetInfrastructureDevices(); len(devs) != 1 || devs[0].GetCredentials() != nil {
		t.Errorf("3) polling eye without attached range leaked v2c credentials despite attacker MAC in bindings: %+v", devs)
	}

	// Saving or moving a v2c switch onto an IP with a multicast MAC or active
	// contest_until='infinity' must NOT auto-approve that MAC.
	f.device("acme", "mcast", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-mcast', 'lan', '10.0.0.21', '01:00:5e:00:53:21', 'mcast', 1, now(), now(), now(), '30 minutes')`)
	mcastSW := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("east", "Mcast-SW", "10.0.0.21"),
		Access:   v2c("secret-mcast", nil),
	}).GetDevice()
	if len(mcastSW.GetApprovedMacs()) != 0 {
		t.Errorf("3b) saving v2c switch on multicast MAC auto-approved %v", mcastSW.GetApprovedMacs())
	}

	f.device("acme", "inf", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-inf', 'lan', '10.0.0.22', '00:00:5e:00:53:22', 'inf', 1, now(), now(), now(), '30 minutes')`)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '10.0.0.22', 'infinity')`)
	infSW := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("east", "Inf-SW", "10.0.0.22"),
		Access:   v2c("secret-inf", nil),
	}).GetDevice()
	if len(infSW.GetApprovedMacs()) != 0 {
		t.Errorf("3b) saving v2c switch on contest_until=infinity auto-approved %v", infSW.GetApprovedMacs())
	}
	// Moving an existing switch onto a multicast IP must also NOT auto-approve.
	f.device("acme", "mcast2", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-mcast2', 'lan', '10.0.0.23', '01:00:5e:00:53:23', 'mcast2', 1, now(), now(), now(), '30 minutes')`)
	moved := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: infSW.GetInfrastructureDeviceId(),
		Settings:               readBy("east", "Inf-SW", "10.0.0.23"),
		Access:                 v2c("secret-inf", nil),
	}).GetDevice()
	if len(moved.GetApprovedMacs()) != 0 {
		t.Errorf("3b) moving v2c switch onto multicast MAC auto-approved %v", moved.GetApprovedMacs())
	}

	// When two devices answer for the address at once, the page says two devices answer at once (not replaced) and does not populate a single replacement current_mac.
	f.mustHear("acme", "east", beat(&enrollv1.AppliedEyeConfig{Version: east.config().GetVersion()}, func(h *eyev1.Heartbeat) {
		h.Collectors = []*eyev1.CollectorStatus{
			onDevice(snmpSystem, offline.GetInfrastructureDeviceId(), colError,
				"the device's address belongs to another device now, or to two at once (00:00:5e:00:53:10, 00:00:5e:00:53:99), so nothing was sent"),
		}
	}))
	var dualDev *apiv1.InfrastructureDevice
	for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if d.GetInfrastructureDeviceId() == offline.GetInfrastructureDeviceId() {
			dualDev = d
		}
	}
	if dualDev == nil || !strings.Contains(strings.ToLower(dualDev.GetMessage()), "two devices") || strings.Contains(strings.ToLower(dualDev.GetMessage()), "replaced") || dualDev.GetCurrentMac() != "" {
		t.Errorf("dual-answer switch message/currentMac wrong: msg=%q currentMac=%q", dualDev.GetMessage(), dualDev.GetCurrentMac())
	}
}

// More orders of events around the approved MAC:
// - routed switch ignores bindings whose only source is snmp_addresses (switch's own word).
// - removing the last approved MAC is refused ("approve the new one first") so a routed switch cannot drop its guard without a password.
// - failover pair with both contesting MACs approved keeps credentials; unapproved contest for v2c without approved MAC tells admin to approve its MAC and mentions pairs.
// - routed v2c switch says in a warning that nobody sees its MAC address.
// - attached eye sweeps, routed eye polls -> when switch goes offline (no current_mac), login is withheld with "isn't seen at the moment", and resumes automatically when back.
// - deleting or changing an attached range to routed requires password when a polled v2c switch loses its attached range.
func TestIntegrationV2CApprovedMacMoreOrdersOfEvents(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	west := f.enrolled("acme", "west")
	f.exec(`UPDATE eye_keys SET approved = true`)
	// east is attached to 10.0.0.0/24; 10.99.0.0/24 is purely routed (no eye attached).
	rLan := call(t, f.as("acme-admin").settings().CreateRange, &apiv1.CreateRangeRequest{
		Settings: &apiv1.RangeSettings{
			EyeId: "east", Cidr: "10.0.0.0/24", SiteId: "hq", AddressSpaceId: "lan",
			Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: "eth0", SweepMinutes: 15}},
		},
	}).GetRange().GetRangeId()
	f.exec(`INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES ('acme', 's', $1, 'lan', '10.0.0.0/24', now(), now())`, rLan)
	admin := f.as("acme-admin")
	s := admin.infrastructure()
	settings := admin.settings()

	findDev := func(id string) *apiv1.InfrastructureDevice {
		t.Helper()
		for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
			if d.GetInfrastructureDeviceId() == id {
				return d
			}
		}
		t.Fatalf("device %s not found", id)
		return nil
	}
	eyeHasCreds := func(e *keyedEye, id string) bool {
		t.Helper()
		for _, d := range e.config().GetInfrastructureDevices() {
			if d.GetInfrastructureDeviceId() == id {
				return d.GetCredentials() != nil
			}
		}
		return false
	}

	// routed switch (10.99.0.10, no attached range) with a binding whose only source is snmp_addresses.
	// Must NOT auto-approve from snmp_addresses, must NOT set CurrentMac, must NOT withhold via OtherMAC, and must warn that nobody sees its MAC address.
	f.device("acme", "rtd-dev", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', 'b-rtd-own', 'lan', '10.99.0.10', '00:00:5e:00:53:40', 'rtd-dev', 1, now(), now(), now(), '30 minutes', '[{"method":"snmp_addresses","reporter":"rtd"}]')`)
	rtd := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("west", "Routed-SW", "10.99.0.10"),
		Access:   v2c("secret-rtd", nil),
	}).GetDevice()
	if len(rtd.GetApprovedMacs()) != 0 {
		t.Errorf("routed switch auto-approved self-reported snmp_addresses MAC: %v", rtd.GetApprovedMacs())
	}
	if rtd.GetCurrentMac() != "" {
		t.Errorf("routed switch CurrentMac polluted by snmp_addresses-only binding: %q", rtd.GetCurrentMac())
	}
	if !eyeHasCreds(west, rtd.GetInfrastructureDeviceId()) {
		t.Errorf("routed switch without attached range should receive credentials")
	}
	const nobodySeesIt = "Nobody sees this device's MAC address, so the login goes to whoever has this address."
	if !slices.Contains(rtd.GetWarnings(), nobodySeesIt) {
		t.Errorf("routed v2c switch is missing the warning %q: got %v", nobodySeesIt, rtd.GetWarnings())
	}
	// Even if a routed switch has an approved MAC (e.g. from router ARP), a different snmp_addresses-only binding must NOT trigger OtherMAC.
	call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{
		InfrastructureDeviceId: rtd.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:41",
	})
	if !eyeHasCreds(west, rtd.GetInfrastructureDeviceId()) {
		t.Errorf("snmp_addresses-only binding (53:40) falsely triggered OtherMAC against approved 53:41")
	}

	// routed switch (no attached range) has 53:41 approved, router ARP (snmp_neighbors) reports
	// another MAC 53:42 (e.g. stack master changed). Because no eye is attached to 10.99.0.0/24, reading MUST NOT stop.
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:42', sources = '[{"method":"snmp_neighbors","reporter":"core-router"}]' WHERE binding_id = 'b-rtd-own'`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: rtd.GetInfrastructureDeviceId(),
		Settings:               readBy("west", "Routed-SW-2", "10.99.0.10"),
	})
	if !eyeHasCreds(west, rtd.GetInfrastructureDeviceId()) {
		t.Errorf("routed switch without attached range was withheld when router ARP reported another MAC (53:42 vs 53:41)")
	}
	// removing the last approved MAC (53:41) is still refused ("approve the new one first").
	refused(t, "removing last approved MAC", s.RemoveInfrastructureMac, &apiv1.RemoveInfrastructureMacRequest{
		InfrastructureDeviceId: rtd.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:41",
	}, connect.CodeFailedPrecondition, "approve the new one first")
	// Approving the new MAC first, then removing the old one succeeds.
	call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{
		InfrastructureDeviceId: rtd.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:42",
	})
	call(t, s.RemoveInfrastructureMac, &apiv1.RemoveInfrastructureMacRequest{
		InfrastructureDeviceId: rtd.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:41",
	})

	// IPv6 v2c switch carries the IPv6 warning sentence on its own page, not the IPv4 one.
	v6SW := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("west", "V6-SW", "fd00::10"),
		Access:   v2c("secret-v6", nil),
	}).GetDevice()
	const ipv6Warning = "Nobody checks the MAC address for IPv6, so the login goes to whoever has this address."
	if !slices.Contains(v6SW.GetWarnings(), ipv6Warning) {
		t.Errorf("IPv6 v2c switch missing IPv6 warning %q: got %v", ipv6Warning, v6SW.GetWarnings())
	}
	if slices.Contains(v6SW.GetWarnings(), nobodySeesIt) {
		t.Errorf("IPv6 v2c switch wrongly showed IPv4 warning %q: got %v", nobodySeesIt, v6SW.GetWarnings())
	}

	// failover pair on attached network (10.0.0.30).
	// While contested with no approved MAC, message mentions failover pair AND "approve its MAC address".
	f.device("acme", "pair-a", "active")
	f.device("acme", "pair-b", "active")
	f.device("acme", "pair-c", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, contested) VALUES
		('acme', 'b-pair-a', 'lan', '10.0.0.30', '00:00:5e:00:53:51', 'pair-a', 1, now(), now(), now(), '30 minutes', true)`)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until, contests)
		VALUES ('acme', 'lan', '10.0.0.30', 'infinity', '[{"macs":["00:00:5e:00:53:51","00:00:5e:00:53:52"]}]')`)
	pairSW := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("east", "Pair-SW", "10.0.0.30"),
		Access:   v2c("secret-pair", nil),
	}).GetDevice()
	if !strings.Contains(strings.ToLower(pairSW.GetMessage()), "pair") || !strings.Contains(strings.ToLower(pairSW.GetMessage()), "approve the mac address") {
		t.Errorf("c1-3/5) contested v2c without approved MAC message = %q, want mention of pair and approving its MAC", pairSW.GetMessage())
	}
	// Approve BOTH pair MACs -> attached poller east gets credentials with both OnlyMacs!
	call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: pairSW.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:51"})
	call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: pairSW.GetInfrastructureDeviceId(), Mac: "00:00:5e:00:53:52"})
	if !eyeHasCreds(east, pairSW.GetInfrastructureDeviceId()) {
		t.Errorf("failover pair with both contesting MACs approved had credentials withheld from attached poller")
	}
	// routed poller (west) reading the SAME approved pair during a realistic two-MAC contest MUST stay withheld
	// (because west cannot check MACs on the wire if M3 also answers, and identity's contest stays two-MAC).
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: pairSW.GetInfrastructureDeviceId(),
		Settings:               readBy("west", "Pair-SW-Routed", "10.0.0.30"),
	})
	if eyeHasCreds(west, pairSW.GetInfrastructureDeviceId()) {
		t.Errorf("routed poller received credentials for approved failover pair during two-MAC contest")
	}
	if msg := findDev(pairSW.GetInfrastructureDeviceId()).GetMessage(); !strings.Contains(strings.ToLower(msg), "same network") {
		t.Errorf("contested help text should say a pair is only read by an eye in the same network: %q", msg)
	}
	// After the contest ends (contest_until = now(), binding closed so current_mac is NULL) while the two-MAC contest
	// record is still in addresses.contests, routed poller west MUST stay withheld via NotSeenNow (not cleared by ApprovedPair).
	f.exec(`UPDATE addresses SET contest_until = now() WHERE address_space_id = 'lan' AND ip = '10.0.0.30'`)
	f.exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now(), contested = false WHERE binding_id = 'b-pair-a'`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: pairSW.GetInfrastructureDeviceId(),
		Settings:               readBy("west", "Pair-SW-Routed-After", "10.0.0.30"),
	})
	if eyeHasCreds(west, pairSW.GetInfrastructureDeviceId()) {
		t.Errorf("routed poller received credentials for failover pair after contest ended with no open binding (NotSeenNow cleared)")
	}
	if msg := findDev(pairSW.GetInfrastructureDeviceId()).GetMessage(); !strings.Contains(strings.ToLower(msg), "isn't seen at the moment") || !strings.Contains(strings.ToLower(msg), "delete") {
		t.Errorf("NotSeenNow help text should mention deleting the attached range: %q", msg)
	}
	// Switch back to attached poller east with an unapproved open binding during a two-MAC contest -> withheld too.
	f.exec(`UPDATE addresses SET contest_until = 'infinity' WHERE address_space_id = 'lan' AND ip = '10.0.0.30'`)
	f.exec(`UPDATE bindings SET closed_at = NULL, close_reason = NULL, relevant_until = NULL, contested = true, mac = '00:00:5e:00:53:59' WHERE binding_id = 'b-pair-a'`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: pairSW.GetInfrastructureDeviceId(),
		Settings:               readBy("east", "Pair-SW-Unapproved", "10.0.0.30"),
	})
	if eyeHasCreds(east, pairSW.GetInfrastructureDeviceId()) {
		t.Errorf("unapproved open binding during two-MAC contest did NOT withhold credentials")
	}

	// Eye A (east) is attached to 10.0.0.0/24; Eye B (west, routed) polls 10.0.0.35 with M1 approved.
	// When the switch goes offline (binding closed, current_mac NULL), west MUST NOT keep the community string;
	// as soon as east sees M1 again, west gets the login back automatically.
	f.device("acme", "off-dev", "active")
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-off', 'lan', '10.0.0.35', '00:00:5e:00:53:60', 'off-dev', 1, now(), now(), now(), '30 minutes')`)
	offSW := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("west", "Off-By-West", "10.0.0.35"),
		Access:   v2c("secret-off", nil),
	}).GetDevice()
	if !eyeHasCreds(west, offSW.GetInfrastructureDeviceId()) {
		t.Fatalf("c2-1 setup) west should have creds while east sees approved MAC")
	}
	f.exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE binding_id = 'b-off'`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: offSW.GetInfrastructureDeviceId(),
		Settings:               readBy("west", "Off-By-West-2", "10.0.0.35"),
	})
	if eyeHasCreds(west, offSW.GetInfrastructureDeviceId()) {
		t.Errorf("routed poller kept v2c credentials after attached-space switch went offline (no current_mac)")
	}
	if msg := findDev(offSW.GetInfrastructureDeviceId()).GetMessage(); !strings.Contains(strings.ToLower(msg), "isn't seen at the moment") {
		t.Errorf("withheld message = %q, want something with \"isn't seen at the moment\"", msg)
	}
	// Switch comes back -> east sees approved MAC -> west resumes automatically.
	f.exec(`UPDATE bindings SET closed_at = NULL, close_reason = NULL, relevant_until = NULL WHERE binding_id = 'b-off'`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: offSW.GetInfrastructureDeviceId(),
		Settings:               readBy("west", "Off-By-West-3", "10.0.0.35"),
	})
	if !eyeHasCreds(west, offSW.GetInfrastructureDeviceId()) {
		t.Errorf("routed poller did NOT resume credentials once approved MAC returned")
	}

	// deleting or converting east's attached range 10.0.0.0/24 to routed while a polled v2c switch is inside it
	// must require password confirmation (even when there is NO active contest on the switch!).
	// First clear pairSW's contest so no contest is active anywhere in 10.0.0.0/24.
	f.exec(`DELETE FROM bindings WHERE ip = '10.0.0.30'; DELETE FROM addresses WHERE ip = '10.0.0.30'`)
	// Create an unapproved offline v2c switch on 10.0.0.40 (withheld no_approved_mac, no contest).
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: readBy("east", "Unapproved-SW", "10.0.0.40"),
		Access:   v2c("secret-unapp", nil),
	})
	// Advance clock past confirmation window so confirmation is required again!
	f.clock.advance(confirmedFor)
	_, err := settings.UpdateRange(t.Context(), connect.NewRequest(&apiv1.UpdateRangeRequest{
		RangeId: rLan,
		Settings: &apiv1.RangeSettings{
			EyeId: "east", Cidr: "10.0.0.0/24", SiteId: "hq", AddressSpaceId: "lan",
			Reach: &apiv1.RangeSettings_Routed_{Routed: &apiv1.RangeSettings_Routed{Anchor: "10.0.0.1", SweepMinutes: 15}},
		},
	}))
	if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
		t.Errorf("UpdateRange attached->routed with polled v2c switch did not ask for password: %v", err)
	}
	_, err = settings.DeleteRange(t.Context(), connect.NewRequest(&apiv1.DeleteRangeRequest{RangeId: rLan}))
	if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
		t.Errorf("DeleteRange of attached range with polled v2c switch did not ask for password: %v", err)
	}
	// Confirming with password allows deleting the range.
	call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	call(t, settings.DeleteRange, &apiv1.DeleteRangeRequest{RangeId: rLan})
}

// After a switch leaves its address and another host becomes the open holder, switching the switch from SNMPv3 to v2c
// at the same address must not auto-approve the other host's MAC or send it the community string.
func TestIntegrationSwitchV3ToV2CDoesNotAutoApproveNewHoldersMAC(t *testing.T) {
	t.Parallel()
	const (
		swIP, otherIP = "192.0.2.10", "192.0.2.11"
		swMAC         = "00:00:5e:00:53:01"
		printerMAC    = "00:00:5e:00:53:02"
		otherMAC      = "00:00:5e:00:53:03"
	)
	for name, useLogin := range map[string]bool{"inline community string": false, "shared v2c login": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			east := f.enrolled("acme", "east")
			f.exec(`UPDATE eye_keys SET approved = true`)
			f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`)
			f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '192.0.2.250', 24, true, false, now())`)

			t0 := time.Date(2020, 1, 5, 10, 0, 0, 0, time.UTC)
			at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

			// t=0: S is read over SNMPv3 at swIP and linked to sw-dev.
			f.device("acme", "sw-dev", "active")
			f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'sw-dev'`)
			f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'sw-dev')`, swMAC)
			f.device("acme", "printer-dev", "active")
			f.device("acme", "other-dev", "active")

			admin := f.as("acme-admin")
			s := admin.infrastructure()
			created := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
				Settings: readBy("east", "Closet", swIP),
				Access:   v3("secret-v3"),
			}).GetDevice()
			id := created.GetInfrastructureDeviceId()
			f.exec(`UPDATE infrastructure_devices SET device_id = 'sw-dev' WHERE infrastructure_device_id = $1`, id)
			f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, $2)`, id, at(0))
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, relevant_until)
				VALUES ('acme', 'b-sw', 'lan', $1::text::inet, $2::text::macaddr, 'sw-dev', 1, $3, $4, 'taken', $3, $3, '30 minutes', $4)`,
				swIP, swMAC, at(0), at(110))

			// t=20, 50, 80: P gets closed contested rows while S's window hasn't elapsed yet.
			for i, m := range []int{20, 50, 80} {
				f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, relevant_until)
					VALUES ('acme', $1, 'lan', $2::text::inet, $3::text::macaddr, 'printer-dev', 0, $4, $4, 'contested', $4, $4, '30 minutes', $4)`,
					fmt.Sprintf("b-c-%d", i), swIP, printerMAC, at(m))
			}

			// t=110: hasLeft is true, so P gets the open uncontested binding at swIP.
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
				VALUES ('acme', 'b-printer', 'lan', $1::text::inet, $2::text::macaddr, 'printer-dev', 2, $3, $3, $3, '30 minutes')`,
				swIP, printerMAC, at(110))

			// t=120: admin switches S from v3 to v2c at the same address.
			access := v2c("secret-v2c", nil)
			if useLogin {
				loginID := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "V2C", Access: v2c("shared-v2c", nil)}).GetLogin().GetLoginId()
				access = &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: loginID}}
			}
			call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			updated := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
				InfrastructureDeviceId: id,
				Settings:               readBy("east", "Closet", swIP),
				Access:                 access,
			}).GetDevice()
			if len(updated.GetApprovedMacs()) != 0 {
				t.Fatalf("printer MAC was auto-approved on v3->v2c switch: %v", updated.GetApprovedMacs())
			}
			devs := east.config().GetInfrastructureDevices()
			if len(devs) != 1 || devs[0].GetCredentials() != nil || devs[0].GetWithheldBecause() == "" {
				t.Fatalf("eye config = %+v, want nil credentials with withheld_because set", devs)
			}
			var withheld string
			if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(withheld, '') FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, id).Scan(&withheld); err != nil || withheld != "no_approved_mac" {
				t.Fatalf("withheld = %q (%v), want no_approved_mac", withheld, err)
			}

			// If S itself is back, but with a MAC that it doesn't list, and hasn't answered since, still nothing is approved.
			f.exec(`DELETE FROM device_macs WHERE mac = $1::text::macaddr`, swMAC)
			f.exec(`UPDATE infrastructure_snmp SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128', approved_macs = '{}' WHERE infrastructure_device_id = $1`, id)
			f.exec(`UPDATE bindings SET device_id = 'sw-dev', mac = $1::text::macaddr WHERE binding_id = 'b-printer'`, swMAC)
			call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			noAns := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
				InfrastructureDeviceId: id,
				Settings:               readBy("east", "Closet", swIP),
				Access:                 v2c("secret-v2c-2", nil),
			}).GetDevice()
			if len(noAns.GetApprovedMacs()) != 0 {
				t.Fatalf("binding opened after last answer was auto-approved: %v", noAns.GetApprovedMacs())
			}

			// Once S has answered after an eye saw it there, switching v3->v2c at the same address approves S's own MAC.
			f.exec(`INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', $1::text::inet, $2, $3::text::macaddr)`, swIP, at(110), swMAC)
			f.exec(`UPDATE infrastructure_snmp SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128', approved_macs = '{}' WHERE infrastructure_device_id = $1`, id)
			f.exec(`UPDATE infrastructure_state SET answered_at = $2 WHERE infrastructure_device_id = $1`, id, at(115))
			call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			ownAns := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
				InfrastructureDeviceId: id,
				Settings:               readBy("east", "Closet", swIP),
				Access:                 v2c("secret-v2c-3", nil),
			}).GetDevice()
			if !slices.Equal(ownAns.GetApprovedMacs(), []string{swMAC}) {
				t.Fatalf("own answered binding was not auto-approved: %v", ownAns.GetApprovedMacs())
			}

			// Moving S to a new address still auto-approves the uncontested MAC there as before.
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
				VALUES ('acme', 'b-other', 'lan', $1::text::inet, $2::text::macaddr, 'other-dev', 1, $3, $3, $3, '30 minutes')`,
				otherIP, otherMAC, at(120))
			call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			moved := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
				InfrastructureDeviceId: id,
				Settings:               readBy("east", "Closet", otherIP),
				Access:                 v2c("secret-v2c-4", nil),
			}).GetDevice()
			if !slices.Equal(moved.GetApprovedMacs(), []string{otherMAC}) {
				t.Fatalf("moving to new address did not auto-approve: %v", moved.GetApprovedMacs())
			}
		})
	}
}

// A MAC that nobody has counts as the switch when it turns up at its address after the switch has left. It gets into the
// row that the switch has had for long, so that the switch answered since the row began says nothing about it.
func TestIntegrationSwitchV3ToV2CDoesNotAutoApproveAStrangersMAC(t *testing.T) {
	t.Parallel()
	const swIP, listed, stranger = "192.0.2.10", "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	t0 := time.Date(2020, 1, 5, 10, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	for name, tt := range map[string]struct {
		mac     string
		earlier []string
		method  string // how something was noticed there first, besides what the switch says itself
		first   int    // and when
		seen    int    // when an eye saw the MAC there for the first time
		opened  int    // when the row began; the switch answered last at 60
		owned   bool   // whether the MAC is another device's
		want    []string
	}{
		"it came after a listed one":                         {stranger, []string{listed}, "arp", 0, 200, 0, false, nil},
		"it came where no MAC had been seen":                 {stranger, nil, "arp", 200, 200, 0, false, nil},
		"something had answered there without a MAC":         {stranger, nil, "ip_sweep", -30, 75, -30, false, nil},
		"the one before it turned out to be somebody's":      {stranger, nil, "arp", 0, 200, 0, false, nil},
		"one that had the address before the switch":         {stranger, nil, "arp", 70, -20, 0, false, nil},
		"one that isn't listed was there before":             {stranger, nil, "arp", 10, 10, 0, false, []string{stranger}},
		"one that isn't listed is back after a while":        {stranger, nil, "arp", 180, 10, 180, false, nil},
		"a listed one came after one that isn't":             {listed, []string{stranger}, "arp", 0, 200, 0, false, []string{listed}},
		"a listed one is back, and hasn't answered since":    {listed, nil, "arp", 180, 180, 180, false, []string{listed}},
		"one that isn't listed was, and is another device's": {stranger, nil, "arp", 10, 10, 0, true, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			f.enrolled("acme", "east")
			f.exec(`UPDATE eye_keys SET approved = true`)
			f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`)
			f.device("acme", "sw-dev", "active")
			f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'sw-dev'`)
			f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'sw-dev')`, listed)
			admin := f.as("acme-admin")
			s := admin.infrastructure()
			id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Closet", swIP), Access: v3("secret-v3")}).GetDevice().GetInfrastructureDeviceId()
			f.exec(`UPDATE infrastructure_devices SET device_id = 'sw-dev' WHERE infrastructure_device_id = $1`, id)
			f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, $2)`, id, at(60))
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
				VALUES ('acme', 'b-sw', 'lan', $1::text::inet, $2::text::macaddr, coalesce($3::text[], '{}')::macaddr[], 'sw-dev', 1, $4, $6, $6, '30 minutes',
					jsonb_build_array(jsonb_build_object('method', 'snmp_addresses', 'reporter', 'east', 'first', $4::timestamptz, 'last', $4::timestamptz),
						jsonb_build_object('method', $7::text, 'reporter', 'east', 'first', $5::timestamptz, 'last', $6::timestamptz)))`,
				swIP, tt.mac, tt.earlier, at(tt.opened), at(tt.first), at(230), tt.method)
			f.exec(`INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', $1::text::inet, $2, $3::text::macaddr)`, swIP, at(tt.seen), tt.mac)
			if tt.owned {
				f.device("acme", "printer-dev", "active")
				f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'printer-dev')`, tt.mac)
			}

			call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			got := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
				InfrastructureDeviceId: id, Settings: readBy("east", "Closet", swIP), Access: v2c("secret-v2c", nil),
			}).GetDevice().GetApprovedMacs()
			if !slices.Equal(got, tt.want) {
				t.Errorf("approved by itself: %v, want %v", got, tt.want)
			}
		})
	}
}

// A switch whose interfaces can't be read answers for months without having a device. It has been at its address all the
// same, so whoever is there now isn't taken for it. Only if it has never answered, naming the address means whoever is there.
func TestIntegrationSwitchV3ToV2CWithoutADevice(t *testing.T) {
	t.Parallel()
	const swIP, printerMAC = "192.0.2.10", "00:00:5e:00:53:02"
	for name, answered := range map[string]bool{"it has answered": true, "it never has": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			f.enrolled("acme", "east")
			f.exec(`UPDATE eye_keys SET approved = true`)
			f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`)
			f.device("acme", "printer-dev", "active")
			admin := f.as("acme-admin")
			s := admin.infrastructure()
			id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Closet", swIP), Access: v3("secret-v3")}).GetDevice().GetInfrastructureDeviceId()
			if answered {
				f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, now() - interval '3 hours')`, id)
			}
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
				VALUES ('acme', 'b-printer', 'lan', $1::text::inet, $2::text::macaddr, 'printer-dev', 1, now() - interval '1 hour', now(), now(), '30 minutes')`, swIP, printerMAC)
			call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			got := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
				InfrastructureDeviceId: id, Settings: readBy("east", "Closet", swIP), Access: v2c("secret-v2c", nil),
			}).GetDevice().GetApprovedMacs()
			var want []string
			if !answered {
				want = []string{printerMAC}
			}
			if !slices.Equal(got, want) {
				t.Errorf("approved by itself: %v, want %v", got, want)
			}
		})
	}
}

// A linked switch is identified by its device. Before it answers, the only evidence can be the binding at its address.
func TestIntegrationDeleteByNetworkSwitchDoesNotLeaveAloneNewHolder(t *testing.T) {
	t.Parallel()
	const (
		swIP       = "192.0.2.20"
		swMAC      = "00:00:5e:00:53:11"
		printerMAC = "00:00:5e:00:53:12"
	)
	for name, tt := range map[string]struct {
		device, approved     string
		answered             bool
		holder, mac, deleted string
	}{
		"printer holds address":                                  {"sw-dev", "", false, "printer-dev", printerMAC, swMAC},
		"switch holds its own address":                           {"sw-dev", "", false, "sw-dev", swMAC, swMAC},
		"it has never answered":                                  {"", "", false, "printer-dev", printerMAC, printerMAC},
		"without a device, and its approved MAC is there":        {"", swMAC, false, "sw-dev", swMAC, swMAC},
		"without a device, and another MAC is there":             {"", swMAC, false, "printer-dev", printerMAC, swMAC},
		"it has answered, and nothing says which MAC is its own": {"", "", true, "printer-dev", printerMAC, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			f.enrolled("acme", "east")
			f.exec(`UPDATE eye_keys SET approved = true`)
			f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`)
			f.device("acme", "sw-dev", "active")
			f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'sw-dev'`)
			f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'sw-dev')`, swMAC)
			f.device("acme", "printer-dev", "active")

			admin := f.as("acme-admin")
			s := admin.infrastructure()
			loginID := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Net", Access: v3("secret-v3")}).GetLogin().GetLoginId()
			f.exec(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks)
				VALUES ('acme', 'mn-1', 'lan', '192.0.2.0/24', 'hq', false)`)
			id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
				Settings: readBy("east", "Closet", swIP),
				Access:   &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: loginID}},
			}).GetDevice().GetInfrastructureDeviceId()
			f.exec(`UPDATE infrastructure_devices SET by_network = true, device_id = nullif($2, '') WHERE infrastructure_device_id = $1`, id, tt.device)
			if tt.approved != "" {
				f.exec(`UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY[$2::text::macaddr] WHERE infrastructure_device_id = $1`, id, tt.approved)
			}
			if tt.answered {
				f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, now() - interval '1 day')`, id)
			}
			f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
				VALUES ('acme', 'b-1', 'lan', $1::text::inet, $2::text::macaddr, $3, 1, now(), now(), now(), '30 minutes')`,
				swIP, tt.mac, tt.holder)

			call(t, s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})

			var mac string
			if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(macs[1]::text, '') FROM deleted_gear WHERE org_id = 'acme' AND $1 = ANY (records)`, id).Scan(&mac); err != nil {
				t.Fatal(err)
			}
			if mac != tt.deleted {
				t.Errorf("left alone is %q, want %q", mac, tt.deleted)
			}
		})
	}
}

// A new switch gets a broken one's address, and somebody deletes the broken one's record. The new one can be in its binding by
// then. What's left alone is the old one, under its own MAC addresses, and never the new one, also if nothing else is known.
func TestIntegrationADeletedSwitchIsLeftAloneByItsOwnMAC(t *testing.T) {
	t.Parallel()
	const (
		swIP             = "192.0.2.20"
		listed, another  = "00:00:5e:00:53:11", "00:00:5e:00:53:13" // both of the old one's own
		unlisted, newOne = "00:00:5e:00:53:14", "00:00:5e:00:53:12"
	)
	t0 := time.Date(2020, 1, 5, 10, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	type row struct {
		device, mac string
		earlier     []string
		over        bool // it has ended
	}
	for name, tt := range map[string]struct {
		rows     []row          // the newest one last; the old one's begins at 0
		seen     map[string]int // when an eye saw a MAC there first; the old one answered last at 60
		approved []string
		owned    bool // the MAC that isn't listed is another device's
		lists    bool // the old one lists two MACs of its own
		history  bool // what has ended is only in the history
		want     []string
	}{
		"the new one is in its row":                    {rows: []row{{"sw-dev", newOne, []string{listed}, false}}, seen: map[string]int{listed: 1, newOne: 200}, lists: true, want: []string{listed, another}},
		"it is, and none of its own is known":          {rows: []row{{"sw-dev", newOne, nil, false}}, seen: map[string]int{newOne: 200}},
		"the new one is a device already":              {rows: []row{{"sw-dev", listed, nil, true}, {"new-dev", newOne, nil, false}}, seen: map[string]int{listed: 1, newOne: 200}, lists: true, want: []string{listed, another}},
		"it answered with a MAC that it doesn't list":  {rows: []row{{"sw-dev", unlisted, nil, false}}, seen: map[string]int{unlisted: 10}, lists: true, want: []string{listed, another, unlisted}},
		"it did, and the new one is in its row":        {rows: []row{{"sw-dev", newOne, []string{unlisted}, false}}, seen: map[string]int{unlisted: 10, newOne: 200}, want: []string{unlisted}},
		"it did, and that's only in the history":       {rows: []row{{"sw-dev", newOne, []string{unlisted}, true}, {"new-dev", newOne, nil, false}}, seen: map[string]int{unlisted: 10, newOne: 200}, history: true, want: []string{unlisted}},
		"it did, but the MAC is another device's":      {rows: []row{{"sw-dev", unlisted, nil, false}}, seen: map[string]int{unlisted: 10}, owned: true, lists: true, want: []string{listed, another}},
		"it had two of its own there":                  {rows: []row{{"sw-dev", listed, []string{another}, false}}, seen: map[string]int{listed: 1, another: 2}, lists: true, want: []string{listed, another}},
		"one was approved, and an eye never saw it":    {rows: []row{{"sw-dev", newOne, []string{unlisted}, false}}, seen: map[string]int{newOne: 200}, approved: []string{unlisted}, want: []string{unlisted}},
		"the new one was there before it, for a while": {rows: []row{{"sw-dev", newOne, nil, false}}, seen: map[string]int{newOne: -20}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			f.enrolled("acme", "east")
			f.exec(`UPDATE eye_keys SET approved = true`)
			f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-lan', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`)
			f.device("acme", "sw-dev", "active")
			f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'sw-dev'`)
			if tt.lists {
				f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'sw-dev'), ('acme', $2::text::macaddr, 'sw-dev')`, listed, another)
			}
			f.device("acme", "new-dev", "active")
			s := f.as("acme-admin").infrastructure()
			login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Net", Access: v3("secret-v3")}).GetLogin().GetLoginId()
			f.exec(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'mn-1', 'lan', '192.0.2.0/24', 'hq', false)`)
			id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
				Settings: readBy("east", "Closet", swIP), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: login}},
			}).GetDevice().GetInfrastructureDeviceId()
			f.exec(`UPDATE infrastructure_devices SET by_network = true, device_id = 'sw-dev' WHERE infrastructure_device_id = $1`, id)
			f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, $2)`, id, at(60))
			if len(tt.approved) > 0 {
				f.exec(`UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = $2::text[]::macaddr[] WHERE infrastructure_device_id = $1`, id, tt.approved)
			}
			for n, r := range tt.rows {
				f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, generation, opened_at, closed_at, close_reason, relevant_until, last_bound, last_observed, source_interval)
					VALUES ('acme', 'b-' || $1::int, 'lan', $2::text::inet, $3::text::macaddr, coalesce($4::text[], '{}')::macaddr[], $5, $1::int + 1, $6, CASE WHEN $7 THEN $8::timestamptz END, CASE WHEN $7 THEN 'taken' END, CASE WHEN $7 THEN $8::timestamptz END, $8, $8, '30 minutes')`,
					n, swIP, r.mac, r.earlier, r.device, at(200*n), r.over, at(200*n+200))
			}
			if tt.history {
				f.exec(`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
					SELECT org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, '[]', '[]' FROM bindings WHERE closed_at IS NOT NULL`)
				f.exec(`DELETE FROM bindings WHERE closed_at IS NOT NULL`)
			}
			// The new one also answers the question for its SNMPv3 engine there.
			f.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', $1::text::inet, 'east', 'new', 1, $2, $2, $2)`, swIP, at(350))
			for mac, minute := range tt.seen {
				f.exec(`INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', $1::text::inet, $2, $3::text::macaddr)`, swIP, at(minute), mac)
			}
			if tt.owned {
				f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'new-dev')`, unlisted)
			}
			call(t, s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
			rows, _ := f.pool.Query(t.Context(), `SELECT m::text FROM deleted_gear, unnest(macs) m WHERE org_id = 'acme' AND $1 = ANY (records) ORDER BY m`, id)
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if want := slices.Sorted(slices.Values(tt.want)); err != nil || !slices.Equal(got, want) {
				t.Errorf("deleted: %v (%v), want %v", got, err, want)
			}
			// The new one is read by itself, there and in any other network.
			var blocked string
			if err := f.pool.QueryRow(t.Context(), `SELECT concat_ws(' ', (SELECT cardinality(engine_ids) FROM deleted_gear WHERE $1 = ANY (records)),
					(SELECT count(*) FROM gear_deleted('acme', 'lan', $2::text::inet, $3::text::macaddr, 'new', '{}', '{}')), (SELECT count(*) FROM gear_deleted('acme', 'lan', $2::text::inet, NULL, 'new', '{}', '{}')))`, id, swIP, newOne).Scan(&blocked); err != nil || blocked != "0 0 0" {
				t.Errorf("the deletion's engines, and whether the new one counts as deleted by its MAC address and by its engine: %q (%v)", blocked, err)
			}
		})
	}
}
