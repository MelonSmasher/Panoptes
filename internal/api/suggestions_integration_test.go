//go:build integration

package api

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func TestIntegrationSuggestions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	suggested := func() []string {
		t.Helper()
		out := []string{}
		for _, g := range call(t, s.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
			by := g.GetHeard()[0]
			out = append(out, fmt.Sprintf("%s at %q in %s, heard by %s%s on %s", g.GetSettings().GetName(), g.GetSettings().GetAddress(), g.GetSettings().GetAddressSpaceId(),
				by.GetDevice().GetName(), by.GetEye().GetName(), by.GetPort()))
		}
		return out
	}
	if got := suggested(); len(got) != 0 {
		t.Errorf("from the start, it suggests %q", got)
	}

	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")})
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r', 'hq', 'lab', 'east', 'attached', '10.9.0.0/24', 'eth0')`)
	now := f.clock.now()
	hears := func(org, iface, name, address string, ago time.Duration) {
		t.Helper()
		f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
			VALUES ($1, 'east', $2, 'lldp', $3, '1', NULL, $3, '{bridge}', ARRAY[$4::inet], $5, $5)`, org, iface, name, address, now.Add(-ago))
	}
	hears("acme", "eth0", "Tagged", "10.9.0.3", time.Hour)
	// LLDP comes in below the VLAN interfaces, so it isn't clear in which of the eye's address spaces that
	// is. A range with the address says so.
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office', 'hq', 'lan', 'east', 'attached', '10.0.0.0/24', 'eno2.10')`)
	hears("acme", "eno2", "Below", "10.0.0.3", time.Hour)
	hears("acme", "eno2", "Unclear", "10.5.0.3", time.Hour)
	hears("acme", "eno2", "Core", "10.0.0.1", time.Hour) // the one that's there
	hears("acme", "eno2", "Gone", "10.0.0.4", 8*24*time.Hour)
	hears("other", "eno2", "Theirs", "10.0.0.5", time.Hour)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current)
		SELECT 'acme', infrastructure_device_id, 'Gi1/0/1', 'cdp', 'Attic', 'Gi0/1', '00:00:5e:00:53:07', 'Attic', '{bridge,router}', '{10.0.0.6,2001:db8::6}', $1, $1, true
		FROM infrastructure_devices WHERE org_id = 'acme'`, now)
	want := []string{
		`Attic at "10.0.0.6" in lan, heard by Core on Gi1/0/1`, `Below at "10.0.0.3" in lan, heard by acme East on eno2`, `Tagged at "10.9.0.3" in lab, heard by acme East on eth0`,
		`Unclear at "" in , heard by acme East on eno2`,
	}
	if got := suggested(); !slices.Equal(got, want) {
		t.Errorf("it suggests\n%q\nwant\n%q", got, want)
	}

	// One of them is of no interest, until somebody thinks otherwise.
	list := func() *apiv1.ListInfrastructureSuggestionsResponse {
		return call(t, s.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{})
	}
	below := list().GetSuggestions()[1].GetSuggestionId()
	refused(t, "dismissed by a member", f.as("acme-member").infrastructure().DismissInfrastructureSuggestion,
		&apiv1.DismissInfrastructureSuggestionRequest{SuggestionId: below}, connect.CodePermissionDenied, "")
	refused(t, "dismissed by another organization", f.as("other-admin").infrastructure().DismissInfrastructureSuggestion,
		&apiv1.DismissInfrastructureSuggestionRequest{SuggestionId: below}, connect.CodeNotFound, "isn't suggested")
	for range 2 { // once more doesn't hurt
		call(t, s.DismissInfrastructureSuggestion, &apiv1.DismissInfrastructureSuggestionRequest{SuggestionId: below})
	}
	if got := list(); !slices.Equal(suggested(), []string{want[0], want[2], want[3]}) || len(got.GetDismissed()) != 1 || got.GetDismissed()[0].GetSettings().GetName() != "Below" || got.GetDismissed()[0].GetDismissedAt() == nil {
		t.Errorf("after one was dismissed, there's %v", got)
	}
	call(t, s.RestoreInfrastructureSuggestion, &apiv1.RestoreInfrastructureSuggestionRequest{SuggestionId: below})
	if got := list(); !slices.Equal(suggested(), want) || len(got.GetDismissed()) != 0 {
		t.Errorf("after that was taken back, there's %v", got)
	}

	// Nobody reads one before it's added. Then it isn't suggested any more, and neither is one
	// that's excluded.
	devices := func() int {
		return len(call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices())
	}
	if n := devices(); n != 1 {
		t.Errorf("%d devices are read, want only the one that was added", n)
	}
	for _, g := range call(t, s.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
		if g.GetName() == "Attic" {
			call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: g.GetSettings(), Access: v3("reader")})
		}
	}
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.3"})
	if got := suggested(); !slices.Equal(got, want[2:]) || devices() != 2 {
		t.Errorf("after that, it suggests %q, want %q", got, want[2:])
	}
	refused(t, "a member", f.as("acme-member").infrastructure().ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}, connect.CodePermissionDenied, "")
}

// What a switch has heard is about where it was then.
func TestIntegrationSuggestionsAfterAMove(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lab')`)
	s := f.as("acme-admin").infrastructure()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	hears := func(name, address string) {
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen, current)
			VALUES ('acme', $1, 'Gi1/0/1', 'cdp', $2, '1', $2, '{bridge}', ARRAY[$3::inet], $4, $4, true)`, id, name, address, f.clock.now())
	}
	suggested := func() (out []string) {
		for _, g := range call(t, s.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
			set := g.GetSettings()
			out = append(out, fmt.Sprintf("%s %q %q %s", set.GetName(), set.GetAddress(), set.GetAddressSpaceId(), set.GetPollerEyeId()))
		}
		return out
	}
	hears("Attic", "10.0.0.6")
	update := func(change func(*apiv1.InfrastructureSettings)) {
		t.Helper()
		set := readBy("east", "Core", "10.0.0.1")
		change(set)
		call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: set, Access: v3("reader")})
	}
	update(func(set *apiv1.InfrastructureSettings) { set.Name = "Core 1" })
	if got, want := suggested(), []string{`Attic "10.0.0.6" "lan" east`}; !slices.Equal(got, want) {
		t.Errorf("after another name, it suggests %q, want %q", got, want)
	}
	// What's at 10.0.0.6 in the lab isn't the attic's switch.
	update(func(set *apiv1.InfrastructureSettings) { set.AddressSpaceId, set.PollerEyeId = "lab", "west" })
	if got := suggested(); len(got) != 0 {
		t.Errorf("after the switch went to another address space, it suggests %q", got)
	}
	hears("Rack", "10.0.0.7")
	if got, want := suggested(), []string{`Rack "10.0.0.7" "lab" west`}; !slices.Equal(got, want) {
		t.Errorf("from there, it suggests %q, want %q", got, want)
	}

	// A router with VRFs hears neighbors in all of them.
	update(func(set *apiv1.InfrastructureSettings) {
		set.AddressSpaceId, set.PollerEyeId = "lab", "west"
		set.Vrfs = []*apiv1.InfrastructureSettings_Vrf{{Name: "guests", AddressSpaceId: "lan"}}
	})
	if got, want := suggested(), []string{`Rack "" "" west`}; !slices.Equal(got, want) {
		t.Errorf("with a VRF in another address space, it suggests %q, want %q", got, want)
	}
}

// A router with VRFs hears neighbors in all of them, and doesn't say in which one. Its own eye having the
// address is no reason to send a password there.
func TestIntegrationSuggestionsFromVRFs(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lab')`)
	// Both eyes are in a network with the same addresses.
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '10.0.0.0/24', 'eth0'), ('acme', 'bench', 'hq', 'lab', 'west', 'attached', '10.0.0.0/24', 'eth0')`)
	b := f.as("acme-admin")
	s := b.infrastructure()
	router := readBy("east", "Core", "10.0.0.1")
	router.Vrfs = []*apiv1.InfrastructureSettings_Vrf{{Name: "bench", AddressSpaceId: "lab"}}
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: router, Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Basement", "10.0.0.7"), Access: v3("reader")})
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.8", AddressSpaceId: "lan"})
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.9"})
	hears := func(port, protocol, neighbor, name, address string) {
		t.Helper()
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen, current)
			VALUES ('acme', $1, $2, $3, $4, '1', $5, '{bridge}', ARRAY[$6::inet], $7, $7, true)`, id, port, protocol, neighbor, name, address, f.clock.now())
	}
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen)
		VALUES ('acme', 'east', 'eth0', 'cdp', 'Near', '1', 'Near', '{bridge}', '{10.0.0.5}', $1, $1)`, f.clock.now())
	hears("1", "cdp", "Attic", "Attic", "10.0.0.6")
	hears("1", "lldp", "7", "Attic", "10.0.0.6") // on the same port, so it's the same one
	hears("2", "cdp", "Attic", "Attic", "10.0.0.6")
	hears("3", "cdp", "Shed", "Shed", "10.0.0.6")                         // another one, in another VRF
	hears("4", "cdp", "Loft", "Loft", "10.0.0.7")                         // the basement's address in the other address space
	hears("5", "cdp", "Basement.example", "Basement.example", "10.0.0.7") // the basement's switch itself
	hears("6", "cdp", "Porch", "Porch", "10.0.0.8")                       // only excluded in the other address space
	hears("7", "cdp", "Safe", "Safe", "10.0.0.9")                         // excluded everywhere
	var got []string
	for _, g := range call(t, s.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
		set := g.GetSettings()
		got = append(got, fmt.Sprintf("%s %v: %q in %q, heard %d times", set.GetName(), g.GetAddresses(), set.GetAddress(), set.GetAddressSpaceId(), len(g.GetHeard())))
	}
	want := []string{
		`Attic [10.0.0.6]: "" in "", heard 3 times`, `Loft [10.0.0.7]: "" in "", heard 1 times`, `Near [10.0.0.5]: "10.0.0.5" in "lan", heard 1 times`,
		`Porch [10.0.0.8]: "" in "", heard 1 times`, `Shed [10.0.0.6]: "" in "", heard 1 times`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("it suggests\n%q\nwant\n%q", got, want)
	}
}
