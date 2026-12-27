//go:build integration

package api

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
)

// The list has each switch, router and access point of the network once, with what says so and why it isn't read. What
// isn't gear isn't in it, and neither is what's somewhere else.
func TestIntegrationGearInANetwork(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	_ = east
	f.exec(`UPDATE eye_keys SET approved = true`)
	b := f.as("acme-admin")
	s := b.infrastructure()
	login := func(name string, a *apiv1.SnmpAccess) string {
		return call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: name, Access: a}).GetLogin().GetLoginId()
	}
	gear, old := login("Gear", v3("gear")), login("Old gear", v2c("a community", nil))
	set := &apiv1.ManagementNetworkSettings{Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{gear}, EyeIds: []string{"east"}}
	id := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: set}).GetNetwork().GetManagementNetworkId()
	list := func() string {
		t.Helper()
		var lines []string
		for _, g := range call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: id}).GetGear() {
			var marks []string
			for _, m := range g.GetMarks() {
				marks = append(marks, strings.ToLower(strings.TrimPrefix(m.String(), "GEAR_MARK_")))
			}
			line := fmt.Sprintf("%s %s %q [%s] %s", strings.Join(g.GetIpAddresses(), "+"), g.GetKind(), g.GetName(), strings.Join(marks, " "), strings.ToLower(strings.TrimPrefix(g.GetState().String(), "GEAR_STATE_")))
			if r := g.GetRecord(); r != nil {
				line += " as " + r.GetName()
			}
			if g.GetWhy() != "" {
				line += ": " + g.GetWhy()
			}
			lines = append(lines, line)
		}
		return strings.Join(lines, "\n")
	}
	is := func(what string, want ...string) {
		t.Helper()
		if got := list(); got != strings.Join(want, "\n") {
			t.Errorf("%s, the gear is\n%s\nwant\n%s", what, got, strings.Join(want, "\n"))
		}
	}
	is("at first")
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen) VALUES
		('acme', 'east', 'eno2', 'lldp', 'ap', '1', 'ceiling', '{wlan_access_point,bridge}', '{10.0.0.9}', $1, $1)`, f.clock.now().Add(-time.Hour))

	device := func(id, typ, space string, ips ...string) {
		t.Helper()
		f.device("acme", id, "active")
		if typ != "" {
			f.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, $2, 0.85, 'r', '{}', 1, $3)`, id, typ, noon)
		}
		for _, ip := range ips {
			f.bind("acme", id, space, ip, noon.Add(-time.Hour), "", time.Time{})
		}
	}
	read := func(name, address, device string) string {
		id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, address), Access: v3("own")}).GetDevice().GetInfrastructureDeviceId()
		if device != "" {
			f.exec(`UPDATE infrastructure_devices SET device_id = $2 WHERE infrastructure_device_id = $1`, id, device)
		}
		return id
	}
	device("core", "switch", "lan", "10.0.0.1")
	read("Core", "10.0.0.1", "core")
	device("away", "switch", "lan", "10.0.0.2")
	gone := read("Away", "10.0.0.2", "away")
	call(t, s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: gone})
	device("ap", "WAP", "lan", "10.0.0.9")
	device("firewall", "firewall", "lan", "10.0.0.20", "10.0.0.21")
	device("laptop", "", "lan", "10.0.0.30")
	device("printer", "printer", "lan", "10.0.0.31")
	device("elsewhere", "switch", "lan", "10.0.1.1")
	device("in-the-lab", "switch", "lab", "10.0.0.40")
	device("router", "router", "lan", "10.0.0.50", "10.0.7.1")
	read("Edge", "10.0.7.1", "router")
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen) VALUES
		('acme', 'east', 'eno2', 'lldp', 'attic', '1', 'attic', '{bridge}', '{10.0.0.5}', $1, $1), ('acme', 'east', 'eno2', 'cdp', 'attic', '1', 'attic', '{bridge}', '{10.0.0.5}', $1, $1),
		('acme', 'east', 'eno2', 'lldp', 'phone', '1', 'phone', '{bridge,telephone}', '{10.0.0.6}', $1, $1), ('acme', 'east', 'eno2', 'lldp', 'far', '1', 'far', '{bridge}', '{10.0.1.5}', $1, $1)`, f.clock.now().Add(-time.Hour))
	const notAsked = "waits: nobody has asked it yet whether it answers over SNMPv3"
	const noV3 = "waits: SNMPv2c isn't encrypted, so somebody has to say that it may be read"
	const tooOld = ": its eye is too old for networks with gear"
	known := func(rest string) []string {
		return []string{
			`10.0.0.1 switch "Core" [classified] read as Core`, `10.0.0.2 switch "Away" [classified] out_of_service as Away`,
			`10.0.0.5 switch "attic" [lldp cdp] ` + rest, `10.0.0.9 access point "ceiling" [lldp classified] ` + rest, `10.0.0.20+10.0.0.21 firewall "" [classified] ` + rest,
			`10.0.0.50 router "Edge" [classified] read as Edge`,
		}
	}
	is("before its eye says where it is", known("left_alone"+tooOld)...)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, true, false, now())`)
	is("once it could be read", known(notAsked)...)

	// Each reason is the one why the login isn't sent.
	x := call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.9/32", AddressSpaceId: "lan"}).GetExclusion().GetExclusionId()
	f.exec(`UPDATE bindings SET contested = true WHERE ip = '10.0.0.20'`)
	want := known(notAsked)
	want[3] = `10.0.0.9 access point "" [classified] left_alone: its address is excluded` // what an excluded one says isn't looked at
	is("one is excluded, and one address of the firewall is contested", want...)
	f.exec(`UPDATE bindings SET contested = true WHERE ip = '10.0.0.21'`)
	want[4] = `10.0.0.20+10.0.0.21 firewall "" [classified] left_alone: two devices have its address, and nobody knows which of them would get the login`
	is("both are", want...)
	call(t, b.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x})
	f.exec(`UPDATE bindings SET contested = false`)

	set.LoginIds = []string{old}
	update := func() {
		call(t, s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: set})
	}
	update()
	// Gear is only listed here, so nobody can press for what's only there because it's in the network. See
	// TestIntegrationNoPressWhileGearIsOnlyListed.
	is("with a community string alone", known(noV3)...)
	set.ReadV2CByItself = true
	update()
	is("somebody has it sent by itself", known(noV3)...)
	f.exec(`UPDATE eye_keys SET revoked_at = now()`)
	is("without an eye", known("left_alone: nobody has let in its eye yet")...)
	set.Cidr = "10.0.0.5/32"
	update()
	is("a network with one address", `10.0.0.5 switch "attic" [lldp cdp] left_alone: nobody has let in its eye yet`)
	refused(t, "a network that isn't there", s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: "nope"}, connect.CodeNotFound, "")
}

// answersAll has every host in a network answer the question for its SNMPv3 engine, or nobody would get a login, whatever says that it's
// gear.
func (f *fixture) answersAll(t *testing.T) {
	t.Helper()
	f.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at)
		SELECT b.org_id, b.address_space_id, b.ip, 'east', convert_to('gear at ' || host(b.ip), 'UTF8'), 3, $1, $1, $1 FROM bindings b WHERE b.org_id = 'acme' AND b.address_space_id = 'lan' AND b.closed_at IS NULL ON CONFLICT DO NOTHING`, f.clock.now())
}

// sure says that something gets the login without anybody having ticked it.
func sure(g *apiv1.Gear) bool {
	return g.GetGroup() == apiv1.GearGroup_GEAR_GROUP_SURE || g.GetTicked()
}

// An editor calling a host a switch (GEAR_MARK_CHOSEN) takes no password and is no reason to send an SNMP login.
// Only what the network itself says (LLDP, CDP, automatic classification) marks gear for a login.
func TestIntegrationEditorChoiceIsNoReasonToSendALogin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t), func(c *Config) { c.ReadsGear = true })
	f.networks()
	f.enrolled("acme", "east")
	f.exec(`UPDATE eye_keys SET approved = true`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, true, false, now())`)
	admin := f.as("acme-admin")
	editor := f.as("acme-member")
	s := admin.infrastructure()
	gearLogin := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: longV3()}).GetLogin().GetLoginId()
	v2cLogin := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "V2C", Access: v2c("comm", nil)}).GetLogin().GetLoginId()
	set := &apiv1.ManagementNetworkSettings{Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{gearLogin}, EyeIds: []string{"east"}}
	id := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: set}).GetNetwork().GetManagementNetworkId()

	// 1. Ordinary unclassified host marked "switch" by an editor -> GEAR_MARK_CHOSEN only -> LEFT_ALONE (NotMarked).
	f.device("acme", "laptop", "active")
	f.bind("acme", "laptop", "lan", "10.0.0.30", noon.Add(-time.Hour), "", time.Time{})
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "laptop", Type: new("switch")})

	// 2. Automatically classified switch that an editor also picked "router" for -> [classified chosen] -> WAITS.
	f.device("acme", "real-sw", "active")
	f.bind("acme", "real-sw", "lan", "10.0.0.31", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'real-sw', 'switch', 'switch', 0.85, 'r', '[]', 1, $1)`, noon)
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "real-sw", Type: new("router")})

	// 3. LLDP-announced switch that an editor also picked "switch" for -> [lldp chosen] -> WAITS.
	f.device("acme", "lldp-sw", "active")
	f.bind("acme", "lldp-sw", "lan", "10.0.0.32", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
		VALUES ('acme', 'east', 'eno2', 'lldp', 'lldp-sw', '1', '00:00:5e:00:54:32', 'lldp-sw', '{bridge}', '{10.0.0.32}', $1, $1)`, f.clock.now().Add(-time.Hour))
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "lldp-sw", Type: new("switch")})

	f.exec(`UPDATE bindings SET mac = CASE host(ip) WHEN '10.0.0.30' THEN '00:00:5e:00:54:30' WHEN '10.0.0.31' THEN '00:00:5e:00:54:31' ELSE '00:00:5e:00:54:32' END::macaddr`) // what somebody chooses is about a MAC address
	f.answersAll(t)
	check := func(label, why string, real bool) {
		t.Helper()
		got := map[string]*apiv1.Gear{}
		for _, g := range call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: id}).GetGear() {
			got[g.GetIpAddresses()[0]] = g
		}
		if g := got["10.0.0.30"]; g == nil || sure(g) || !strings.Contains(g.GetWhy(), why) {
			t.Errorf("%s: editor-chosen host 10.0.0.30 got %v, want one that waits for a tick, because %s", label, g, why)
		}
		if g := got["10.0.0.31"]; g == nil || g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || sure(g) != real {
			t.Errorf("%s: classified+chosen switch 10.0.0.31 got %v, want WAITS, and sure: %t", label, g, real)
		}
		if g := got["10.0.0.32"]; g == nil || g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || sure(g) != real {
			t.Errorf("%s: lldp+chosen switch 10.0.0.32 got %v, want WAITS, and sure: %t", label, g, real)
		}
	}
	check("with v3 login", "nothing says for sure", true)
	// Somebody presses, and leaves the ticks as they are. The login only goes where the network says that it's gear.
	list := call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: id})
	req := &apiv1.ReadGearRequest{ManagementNetworkId: id, NetworkRevision: list.GetNetworkRevision()}
	for _, g := range list.GetGear() {
		if g.GetKey() != "" {
			req.Choices = append(req.Choices, &apiv1.ReadGearRequest_Choice{Key: g.GetKey(), Read: g.GetTicked()})
		}
	}
	call(t, s.ReadGear, req)
	if err := f.srv.TendGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	var tried string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(DISTINCT host(ip), ' ' ORDER BY host(ip)) FROM gear_tries`).Scan(&tried); err != nil || tried != "10.0.0.31 10.0.0.32" {
		t.Errorf("the login goes to %q, %v", tried, err)
	}
	f.exec(`DELETE FROM gear_tries`)
	f.exec(`DELETE FROM gear_choices`)
	// Even with v2c-by-itself turned on, an editor's choice must not qualify for a login.
	set.LoginIds, set.ReadV2CByItself = []string{v2cLogin}, true
	call(t, s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: set})
	check("with v2c by itself", "SNMPv2c isn't encrypted", false)
}

// An editor renaming a host (no password) to a gear-sounding name like "NanoBeam" or "U7-Example" must never
// produce GEAR_MARK_CLASSIFIED or qualify it for an SNMP login — even if the editor then clears the name
// before reclassification runs, or if the device_types row predates the network_type column.
func TestIntegrationEditorNameIsNoReasonToSendALogin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	f.exec(`UPDATE eye_keys SET approved = true`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, true, false, now())`)
	admin := f.as("acme-admin")
	editor := f.as("acme-member")
	s := admin.infrastructure()
	gearLogin := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: v3("gear")}).GetLogin().GetLoginId()
	set := &apiv1.ManagementNetworkSettings{Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{gearLogin}, EyeIds: []string{"east"}}
	id := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: set}).GetNetwork().GetManagementNetworkId()

	// 1. Ordinary unclassified host renamed by editor to "NanoBeam" (fires radio-link-name -> bridge).
	f.device("acme", "host-bridge", "active")
	f.bind("acme", "host-bridge", "lan", "10.0.0.40", noon.Add(-time.Hour), "", time.Time{})
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "host-bridge", Name: new("NanoBeam")})

	// 2. Ordinary unclassified host renamed by editor to "U7-Example" (fires wap-name -> WAP).
	f.device("acme", "host-ap", "active")
	f.bind("acme", "host-ap", "lan", "10.0.0.41", noon.Add(-time.Hour), "", time.Time{})
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "host-ap", Name: new("U7-Example")})

	// 3. Real switch evidenced by its own DHCP hostname "U7-Example" (network evidence, NOT user-given) that an editor also renamed -> MUST qualify.
	f.device("acme", "real-ap", "active")
	f.bind("acme", "real-ap", "lan", "10.0.0.42", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:42' WHERE org_id = 'acme' AND device_id = 'real-ap' AND closed_at IS NULL`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:42', 'real-ap')`)
	f.exec(`INSERT INTO device_announcements (org_id, mac, address_space_id, kind, name, said, heard_at)
		VALUES ('acme', '00:00:5e:00:53:42', 'lan', 'dhcp', '', '{"hostname": "U7-Example"}', now())`)
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "real-ap", Name: new("Lobby AP")})

	eng := devices.NewEngine(f.pool, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := eng.Step(t.Context(), 50); err != nil {
		t.Fatalf("classify Step: %v", err)
	}

	got := func() map[string]*apiv1.Gear {
		t.Helper()
		f.answersAll(t)
		m := map[string]*apiv1.Gear{}
		for _, g := range call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: id}).GetGear() {
			m[g.GetIpAddresses()[0]] = g
		}
		return m
	}

	m := got()
	for _, ip := range []string{"10.0.0.40", "10.0.0.41"} {
		if g := m[ip]; sure(g) {
			t.Errorf("editor-renamed host %s qualified for login: state=%v marks=%v why=%q", ip, g.GetState(), g.GetMarks(), g.GetWhy())
		}
	}
	if g := m["10.0.0.42"]; g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || !sure(g) {
		t.Errorf("network-evidenced AP 10.0.0.42 did not qualify: %v", g)
	}

	// Clearing the editor's name before classify runs again must still NOT qualify the host.
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "host-bridge", Name: new("")})
	if g := got()["10.0.0.40"]; sure(g) {
		t.Errorf("host-bridge after clearing name before reclassify qualified for login: state=%v marks=%v why=%q", g.GetState(), g.GetMarks(), g.GetWhy())
	}

	// Pre-upgrade row: device_types row already written with type='bridge' and no network_type while user name exists -> must still not be sure.
	f.device("acme", "legacy-renamed", "active")
	f.bind("acme", "legacy-renamed", "lan", "10.0.0.43", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'legacy-renamed', 'user', 'NanoBeam', now(), now())`)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		VALUES ('acme', 'legacy-renamed', 'bridge', 0.85, 'radio-link-name', '[]', 1, $1)`, noon)
	if g := got()["10.0.0.43"]; sure(g) {
		t.Errorf("pre-upgrade editor-renamed host 10.0.0.43 qualified for login: state=%v marks=%v why=%q", g.GetState(), g.GetMarks(), g.GetWhy())
	}
	// If an editor clears that name on the pre-upgrade row before classify runs again, network_type is still NULL
	// and hasUserName turns false: ListGear must still fall back to NetworkType and NOT grant GEAR_MARK_CLASSIFIED.
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "legacy-renamed", Name: new("")})
	if g := got()["10.0.0.43"]; sure(g) {
		t.Errorf("pre-upgrade host 10.0.0.43 after clearing user name qualified for login: state=%v marks=%v why=%q", g.GetState(), g.GetMarks(), g.GetWhy())
	}

	// A real switch/AP whose user-given name makes the classifier call it a printer must STILL be found by ListGear.
	f.device("acme", "renamed-to-printer", "active")
	f.bind("acme", "renamed-to-printer", "lan", "10.0.0.44", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:44' WHERE org_id = 'acme' AND device_id = 'renamed-to-printer' AND closed_at IS NULL`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:44', 'renamed-to-printer')`)
	f.exec(`INSERT INTO device_announcements (org_id, mac, address_space_id, kind, name, said, heard_at)
		VALUES ('acme', '00:00:5e:00:53:44', 'lan', 'dhcp', '', '{"hostname": "U7-Example"}', now())`)
	call(t, editor.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "renamed-to-printer", Name: new("HP-LaserJet")})
	if _, err := eng.Step(t.Context(), 50); err != nil {
		t.Fatalf("classify Step after renaming switch to printer: %v", err)
	}
	// Force worked-out type to 'printer' while keeping network_type='WAP' (simulating a user-name printer rule winning).
	f.exec(`UPDATE device_types SET type = 'printer' WHERE org_id = 'acme' AND device_id = 'renamed-to-printer'`)
	if g := got()["10.0.0.44"]; g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || !sure(g) {
		t.Errorf("real gear renamed to printer (10.0.0.44) was hidden from ListGear: %v", g)
	}
	// Pre-upgrade variant: type='printer', network_type IS NULL, with real network gear evidence -> still found.
	f.exec(`UPDATE device_types SET network_type = NULL WHERE org_id = 'acme' AND device_id = 'renamed-to-printer'`)
	if g := got()["10.0.0.44"]; g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || !sure(g) {
		t.Errorf("pre-upgrade real gear renamed to printer (10.0.0.44) was hidden from ListGear: %v", g)
	}

	// The same DHCP announcement cannot identify a new occupant of that address.
	f.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:45' WHERE org_id = 'acme' AND device_id = 'renamed-to-printer' AND closed_at IS NULL`)
	if g := got()["10.0.0.44"]; sure(g) {
		t.Errorf("new occupant inherited the previous AP's network evidence: %v", g)
	}
}
