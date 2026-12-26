//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// office has the switch core, with an access point on port 0/2 and one on two ports together, and a phone and a
// laptop that are connected through them. The access points don't tell who's there.
func (f *fixture) office() {
	f.t.Helper()
	f.networks()
	for _, id := range []string{"core-dev", "attic-dev", "hall-dev", "phone", "laptop"} {
		f.device("acme", id, "active")
	}
	f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id LIKE '%-dev'`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:01', 'attic-dev'), ('acme', '02:00:5e:00:00:02', 'hall-dev'),
		('acme', '02:00:5e:00:00:03', 'phone'), ('acme', '02:00:5e:00:00:04', 'laptop')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES
		('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'east', 'core-dev'), ('acme', 'attic', 'Attic', '192.0.2.2', 'hq', 'lan', 'east', 'attic-dev'),
		('acme', 'hall', 'Hall', '192.0.2.3', 'hq', 'lan', 'east', 'hall-dev')`)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'attic-dev', 'WAP', 0.9, 'x', '[]', 1, $1)`, noon)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, lag) VALUES
		('acme', 'core', '0/2', 2, 6, true, NULL), ('acme', 'core', '0/3', 3, 6, true, 'lag1'), ('acme', 'core', '0/4', 4, 6, true, 'lag1'), ('acme', 'core', 'lag1', 50, 161, false, NULL)`)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current, remote_device_id) VALUES
		('acme', 'core', '0/2', 'lldp', 'a', 'eth0', $1, $1, true, 'attic'), ('acme', 'core', '0/3', 'lldp', 'h', 'eth0', $1, $1, true, 'hall'), ('acme', 'core', '0/4', 'lldp', 'h', 'eth1', $1, $1, true, 'hall')`, noon)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
		('acme', '02:00:5e:00:00:01', 1, 'core', 'core-dev', '0/2', $1, $1, true), ('acme', '02:00:5e:00:00:03', 30, 'core', 'core-dev', '0/2', $1, $1, true),
		('acme', '02:00:5e:00:00:04', 30, 'core', 'core-dev', 'lag1', $1, $1, true)`, noon)
}

// Where a switch has several devices on a port with an access point, they're connected through that.
func TestIntegrationBehindAnAccessPoint(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.office()
	attic := &apiv1.Behind{Device: &apiv1.Named{Id: "attic-dev", Name: "Attic"}, Type: "WAP", TellsNobody: true, AccessPoint: true}
	hall := &apiv1.Behind{Device: &apiv1.Named{Id: "hall-dev", Name: "Hall"}, TellsNobody: true}
	at := map[string]string{"phone": "0/2", "laptop": "lag1", "attic-dev": "0/2"}
	want := func(what string, all map[string]*apiv1.Behind) {
		t.Helper()
		b := f.as("acme-member")
		for id, port := range at {
			d, err := b.device(id)
			if err != nil {
				t.Fatal(err)
			}
			if len(d.GetLocations()) != 1 {
				t.Fatalf("%s: %s is at %v", what, id, d.GetLocations())
			}
			hits := []*apiv1.Hit{{DeviceId: id, Locations: []*apiv1.HitLocation{{Switch: &apiv1.Named{Id: "core-dev"}, Port: port}}}}
			if err := f.srv.placeHits(t.Context(), "acme", hits); err != nil {
				t.Fatal(err)
			}
			for where, got := range map[string]*apiv1.Behind{"on its page": d.GetLocations()[0].GetBehind(), "in the results": hits[0].GetLocations()[0].GetBehind()} {
				if diff := cmp.Diff(all[id], got, protocmp.Transform()); diff != "" {
					t.Errorf("%s: %s is behind, %s (-want +got):\n%s", what, id, where, diff)
				}
			}
		}
	}
	want("to begin with", map[string]*apiv1.Behind{"phone": attic, "laptop": hall})

	// The access point tells who's there by now, and it isn't the phone.
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'attic', '02:00:5e:00:00:09', 1, 'ra0', $1)`, noon)
	tells := &apiv1.Behind{Device: attic.GetDevice(), Type: "WAP", AccessPoint: true}
	want("once it tells", map[string]*apiv1.Behind{"phone": tells, "laptop": hall})

	// Somebody has put something in between that both are connected to, or it was there before.
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current, remote_device_id) VALUES
		('acme', 'core', '0/2', 'lldp', 'h', 'eth2', $1, $1, true, 'hall')`, noon)
	f.exec(`UPDATE infrastructure_neighbors SET current = false WHERE port IN ('0/3', '0/4')`)
	want("with two of them on a port", map[string]*apiv1.Behind{})
}

// Where a switch that nobody reads announces itself on a port, whoever is there is only somewhere behind it, but for that
// one itself. On the switch's page, the port says so.
func TestIntegrationSomewhereBehindAPort(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.office()
	f.device("acme", "unread", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:05', 'unread')`)
	f.exec(`UPDATE infrastructure_neighbors SET remote_device_id = NULL, system_name = 'unread', mac = '02:00:5e:00:00:05', capabilities = '{bridge}' WHERE port IN ('0/3', '0/4')`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '02:00:5e:00:00:05', 1, 'core', 'core-dev', 'lag1', $1, $1, true)`, noon)
	want := func(what string, leadsOn bool, exactly ...string) {
		t.Helper()
		b := f.as("acme-member")
		for id, port := range map[string]string{"phone": "0/2", "laptop": "lag1", "unread": "lag1"} {
			d, err := b.device(id)
			if err != nil {
				t.Fatal(err)
			}
			hits := []*apiv1.Hit{{DeviceId: id, Locations: []*apiv1.HitLocation{{Switch: &apiv1.Named{Id: "core-dev"}, Port: port}}}}
			if err := f.srv.placeHits(t.Context(), "acme", hits); err != nil {
				t.Fatal(err)
			}
			is := leadsOn && id == "laptop" && !slices.Contains(exactly, id)
			if l := d.GetLocations()[0]; l.GetPort().GetSomewhereBehind() != is || hits[0].GetLocations()[0].GetSomewhereBehind() != is {
				t.Errorf("%s: %s is somewhere behind the port: %v on its page and %v in the results, want %v", what, id, l.GetPort().GetSomewhereBehind(), hits[0].GetLocations()[0].GetSomewhereBehind(), is)
			}
		}
		for _, p := range call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "core-dev"}).GetPorts() {
			if is := leadsOn && p.GetName() == "lag1"; p.GetLeadsOn() != is {
				t.Errorf("%s: the port %s leads on: %v, want %v", what, p.GetName(), p.GetLeadsOn(), is)
			}
		}
	}
	want("before anybody knows", false)
	f.exec(`UPDATE infrastructure_interfaces SET leads_on = true, role = 'edge' WHERE name = 'lag1'`)
	want("with a switch at the other end", true)

	// What was known when it got there stays true, whatever becomes of the port.
	f.exec(`UPDATE locations SET exact = true WHERE mac = '02:00:5e:00:00:04'`)
	want("if it was plugged in there before", true, "laptop")
	f.exec(`UPDATE infrastructure_interfaces SET leads_on = false WHERE name = 'lag1'`)
	f.exec(`UPDATE locations SET exact = false WHERE mac = '02:00:5e:00:00:04'`)
	if d, err := f.as("acme-member").device("laptop"); err != nil || !d.GetLocations()[0].GetPort().GetSomewhereBehind() || !d.GetLocations()[0].GetPort().GetNothingBetween() {
		t.Errorf("somebody who was behind a switch that's gone is at %v, %v", d.GetLocations(), err)
	}
	for _, p := range call(t, f.as("acme-member").devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "core-dev"}).GetPorts() {
		for _, a := range p.GetAttached() {
			if is := a.GetMac() == "02:00:5e:00:00:04"; a.GetSomewhereBehind() != is {
				t.Errorf("on the switch's page, %s is somewhere behind %s: %v", a.GetMac(), p.GetName(), a.GetSomewhereBehind())
			}
		}
	}
	// So does where it was before that.
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact)
		SELECT org_id, mac, vlan, infrastructure_device_id, switch_device_id, x.port, since - interval '2 days', since - interval '1 day', since - x.ago, 'moved', x.exact
		FROM locations, (VALUES ('0/1', interval '1 hour', false), ('0/2', interval '2 hours', true), ('0/3', interval '3 hours', NULL)) x (port, ago, exact) WHERE mac = '02:00:5e:00:00:04'`)
	if d, err := f.as("acme-member").device("laptop"); err != nil || len(d.GetLocations()) != 4 || !d.GetLocations()[1].GetPort().GetSomewhereBehind() ||
		d.GetLocations()[2].GetPort().GetSomewhereBehind() || d.GetLocations()[3].GetPort().GetSomewhereBehind() {
		t.Errorf("it was at %v, %v", d.GetLocations(), err)
	}
	f.exec(`UPDATE locations SET exact = NULL`)
	f.exec(`UPDATE infrastructure_interfaces SET leads_on = true WHERE name = 'lag1'`)

	// Without anybody who announces itself, it's only known by the crowd, and nobody is an exception.
	f.exec(`UPDATE infrastructure_interfaces SET by_crowd = true WHERE name = 'lag1'`)
	f.exec(`DELETE FROM infrastructure_neighbors WHERE port IN ('0/3', '0/4')`)
	d, err := f.as("acme-member").device("unread")
	if err != nil {
		t.Fatal(err)
	}
	if at := d.GetLocations()[0].GetPort(); !at.GetSomewhereBehind() || !at.GetCrowded() || at.GetNothingBetween() {
		t.Errorf("in a crowd, it's at %v", at)
	}
}

// The provider's router isn't ours, until somebody says so.
func TestIntegrationNotOurs(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	x.store(searchable("acme", "provider", 0, nil), searchable("acme", "printer", time.Hour, nil))
	for _, id := range []string{"provider", "printer"} {
		f.device("acme", id, "active")
	}
	f.bind("acme", "provider", "lan", "198.51.100.1", noon, "", time.Time{})
	f.bind("acme", "printer", "lan", "10.0.0.9", noon, "", time.Time{})
	f.exec(`UPDATE bindings SET sources = '[{"method": "snmp_neighbors", "reporter": "router", "first": "2026-12-01T00:00:00Z", "last": "2026-12-01T00:00:00Z"}]'`)
	want := func(what string, strange bool) {
		t.Helper()
		found, ids := f.as("acme-member").find(&apiv1.SearchRequest{})
		if ids != "provider printer" {
			t.Fatalf("%s: found %q", what, ids)
		}
		for _, h := range found.GetHits() {
			d, err := f.as("acme-member").device(h.GetDeviceId())
			if err != nil {
				t.Fatal(err)
			}
			if is := strange && h.GetDeviceId() == "provider"; h.GetNotOurs() != is || d.GetNotOurs() != is {
				t.Errorf("%s: %s isn't ours: %t in the results and %t on its page", what, h.GetDeviceId(), h.GetNotOurs(), d.GetNotOurs())
			}
		}
	}
	want("to begin with", true)
	f.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '198.51.100.0/24')`)
	want("in an owned network", false)
}
