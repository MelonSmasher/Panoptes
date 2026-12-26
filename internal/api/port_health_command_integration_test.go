//go:build integration

package api

import (
	"fmt"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The command turns it on and off for single switches and for all, and each time the eyes that read them have a new config that says so.
func TestIntegrationTurningPortHealthOnAndOff(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t))
	f.networks()
	onlyAcme(t, d)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan'), ('acme', 'gone', 'hq', 'Gone', 'lan')`)
	eyes := map[string]*keyedEye{"east": f.enrolled("acme", "east"), "west": f.enrolled("acme", "west")}
	f.enrolled("acme", "gone")
	f.exec(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'gone'`)
	for i, s := range []struct{ id, name, eye string }{{"a", "Core", "east"}, {"b", "Edge", "east"}, {"c", "Attic", "west"}, {"d", "edge", "gone"}, {"e", "Shelf", ""}} {
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', $1, $2, $3::text::inet, 'hq', 'lan', nullif($4, ''))`,
			s.id, s.name, fmt.Sprintf("192.0.2.%d", i+1), s.eye)
		f.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, port_health) VALUES ('acme', $1, 'x', 'v2c', false)`, s.id)
	}
	// The one that Core has taken the place of.
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at) VALUES ('acme', 'f', 'Core', '192.0.2.1', 'hq', 'lan', now())`)
	f.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, port_health) VALUES ('acme', 'f', 'x', 'v2c', false)`)
	p := &PortHealth{f.srv}
	set := func(on bool, which ...string) (said string) {
		t.Helper()
		switches, told, err := p.Set(t.Context(), on, which)
		if err != nil {
			return err.Error()
		}
		for _, s := range switches {
			said += fmt.Sprintf("%s %v %v, ", s.Name, s.Same, s.Read)
		}
		for _, e := range told {
			said += fmt.Sprintf("%s %v, ", e.Name, e.Version > 0)
			if e.Version == 0 {
				continue
			}
			if c := eyes[e.ID].config(); c.GetVersion() != e.Version {
				t.Errorf("the newest config of %s is %d, and not %d", e.Name, c.GetVersion(), e.Version)
			}
		}
		return strings.TrimSuffix(said, ", ")
	}
	is := func(when, want string) {
		t.Helper()
		var got []string
		for _, eye := range []string{"east", "west"} {
			for _, d := range eyes[eye].config().GetInfrastructureDevices() {
				if d.GetPortHealth() {
					got = append(got, d.GetInfrastructureDeviceId())
				}
			}
		}
		if got := strings.Join(got, " "); got != want {
			t.Errorf("%s, it's on for %q by the eyes' configs, want %q", when, got, want)
		}
	}
	for _, step := range []struct {
		on    bool
		which []string
		said  string
		is    string
	}{
		{true, []string{"core"}, "Core false true, acme East true", "a"},
		{true, []string{"192.0.2.2", "c"}, "Attic false true, Edge false true, acme East true, West true", "a b c"},
		{true, []string{"192.0.2.1"}, "Core true true, acme East true", "a b c"}, // it says so again
		{false, []string{"Core"}, "Core false true, acme East true", "b c"},
		{false, []string{"Edge"}, `2 switches go by "Edge"; use the address or the ID`, "b c"},
		{false, []string{"Attic", "nobody"}, `there's no switch with the name, address or ID "nobody"`, "b c"},
		{false, []string{All}, "Attic false true, Core true true, Core true false, Edge false true, edge true true, Shelf true false, acme East true, Gone false, West true", ""},
		{true, []string{All}, "Attic false true, Core false true, Core false false, Edge false true, edge false true, Shelf false false, acme East true, Gone false, West true", "a b c"},
	} {
		if got := set(step.on, step.which...); got != step.said {
			t.Errorf("%v %v: got %q, want %q", step.on, step.which, got, step.said)
		}
		is(fmt.Sprint("after ", step.on, " ", step.which), step.is)
	}
	if n := f.text(`SELECT count(*)::text FROM infrastructure_snmp WHERE port_health`); n != "6" {
		t.Errorf("it's on for %s of the 6 switches", n)
	}
	if got := f.logOf("acme"); len(got) != 12 || !strings.HasPrefix(got[0], "host switch.changed a Core ") || !strings.Contains(got[0], "errors_and_power") {
		t.Errorf("the log has %d entries: %q", len(got), got)
	}

	// An eye says by itself which config it goes by.
	_, told, err := p.Set(t.Context(), false, []string{"Core"})
	if err != nil {
		t.Fatal(err)
	}
	took := func() bool {
		t.Helper()
		took, err := p.Took(t.Context(), told[0])
		if err != nil {
			t.Fatal(err)
		}
		return took
	}
	if took() {
		t.Error("an eye that has said nothing goes by it")
	}
	f.exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, applied_config_version) VALUES ('acme', 'east', now(), now(), 'ok', $1)`, int64(told[0].Version)-1)
	if took() {
		t.Error("an eye goes by it that still has the config from before")
	}
	f.exec(`UPDATE eye_heartbeats SET applied_config_version = $1`, int64(told[0].Version))
	if !took() {
		t.Error("the eye has said that it goes by it")
	}
}
