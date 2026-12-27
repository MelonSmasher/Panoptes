//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// What it takes to read the lab's devices. e2e/lab/switch.go has the same, and says which host is
// on which port.
const snmpUser, snmpAuth, snmpPriv = "panoptes", "a made-up passphrase", "another made-up one"

func snmpAccess(auth string) *apiv1.SnmpAccess {
	return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{Name: snmpUser, AuthPassphrase: auth, PrivPassphrase: snmpPriv}}}
}

// suggested waits until a device is suggested, and returns it.
func (i *installation) suggested(t *testing.T, name string) (s *apiv1.InfrastructureSuggestion) {
	t.Helper()
	eventually(t, name+" is suggested", 30*time.Second, func() error {
		var names []string
		for _, s = range call(t, i.infrastructure.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
			if s.GetName() == name {
				return nil
			}
			names = append(names, s.GetName())
		}
		return fmt.Errorf("the suggestions are %q", names)
	})
	return s
}

// polled returns a device that's read, as its page shows it.
func (i *installation) polled(t *testing.T, name string) *apiv1.InfrastructureDevice {
	t.Helper()
	for _, d := range call(t, i.infrastructure.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if d.GetSettings().GetName() == name {
			return d
		}
	}
	t.Fatalf("%s isn't there", name)
	return nil
}

// add adds a device the way that somebody does who clicks on its suggestion.
func (i *installation) add(t *testing.T, name, auth string) string {
	t.Helper()
	s := i.suggested(t, name)
	return call(t, i.infrastructure.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: s.GetSettings(), Access: snmpAccess(auth)}).
		GetDevice().GetInfrastructureDeviceId()
}

func (i *installation) test(t *testing.T, id string) *apiv1.TestInfrastructureDeviceResponse {
	t.Helper()
	return call(t, i.infrastructure.TestInfrastructureDevice, &apiv1.TestInfrastructureDeviceRequest{InfrastructureDeviceId: id})
}

// reads waits until reading a device goes well.
func (i *installation) reads(t *testing.T, name string) {
	t.Helper()
	eventually(t, name+" is read", 30*time.Second, func() error {
		if d := i.polled(t, name); d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OK {
			return fmt.Errorf("it's %s: %s", d.GetState(), d.GetMessage())
		}
		return nil
	})
}

// place is where a device is plugged in now, such as "access-1 1/0/2 30".
func (i *installation) place(t *testing.T, device string) string {
	t.Helper()
	for _, l := range call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: device}).GetDevice().GetLocations() {
		if l.GetTo() == nil {
			return fmt.Sprintf("%s %s %d", l.GetPort().GetDevice().GetName(), l.GetPort().GetPort(), l.GetVlan())
		}
	}
	return "nowhere"
}

// fromNetDisco adds the router the way that somebody does who comes from NetDisco. It knew the
// switches as well, and they're there already.
func (i *installation) fromNetDisco(t *testing.T) {
	t.Helper()
	var files bytes.Buffer
	w := tar.NewWriter(&files)
	for name, text := range map[string]string{
		"deployment.yml": fmt.Sprintf("device_auth:\n  - tag: lab\n    user: %s\n    auth: {pass: %s, proto: SHA-256}\n    priv: {pass: %s, proto: AES}\n", snmpUser, snmpAuth, snmpPriv),
		"netdisco-devices.csv": "ip,name,dns,layers,snmp_ver,is_pseudo,credential\n" +
			"192.0.2.1,router-1,,00000100,3,f,lab\n192.0.2.3,old-core,,00000010,3,f,lab\n192.0.2.4,old-access,,00000010,3,f,lab\n",
	} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(text))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	command := func(says string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "panoptes", append([]string{"netdisco-import"}, args...)...)
		cmd.Stdin = bytes.NewReader(files.Bytes())
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), says) || strings.Contains(string(out), snmpAuth) || strings.Contains(string(out), snmpPriv) {
			t.Fatalf("the import ends with %v and says this, want %q and no passphrases:\n%s", err, says, out)
		}
		return string(out)
	}
	known := func() (names []string) {
		t.Helper()
		for _, d := range call(t, i.infrastructure.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
			names = append(names, d.GetSettings().GetName())
		}
		return names
	}
	// The router's MAC address is from a maker of telephones. Until Panoptes has looked at who a switch says that it is, the preview asks
	// to look at it first. A preview changes nothing, so it can be asked for again.
	var preview string
	eventually(t, "the router passes for one", 60*time.Second, func() error {
		if preview = command("To add: 1"); !strings.Contains(preview, "To add: 1\n") {
			return errors.New(preview)
		}
		return nil
	})
	if got := known(); !slices.Equal(got, []string{"access-1", "core-1"}) {
		t.Errorf("after the preview, the devices are %q", got)
	}
	_, code, _ := strings.Cut(strings.TrimSpace(preview), "--apply ")
	command("Added this device", "--apply", code)
	command("nothing to add", "--apply", code)
	if got := known(); !slices.Equal(got, []string{"access-1", "core-1", "router-1"}) {
		t.Errorf("after the import, the devices are %q", got)
	}
}

// Somebody who has just set Panoptes up adds the switches: the first one because the eye hears it,
// the second one because that one does, and the router from NetDisco. From then on, everybody can be
// found by their port.
func TestSwitches(t *testing.T) {
	t.Parallel()
	i := installed(t)
	apartFromBusLoad(t)

	s := i.suggested(t, "core-1")
	if set := s.GetSettings(); set.GetAddress() != "192.0.2.3" || set.GetPollerEyeId() != i.eye || set.GetSiteId() != i.site || s.GetHeard()[0].GetEye().GetId() != i.eye {
		t.Errorf("the suggestion is %v, want one for the eye that hears it", s)
	}
	if n := len(call(t, i.infrastructure.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()); n != 0 {
		t.Errorf("%d devices are read, and nobody has added any", n)
	}
	core := i.add(t, "core-1", snmpAuth)
	got := i.test(t, core)
	if got.GetProblem() != nil || got.GetSystem().GetName() != "core-1" || got.GetProfile() != "standard" {
		t.Errorf("the test of core-1 says %v", got)
	}
	checks := map[string]string{}
	for _, c := range got.GetChecks() {
		checks[c.GetMethod()] = c.GetState() + ": " + c.GetMessage()
	}
	for _, method := range []string{"snmp_interfaces", "snmp_addresses", "snmp_lldp", "snmp_fdb"} {
		if state := checks[method]; !strings.HasPrefix(state, "ok: ") {
			t.Errorf("the test of core-1 says about %s: %q", method, state)
		}
	}
	i.reads(t, "core-1")

	// The second one gets a wrong password first. That's said in words, wherever one looks.
	access := i.add(t, "access-1", "not its passphrase")
	if p := i.test(t, access).GetProblem(); p.GetKind() != "credentials" || !strings.Contains(p.GetMessage(), "passphrase") {
		t.Errorf("with a wrong password, the test says %v", p)
	}
	eventually(t, "the page says that the password is wrong", 20*time.Second, func() error {
		d := i.polled(t, "access-1")
		if d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR || !strings.Contains(d.GetMessage(), "passphrase") {
			return fmt.Errorf("it's %s: %s", d.GetState(), d.GetMessage())
		}
		problems := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: i.eye}).GetEye().GetProblems()
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, "access-1 can't be read: ") }) {
			return fmt.Errorf("the eye's problems are %q", problems)
		}
		return nil
	})
	call(t, i.infrastructure.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: access, Settings: i.polled(t, "access-1").GetSettings(), Access: snmpAccess(snmpAuth),
	})
	if got := i.test(t, access); got.GetProblem() != nil {
		t.Errorf("with the right one, it says %v", got.GetProblem())
	}
	i.fromNetDisco(t)
	i.reads(t, "access-1")
	i.reads(t, "router-1")

	// The access point is worth reading too. The phone isn't, although it's a bridge.
	i.suggested(t, "ap-1")
	for _, s := range call(t, i.infrastructure.ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
		if s.GetName() != "ap-1" {
			t.Errorf("%s is suggested: %v", s.GetName(), s)
		}
	}

	// Everyone is where they're plugged in. The phone and the PC behind it share a port, and so do
	// the access point and the laptop.
	for query, names := range map[string][]string{
		`switch:access-1 switch.port:"1/0/1" vlan:30`:   {"printer"},
		`switch:access-1 switch.port:"1/0/2" vlan:30`:   {"speaker"},
		`switch:access-1 switch.port:"1/0/4" vlan:30`:   {"desk"},
		`switch:access-1 switch.port:"1/0/5" vlan:30`:   {"phone", "pc"},
		`switch:access-1 switch.port:"1/0/6" vlan:30`:   {"ap", "laptop"},
		`switch:core-1 vlan:30 mac:"70:85:c2:00:00:14"`: {"intruder"},
	} {
		eventually(t, strings.Join(names, " and ")+" can be found by the port", 30*time.Second, func() error {
			var found, want []string
			for _, hit := range call(t, i.search.Search, &apiv1.SearchRequest{Query: query}).GetHits() {
				found = append(found, hit.GetMacs()...)
			}
			for _, name := range names {
				want = append(want, hosts[name].mac)
			}
			slices.Sort(found)
			slices.Sort(want)
			if !slices.Equal(found, want) {
				return fmt.Errorf("%s finds %q, want %q", query, found, want)
			}
			return nil
		})
	}

	// The switch's page has the LAG as one link to the other switch, and the router on its port.
	eventually(t, "the links between the switches are known", 20*time.Second, func() error {
		ports := map[string]*apiv1.GetSwitchResponse_Port{}
		for _, p := range call(t, i.devices.GetSwitch, &apiv1.GetSwitchRequest{DeviceId: i.polled(t, "core-1").GetDeviceId()}).GetPorts() {
			ports[p.GetName()] = p
		}
		if p := ports["lag1"]; p.GetRole() != apiv1.GetSwitchResponse_ROLE_UPLINK || p.GetLeadsTo().GetName() != "access-1" {
			return fmt.Errorf("the LAG of core-1 leads to %q as %s, want access-1", p.GetLeadsTo().GetName(), p.GetRole())
		}
		if lag := ports["1/0/23"].GetLag(); lag != "lag1" {
			return fmt.Errorf("the port 1/0/23 is in the LAG %q", lag)
		}
		// A router carries nothing for others, so it's plugged in like any host.
		if p := ports["1/0/1"]; p.GetRole() != apiv1.GetSwitchResponse_ROLE_EDGE || len(p.GetNeighbors()) != 1 || p.GetNeighbors()[0].GetName() != "router-1" {
			return fmt.Errorf("the router's port is %v", p)
		}
		return nil
	})

	i.moveSpeaker(t, core, access)
	i.quietRouter(t)
}

// moveSpeaker plugs the speaker into the other switch.
func (i *installation) moveSpeaker(t *testing.T, core, access string) {
	t.Helper()
	speaker, err := i.find(t, "mac:"+`"`+hosts["speaker"].mac+`"`)
	if err != nil {
		t.Fatal(err)
	}
	id := speaker.GetDeviceId()
	if at := i.place(t, id); at != "access-1 1/0/2 30" {
		t.Errorf("the speaker's page says that it's at %s", at)
	}
	alerts := i.hear(t, alert.MACMoved, i.site)
	start := time.Now()
	tell(t, "switches", "move?host=speaker&to=core-1/1/0/9")
	for _, d := range []string{core, access} {
		call(t, i.infrastructure.PollInfrastructureDevice, &apiv1.PollInfrastructureDeviceRequest{InfrastructureDeviceId: d})
	}
	eventually(t, "the speaker's page says where it is now", 30*time.Second, func() error {
		if at := i.place(t, id); at != "core-1 1/0/9 30" {
			return fmt.Errorf("it's at %s", at)
		}
		return nil
	})
	eventually(t, "its timeline says that it has moved", 10*time.Second, func() error {
		for _, e := range call(t, i.devices.ListTimeline, &apiv1.ListTimelineRequest{DeviceId: id}).GetEntries() {
			if m := e.GetMoved(); m.GetFrom().GetPort() == "1/0/2" && m.GetTo().GetPort() == "1/0/9" && m.GetTo().GetDevice().GetName() == "core-1" {
				return nil
			}
		}
		return errors.New("there's nothing about it")
	})
	eventually(t, "there's an event about it", 10*time.Second, func() error {
		_, err := i.happened(t, "device.moved", id, start)
		return err
	})
	eventually(t, "there's an alert about it", 30*time.Second, func() error {
		for _, a := range alerts.all() {
			if a.Event != nil && a.Event.Device != nil && slices.ContainsFunc(a.Event.Device.MACs, func(m alert.MAC) bool { return m.MAC == hosts["speaker"].mac }) {
				return nil
			}
		}
		return fmt.Errorf("the alerts are %q", alerts.titles())
	})
	eventually(t, "search has it on the other switch", 20*time.Second, func() error {
		hit, err := i.find(t, `switch:core-1 switch.port:"1/0/9" vlan:30`)
		if err != nil {
			return err
		}
		if hit.GetDeviceId() != id {
			return fmt.Errorf("it's %v there", hit)
		}
		if n := len(call(t, i.search.Search, &apiv1.SearchRequest{Query: `switch:access-1 switch.port:"1/0/2"`}).GetHits()); n != 0 {
			return fmt.Errorf("%d devices are on its old port", n)
		}
		return nil
	})
}
