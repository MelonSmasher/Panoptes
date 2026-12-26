//go:build integration

package api

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// oldGear is a switch at an address, with the MAC address that bind gives, and an eye that could read it.
func (f *fixture) oldGear(id, ip string) {
	f.t.Helper()
	f.device("acme", id, "active")
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, 'switch', 0.85, 'r', '[]', 1, $2)`, id, noon)
	f.bind("acme", id, "lan", ip, noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE eye_keys SET approved = true WHERE eye_id = 'east'`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, true, false, now()) ON CONFLICT DO NOTHING`)
}

// pressing is a management network with a login for SNMPv2c, and one switch in it. In a routed one, the eye isn't attached.
type pressing struct {
	*fixture
	b              *browser
	east           *keyedEye
	network, login string
	routed         bool
}

const (
	oldAt, oldMAC = "10.0.0.170", "00:00:5e:00:53:01"
	laptopMAC     = "00:00:5e:00:53:99"
)

func newPressing(t *testing.T, routed bool) *pressing {
	t.Helper()
	return newPressingOn(t, dbtest.New(t), routed)
}

func newPressingOn(t *testing.T, d *dbtest.DB, routed bool) *pressing {
	t.Helper()
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t), func(c *Config) { c.ReadsGear = true })
	f.networks()
	p := &pressing{fixture: f, b: f.as("acme-admin"), east: f.enrolled("acme", "east"), routed: routed}
	if !routed {
		call(t, p.b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	}
	s := p.b.infrastructure()
	p.login = call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old gear", Access: v2c(hush, nil)}).GetLogin().GetLoginId()
	v3 := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: v3("gear")}).GetLogin().GetLoginId()
	p.network = call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{v3, p.login}, EyeIds: []string{"east"},
	}}).GetNetwork().GetManagementNetworkId()
	f.oldGear("old", oldAt)
	return p
}

func (p *pressing) offer() *apiv1.Gear_V2C {
	p.t.Helper()
	for _, g := range call(p.t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		if g.GetIpAddresses()[0] == oldAt {
			return g.GetV2C()
		}
	}
	return nil
}

func (p *pressing) request() *apiv1.ReadGearOverV2CRequest {
	return p.requestFor(oldMAC)
}

func (p *pressing) requestFor(mac string) *apiv1.ReadGearOverV2CRequest {
	return &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), LoginId: p.login, Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: oldAt, Mac: mac, EyeId: "east", Routed: p.routed}}}
}

func (p *pressing) revision() string {
	p.t.Helper()
	return call(p.t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetNetworkRevision()
}

// silent has everything been asked in vain on each day from one time to another.
func (f *fixture) silent(from, until time.Time) {
	f.t.Helper()
	f.exec(`UPDATE infrastructure_snmp SET address_approved_at = $1`, from)
	f.exec(`DELETE FROM infrastructure_unanswered_days`)
	f.exec(`INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) SELECT org_id, infrastructure_device_id, n::date, n FROM infrastructure_devices, generate_series($1::timestamptz + interval '1 hour', $2, interval '1 day') n ON CONFLICT DO NOTHING`, from, until)
}

// press reads the one device, and returns its record.
func (p *pressing) press(r *apiv1.ReadGearOverV2CRequest) *apiv1.InfrastructureDevice {
	p.t.Helper()
	s := p.b.infrastructure()
	if a := call(p.t, s.ReadGearOverV2C, r); a.GetReading() != 1 || len(a.GetNotRead()) != 0 {
		p.t.Fatalf("the press says %v", a)
	}
	for _, d := range call(p.t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if d.GetSettings().GetAddress() == oldAt {
			return d
		}
	}
	p.t.Fatal("after the press, there's no record")
	return nil
}

// notRead presses for something that isn't to be read, and wants to hear why.
func (p *pressing) notRead(what string, r *apiv1.ReadGearOverV2CRequest, says string) {
	p.t.Helper()
	a := call(p.t, p.b.infrastructure().ReadGearOverV2C, r)
	if a.GetReading() != 0 || len(a.GetNotRead()) != 1 || !strings.Contains(a.GetNotRead()[0].GetWhy(), says) || a.GetNotRead()[0].GetHelp() == "" {
		p.t.Errorf("%s: the press says %v, want something with %q", what, a, says)
	}
}

// told is what the eye's config says about the switch once a config is written, as the Finisher does when something changes.
func (p *pressing) told() (sent bool, d *enrollv1.InfrastructureDevice) {
	p.t.Helper()
	x := call(p.t, p.b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.66/32", AddressSpaceId: "lan"}).GetExclusion().GetExclusionId()
	call(p.t, p.b.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x})
	for _, d := range p.east.config().GetInfrastructureDevices() {
		return d.GetCredentials() != nil, d
	}
	return false, nil
}

// Nobody gets a community string before somebody has pressed. Then it's for one MAC address, and the eye checks that itself.
func TestIntegrationPressForV2C(t *testing.T) {
	t.Parallel()
	p := newPressing(t, false)
	if sent, d := p.told(); sent || d != nil {
		t.Fatalf("before the press, the eye is told %v", d)
	}
	o := p.offer()
	if o.GetMac() != oldMAC || o.GetIpAddress() != oldAt || o.GetRouted() || o.GetCannot() != "" || o.GetEye().GetId() != "east" || len(o.GetLogins()) != 1 || o.GetLogins()[0].GetId() != p.login {
		t.Fatalf("it's offered as %v", o)
	}
	s := p.b.infrastructure()
	p.notRead("another MAC", p.requestFor(laptopMAC), "isn't as it was in the list")
	p.notRead("no MAC", p.requestFor(""), "isn't as it was in the list")
	far := p.request()
	far.Choices[0].IpAddress = "10.0.0.171"
	p.notRead("another address", far, "nothing there waits")
	for what, r := range map[string]struct {
		change func(*apiv1.ReadGearOverV2CRequest)
		code   connect.Code
		says   string
	}{
		"nothing chosen":         {func(r *apiv1.ReadGearOverV2CRequest) { r.Choices = nil }, connect.CodeInvalidArgument, "choose the devices"},
		"one twice":              {func(r *apiv1.ReadGearOverV2CRequest) { r.Choices = append(r.Choices, r.Choices[0]) }, connect.CodeInvalidArgument, "there twice"},
		"a login that isn't v2c": {func(r *apiv1.ReadGearOverV2CRequest) { r.LoginId = "nope" }, connect.CodeInvalidArgument, "has SNMPv2c"},
		"another network":        {func(r *apiv1.ReadGearOverV2CRequest) { r.ManagementNetworkId = "nope" }, connect.CodeNotFound, ""},
	} {
		req := p.request()
		r.change(req)
		refused(t, what, s.ReadGearOverV2C, req, r.code, r.says)
	}
	d := p.press(p.request())
	if d.GetSettings().GetAddress() != oldAt || d.GetAccess().GetLogin().GetId() != p.login || len(d.GetApprovedMacs()) != 1 || d.GetApprovedMacs()[0] != oldMAC {
		t.Errorf("after the press, it's %v", d)
	}
	if sent, d := p.told(); !sent || d.GetCredentials().GetCommunity().GetCommunity() != hush || len(d.GetOnlyMacs()) != 1 {
		t.Errorf("after the press, the eye is told of %s, sent %v, MACs %v", d.GetInfrastructureDeviceId(), sent, d.GetOnlyMacs())
	}
	if o := p.offer(); o != nil {
		t.Errorf("it's read, and still offered: %v", o)
	}
	p.notRead("pressing twice", p.request(), "nothing there waits")

	// The address goes to a laptop, then the switch is back.
	p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, laptopMAC, oldAt)
	if sent, d := p.told(); sent || !strings.Contains(d.GetWithheldBecause(), "another MAC address") {
		t.Errorf("a laptop has the address, and the eye is told: sent %v, because %q", sent, d.GetWithheldBecause())
	}
	p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, oldMAC, oldAt)
	if sent, _ := p.told(); !sent {
		t.Error("the switch is back, and isn't read")
	}
	p.hushed("a press for SNMPv2c", o, d)
}

// What has ever answered over SNMPv3 with a signature is never asked with a community string: not under another record, and
// not after it was read by the press.
func TestIntegrationNeverV2CAfterV3(t *testing.T) {
	t.Parallel()
	for name, by := range map[string]string{
		"it's the same device":    `UPDATE infrastructure_devices SET device_id = 'old' WHERE infrastructure_device_id = $1`,
		"one of its ports has it": `UPDATE infrastructure_hardware SET port_macs = '{` + oldMAC + `}' WHERE infrastructure_device_id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPressing(t, false)
			s := p.b.infrastructure()
			before := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Before", "10.0.0.7"), Access: v3("own")}).GetDevice().GetInfrastructureDeviceId()
			p.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id) VALUES ('acme', $1, now(), now(), 'engine')`, before)
			call(t, s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: before})
			if o := p.offer(); o.GetCannot() != "" {
				t.Fatalf("somebody else took SNMPv3, and this one %s", o.GetCannot())
			}
			d := p.press(p.request())
			p.exec(by, before)
			if sent, told := p.told(); sent || !strings.Contains(told.GetWithheldBecause(), "answered over SNMPv3 before") {
				t.Errorf("once that's known, the eye is told: sent %v, because %q", sent, told.GetWithheldBecause())
			}
			call(t, s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId()})
			// If it's known to be the one that's out of service, it's in the list as that, and can be brought back.
			says := map[bool]string{true: "nothing there waits", false: "answered over SNMPv3 before"}[name == "it's the same device"]
			if o := p.offer(); o != nil && o.GetCannot() == "" {
				t.Errorf("it's offered as %v", o)
			}
			p.notRead("pressing for it", p.request(), says)
		})
	}
	// An answer that nobody has signed isn't one: Net-SNMP gives it with nothing but SNMPv2c. People hear of it.
	p := newPressing(t, false)
	p.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', $1, 'east', 'engine', 1, now(), now(), now())`, oldAt)
	if o := p.offer(); o.GetCannot() != "" || !o.GetAnswersV3() {
		t.Errorf("after an unsigned answer, it's offered as %v", o)
	}
}

// Behind a router, the eye can't look who has the address. So the router has to say so all the time, and the list says what
// that means.
func TestIntegrationPressForV2CBehindARouter(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	if o := p.offer(); !o.GetRouted() || o.GetCannot() != "" || o.GetForAddress() {
		t.Fatalf("while the router names it, it's offered as %v", o)
	}
	p.press(p.request())
	if sent, d := p.told(); !sent || len(d.GetOnlyMacs()) != 0 {
		t.Errorf("after the press, the eye is told: sent %v, MACs %v, which it can't check", sent, d.GetOnlyMacs())
	}
	p.exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE ip = $1`, oldAt)
	if sent, d := p.told(); sent || !strings.Contains(d.GetWithheldBecause(), "nobody sees its MAC address") {
		t.Errorf("nobody sees it any more, and the eye is told: sent %v, because %q", sent, d.GetWithheldBecause())
	}
	p.bind("acme", "old", "lan", oldAt, noon, "", time.Time{})
	if sent, _ := p.told(); !sent {
		t.Error("it's back with its MAC address, and isn't read")
	}

	// The router isn't read any more, so what it said last stays. A switch that goes on answering isn't touched by that.
	now := p.clock.now()
	seen := func(at time.Time) {
		p.exec(`UPDATE bindings SET last_observed = $1 WHERE ip = $2 AND closed_at IS NULL`, at, oldAt)
	}
	day := 24 * time.Hour
	seen(now.Add(-20 * day))
	if sent, _ := p.told(); !sent {
		t.Error("it answers, and isn't read, because its router isn't")
	}
	p.silent(now.Add(-6*day), now)
	if sent, _ := p.told(); !sent {
		t.Error("it hasn't been silent for a week yet, and isn't read")
	}
	p.silent(now.Add(-15*day), now)
	if sent, d := p.told(); sent || !strings.Contains(d.GetWithheldBecause(), "hasn't answered over SNMPv2c for a week") {
		t.Errorf("it's silent, and nobody names it, and the eye is told: sent %v, because %q", sent, d.GetWithheldBecause())
	}
	// That it was named early on in its silence doesn't count for ever.
	seen(now.Add(-8 * day))
	if sent, _ := p.told(); sent {
		t.Error("the last time that anybody has named it was eight days ago, and it gets the community string")
	}
	seen(now)
	if sent, _ := p.told(); !sent {
		t.Error("the router names it again, and it isn't read")
	}
	seen(now.Add(-20 * day))
	if o := p.offer(); o.GetMac() != oldMAC || o.GetCannot() != "" {
		t.Fatalf("it's over, and it's offered as %v", o)
	}
	p.press(p.request())
	if sent, _ := p.told(); !sent {
		t.Error("somebody has pressed again, and it isn't read")
	}
}

// Many makers of switches make printers and phones too. What's known to be one of those isn't offered for its maker, and
// whoever has to decide about the rest sees whom each MAC address is registered to.
func TestIntegrationPressIsNotForPrinters(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	const cisco, apple = "00:00:0c:00:53:01", "00:03:93:00:53:01"
	for ip, d := range map[string]struct{ typ, mac string }{"10.0.0.31": {"printer", cisco}, "10.0.0.32": {"", cisco}, "10.0.0.33": {"", apple}, "10.0.0.34": {"IP phone", cisco}} {
		id := strings.ReplaceAll(ip, ".", "-")
		p.device("acme", id, "active")
		p.bind("acme", id, "lan", ip, noon.Add(-time.Hour), "", time.Time{})
		p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, d.mac, ip)
		if d.typ != "" {
			p.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, $2, 0.85, 'r', '[]', 1, $3)`, id, d.typ, noon)
		}
	}
	list := func() map[string]string {
		got := map[string]string{}
		for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
			if ip := g.GetIpAddresses()[0]; ip != oldAt {
				got[ip] = fmt.Sprintf("%s, offered: %t", g.GetMaker(), g.GetV2C() != nil)
			}
		}
		return got
	}
	want := map[string]string{"10.0.0.32": "Cisco Systems, offered: true", "10.0.0.33": "Apple, offered: true"}
	if got := list(); !maps.Equal(got, want) {
		t.Errorf("the list has %v, want %v", got, want)
	}
	// If its SNMPv3 engine says such a maker as well, it's in the list for that, and still not offered for SNMPv2c.
	p.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', '10.0.0.31', 'east', '\x8000000903000001', 3, $1, $1, $1)`, p.clock.now())
	want["10.0.0.31"] = "Cisco Systems, offered: false"
	if got := list(); !maps.Equal(got, want) {
		t.Errorf("once it has answered, the list has %v, want %v", got, want)
	}
}

// It's read because of its network. Without that, or with another login or eye there, the login isn't out any more. If an
// administrator sets just this device by hand, it doesn't depend on the network.
func TestIntegrationPressIsForItsNetwork(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"the network is gone":           `DELETE FROM management_networks`,
		"it doesn't take the login":     `DELETE FROM management_network_logins l USING snmp_logins x WHERE x.login_id = l.login_id AND x.version = 'v2c'`,
		"its eye doesn't read it":       `DELETE FROM management_network_eyes`,
		"somebody else has the address": `UPDATE bindings SET contested = true`,
		"it's a virtual address":        `UPDATE bindings SET device_id = NULL`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPressing(t, false)
			s := p.b.infrastructure()
			d := p.press(p.request())
			p.exec(change)
			if sent, told := p.told(); sent || told.GetWithheldBecause() == "" {
				t.Errorf("the eye still gets the community string")
			}
			if name != "the network is gone" {
				return
			}
			set := d.GetSettings()
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
			if sent, _ := p.told(); sent {
				t.Error("saving it without a change takes no password, and brought the login back")
			}
			set.Port = 1161
			call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
			if sent, _ := p.told(); !sent {
				t.Error("an administrator has set it by hand with the password, and it isn't read")
			}
		})
	}
}

// Where nobody sees MAC addresses, the press is for whoever has the address, and the list says so. It's over after an hour of
// silence. If somebody sees a MAC address there later, that one has to be pressed for.
func TestIntegrationPressForAnAddress(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	p.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
	if o := p.offer(); !o.GetForAddress() || o.GetMac() != "" || !o.GetRouted() || o.GetCannot() != "" {
		t.Fatalf("it's offered as %v", o)
	}
	p.notRead("pressing for a MAC address that nobody sees", p.request(), "isn't as it was in the list")
	r := p.requestFor("")
	id := p.press(r).GetInfrastructureDeviceId()
	if sent, _ := p.told(); !sent {
		t.Fatal("after the press, it isn't read")
	}
	p.silent(p.clock.now().Add(-8*24*time.Hour), p.clock.now())
	if sent, _ := p.told(); sent {
		t.Error("the press is over, and the eye still gets the community string")
	}
	if o := p.offer(); !o.GetForAddress() {
		t.Errorf("after the press is over, it's offered as %v", o)
	}
	if again := p.press(p.requestFor("")).GetInfrastructureDeviceId(); again != id {
		t.Errorf("pressing again made %s, and it was %s", again, id)
	}
	if sent, _ := p.told(); !sent {
		t.Error("after pressing again, it isn't read")
	}
	// A router names a MAC address there that the switch lists itself. So that's still the one.
	p.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, description, alias, if_type, physical, admin_status, oper_status, speed_bps, mtu, tagged_vlans, untagged_vlans, role, role_reason, mac)
		VALUES ('acme', $1, 'vlan1', 1, '', '', 6, true, 'up', 'up', 0, 0, '{}', '{}', 'edge', '', $2)`, id, oldMAC)
	p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, oldMAC, oldAt)
	if sent, d := p.told(); !sent {
		t.Errorf("a router names a MAC address of its own, and it isn't read, because %q", d.GetWithheldBecause())
	}
	p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, laptopMAC, oldAt)
	if sent, d := p.told(); sent || !strings.Contains(d.GetWithheldBecause(), "no MAC address has been approved") {
		t.Errorf("somebody sees a MAC address there now, and the eye is told: sent %v, because %q", sent, d.GetWithheldBecause())
	}
	if o := p.offer(); o.GetMac() != laptopMAC || o.GetForAddress() {
		t.Errorf("then it's offered as %v", o)
	}
	// The laptop sleeps, and nobody sees a MAC address there any more. That doesn't bring the press back.
	p.exec(`UPDATE bindings SET last_observed = $1, closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE ip = $2`, p.clock.now().Add(time.Minute), oldAt)
	if sent, _ := p.told(); sent {
		t.Error("somebody has seen a laptop there, and now that it sleeps, its address gets the community string")
	}

	// It also doesn't if its login was kept back for another reason while the laptop was seen.
	other := newPressing(t, true)
	other.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
	other.press(other.requestFor(""))
	x := call(t, other.b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: oldAt + "/32", AddressSpaceId: "lan"}).GetExclusion().GetExclusionId()
	other.exec(`UPDATE bindings SET mac = $1, last_observed = $2, closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE ip = $3`, laptopMAC, other.clock.now().Add(time.Minute), oldAt)
	call(t, other.b.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x})
	if sent, _ := other.told(); sent {
		t.Error("a laptop was seen there while the address was excluded, and it gets the community string afterwards")
	}

	// An eye in its network sees who has the address, so there's no press without a MAC address.
	near := newPressing(t, false)
	near.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
	if o := near.offer(); o.GetForAddress() || !strings.Contains(o.GetCannot(), "nobody has seen yet") {
		t.Errorf("in the eye's own network, it's offered as %v", o)
	}
}

// One press is for a hundred switches, and each of them is still for itself: one whose address somebody else has by now isn't
// read, one that nobody sees is read by its address, and the others don't wait for either.
func TestIntegrationPressForManyAtOnce(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	r := &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), LoginId: p.login}
	const many = 100
	for n := range many {
		ip, mac := fmt.Sprintf("10.0.0.%d", n+1), fmt.Sprintf("00:00:5e:00:53:%02x", n+2)
		p.oldGear(fmt.Sprintf("many-%d", n), ip)
		p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, mac, ip)
		r.Choices = append(r.Choices, &apiv1.ReadGearOverV2CRequest_Choice{IpAddress: ip, Mac: mac, EyeId: "east", Routed: true})
	}
	p.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:ff' WHERE ip = '10.0.0.7'`)
	p.exec(`UPDATE bindings SET mac = NULL WHERE ip = '10.0.0.8'`)
	r.Choices[7].Mac = ""
	p.exec(`UPDATE bindings SET contested = true WHERE ip = '10.0.0.9'`)
	before := p.east.config().GetVersion()
	a := call(t, p.b.infrastructure().ReadGearOverV2C, r)
	var not []string
	for _, n := range a.GetNotRead() {
		not = append(not, n.GetIpAddress()+": "+n.GetWhy())
	}
	want := "10.0.0.7: it isn't as it was in the list any more who has the address\n10.0.0.9: two devices have its address, and nobody knows which of them would get the login"
	if a.GetReading() != many-2 || strings.Join(not, "\n") != want {
		t.Errorf("%d are read, and not:\n%s\nwant\n%s", a.GetReading(), strings.Join(not, "\n"), want)
	}
	c := p.east.config()
	if c.GetVersion() != before+1 {
		t.Errorf("the eye got %d configs for one press", c.GetVersion()-before)
	}
	sent := 0
	for _, d := range c.GetInfrastructureDevices() {
		if d.GetCredentials() != nil {
			sent++
		}
	}
	if sent != many-2 || len(c.GetInfrastructureDevices()) != many-2 {
		t.Errorf("the eye is told of %d devices, %d with the login, want %d", len(c.GetInfrastructureDevices()), sent, many-2)
	}
	p.hushed("a press for many", a)
}

// states lists what's offered over SNMPv2c, by address, with the state of each.
func (p *pressing) states() map[string]string {
	p.t.Helper()
	out := map[string]string{}
	for _, g := range call(p.t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		says := strings.ToLower(strings.TrimPrefix(g.GetState().String(), "GEAR_STATE_"))
		if o := g.GetV2C(); o != nil && o.GetCannot() == "" {
			says += ", offered"
		}
		if g.GetTicked() {
			says += ", ticked"
		}
		out[g.GetIpAddresses()[0]] = says
	}
	return out
}

// A network has a login of each kind, and switches of each kind. Those that a login for SNMPv3 gets nowhere with are the very
// ones that the community string is for: they don't answer at all, or only the first question. What has signed isn't.
func TestIntegrationBothLoginsInANetwork(t *testing.T) {
	t.Parallel()
	p := newPressing(t, false)
	answers := func(ip string) {
		p.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', $1, 'east', 'engine', 1, $2, $2, $2)`, ip, p.clock.now())
	}
	tried := func(ip, mac, state string, signed bool) {
		p.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at, answered_at)
			SELECT 'acme', 'try-' || replace($1, '.', '-'), $2, 'lan', $1::text::inet, $3::text::macaddr, 'east', login_id, entered_at, 'engine', true, $4, $5, $5, CASE WHEN $6 THEN $5::timestamptz END FROM snmp_logins WHERE version = 'v3'`,
			ip, p.network, mac, state, p.clock.now(), signed)
	}
	p.oldGear("good", "10.0.0.1")
	p.oldGear("half", "10.0.0.2")
	p.oldGear("signed", "10.0.0.3")
	for n, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		p.exec(`UPDATE bindings SET mac = $1 WHERE ip = $2`, fmt.Sprintf("00:00:5e:00:53:1%d", n), ip)
		answers(ip)
	}
	p.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', 'east', 'engine_discovery', 'range', $1, 'lan', '10.0.0.0/24', now(), now(), now(), true, now(), now(), now(), now())`, p.network)
	tried("10.0.0.2", "00:00:5e:00:53:11", "refused", false)
	tried("10.0.0.3", "00:00:5e:00:53:12", "unclear", true)
	got := p.states()
	if !strings.HasPrefix(got[oldAt], "unreachable, offered") {
		t.Errorf("one that doesn't answer over SNMPv3 is %q", got[oldAt])
	}
	if !strings.HasPrefix(got["10.0.0.2"], "refused, offered") {
		t.Errorf("one that has no such user is %q", got["10.0.0.2"])
	}
	if strings.Contains(got["10.0.0.3"], "offered") {
		t.Errorf("one that has signed is %q", got["10.0.0.3"])
	}
	if d := p.press(p.request()); d.GetAccess().GetVersion() != "v2c" {
		t.Errorf("it's read with %v", d.GetAccess())
	}
}

// Somebody leaves one out. That's remembered, it's still offered, and the same press reads it later.
func TestIntegrationLeftOutOfAPress(t *testing.T) {
	t.Parallel()
	p := newPressing(t, false)
	s := p.b.infrastructure()
	leave := &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), Leave: p.request().GetChoices()}
	if a := call(t, s.ReadGearOverV2C, leave); a.GetReading() != 0 || len(a.GetNotRead()) != 0 {
		t.Errorf("leaving it out says %v", a)
	}
	if got := p.states()[oldAt]; got != "not_wanted, offered" {
		t.Errorf("after that, it's %q", got)
	}
	if sent, d := p.told(); sent || d != nil {
		t.Errorf("the eye is told of what was left out: %v", d)
	}
	both := p.request()
	both.Leave = both.Choices
	refused(t, "reading one and leaving it out", s.ReadGearOverV2C, both, connect.CodeInvalidArgument, "there twice")
	p.press(p.request())
	if got := p.states()[oldAt]; got != "read" {
		t.Errorf("after the press, it's %q", got)
	}
}

// A company has 128 switches with nothing but SNMPv2c, and none is read yet. Nothing says what they are, so nobody hears of
// them but by a scan of the network. All of them are listed, none is ticked, and what's known to be something else isn't there.
func TestIntegrationListIsNotEmptyWithV2COnly(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	s := p.b.infrastructure()
	m := call(t, s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0]
	m.Settings.LoginIds = []string{p.login}
	call(t, s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: p.network, Settings: m.GetSettings()})
	for n := range 128 {
		id, ip := fmt.Sprintf("s-%d", n), fmt.Sprintf("10.0.0.%d", n+1)
		p.device("acme", id, "active")
		p.bind("acme", id, "lan", ip, noon.Add(-time.Hour), "", time.Time{})
		p.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, ip)
	}
	p.device("acme", "printer", "active")
	p.bind("acme", "printer", "lan", "10.0.0.200", noon.Add(-time.Hour), "", time.Time{})
	p.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'printer', 'printer', 0.85, 'r', '{}', 1, $1)`, noon)
	p.device("acme", "private", "active")
	p.bind("acme", "private", "lan", "10.0.0.251", noon.Add(-time.Hour), "", time.Time{})
	call(t, p.b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.251/32", AddressSpaceId: "lan"})
	list := call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network})
	weak := 0
	for _, g := range list.GetGear() {
		if len(g.GetMarks()) == 1 && g.GetMarks()[0] == apiv1.GearMark_GEAR_MARK_IN_NETWORK && !g.GetTicked() && g.GetV2C().GetForAddress() && g.GetV2C().GetCannot() == "" {
			weak++
		}
		if ip := g.GetIpAddresses()[0]; ip == "10.0.0.200" || ip == "10.0.0.251" {
			t.Errorf("%s is listed", ip)
		}
	}
	if weak != 128 || len(list.GetGear()) != 129 {
		t.Errorf("%d are listed, %d of them because they're there, want 129 and 128", len(list.GetGear()), weak)
	}
	if list.GetCanRead() || !strings.Contains(list.GetCannotRead(), "read once somebody has chosen it") {
		t.Errorf("about reading by itself, it says %q", list.GetCannotRead())
	}
	if !strings.Contains(list.GetSeesLittle(), "no eye scans this network") {
		t.Errorf("about who scans it, it says %q", list.GetSeesLittle())
	}
	// One of them says so over LLDP, without the address where it's managed.
	p.exec(`UPDATE bindings SET mac = '00:00:5e:00:53:77' WHERE ip = '10.0.0.5'`)
	p.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, mac, first_seen, last_seen)
		VALUES ('acme', 'east', 'eno2', 'lldp', 'attic', '1', 'attic', '{bridge}', '{}', '00:00:5e:00:53:77', $1, $1)`, p.clock.now().Add(-time.Hour))
	for _, g := range call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
		if g.GetIpAddresses()[0] == "10.0.0.5" && (g.GetName() != "attic" || g.GetKind() != "switch") {
			t.Errorf("one that says what it is over LLDP is listed as %v", g)
		}
	}
	// With SNMPv3 alone, the list is what it was: only what something speaks for.
	m.Settings.LoginIds = []string{call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Better", Access: v3("better")}).GetLogin().GetLoginId()}
	call(t, s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: p.network, Settings: m.GetSettings()})
	if n := len(call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear()); n != 2 {
		t.Errorf("without a login for SNMPv2c, %d are listed, want 2", n)
	}
}

// A press is for what the list said: the network as it was, and the eye, which checks who has the address or can't. If that
// changes before the press, it fails, and if it does after it, the login isn't sent until somebody presses again.
func TestIntegrationPressIsForItsEye(t *testing.T) {
	t.Parallel()
	near := func(t *testing.T) *pressing {
		t.Helper()
		p := newPressing(t, false)
		p.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
		p.enrolled("acme", "west")
		p.exec(`UPDATE eye_keys SET approved = true WHERE eye_id = 'west'`)
		p.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '198.51.100.9', 24, true, false, now())`)
		return p
	}
	t.Run("somebody has left it alone meanwhile", func(t *testing.T) {
		t.Parallel()
		p := near(t)
		r := p.request()
		call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{ManagementNetworkId: p.network, NetworkRevision: p.revision(), Leave: r.GetChoices()})
		refused(t, "with the list from before", p.b.infrastructure().ReadGearOverV2C, r, connect.CodeAborted, "look at the list again")
		p.press(p.request())
	})
	t.Run("the eye isn't next to it any more, before the press", func(t *testing.T) {
		t.Parallel()
		p := near(t)
		r := p.request()
		p.exec(`DELETE FROM ranges WHERE kind = 'attached'`)
		p.notRead("with the list from before", r, "another eye would read it now")
	})
	t.Run("the eye isn't next to it any more, after the press", func(t *testing.T) {
		t.Parallel()
		p := near(t)
		p.press(p.request())
		if sent, d := p.told(); !sent || len(d.GetOnlyMacs()) != 1 {
			t.Fatalf("after the press, the eye is told: sent %v, MACs %v", sent, d.GetOnlyMacs())
		}
		p.exec(`DELETE FROM ranges WHERE kind = 'attached'`)
		if sent, _ := p.told(); sent {
			t.Error("nobody checks who has the address any more, and the eye still gets the community string")
		}
		o := p.offer()
		if !o.GetRouted() || o.GetEye().GetId() != "east" || o.GetCannot() != "" {
			t.Fatalf("it's offered as %v", o)
		}
		p.routed = true
		p.press(p.request())
		if sent, _ := p.told(); !sent {
			t.Error("somebody has pressed for it as it is now, and it isn't read")
		}
	})
	t.Run("another eye takes over", func(t *testing.T) {
		t.Parallel()
		p := near(t)
		p.press(p.request())
		p.exec(`DELETE FROM management_network_eyes`)
		p.exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', $1, 'west')`, p.network)
		if err := p.srv.TendGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		var eye, withheld string
		if err := p.pool.QueryRow(t.Context(), `SELECT d.poller_eye_id, s.withheld FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)`).Scan(&eye, &withheld); err != nil {
			t.Fatal(err)
		}
		if eye != "west" || withheld == "" {
			t.Errorf("%s would read it, and its login is kept back because of %q", eye, withheld)
		}
	})
}

// As long as gear is only listed, no community string is offered either, and nobody can send one.
func TestIntegrationNoPressWhileGearIsOnlyListed(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	r := p.request()
	p.device("acme", "unknown", "active")
	p.bind("acme", "unknown", "lan", "10.0.0.77", noon.Add(-time.Hour), "", time.Time{})
	listed := func() (offered, inNetwork int) {
		for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
			if g.GetV2C() != nil {
				offered++
			}
			inNetwork += onlyThere(g)
		}
		return offered, inNetwork
	}
	if offered, in := listed(); offered != 2 || in != 1 {
		t.Fatalf("%d are offered, and %d are only in the network", offered, in)
	}
	p.srv.cfg.ReadsGear = false
	if offered, in := listed(); offered != 0 || in != 0 {
		t.Errorf("gear is only listed, and %d are offered, and %d are only in the network", offered, in)
	}
	refused(t, "pressing", p.b.infrastructure().ReadGearOverV2C, r, connect.CodeFailedPrecondition, "only lists gear")
}

// A press that comes to nothing changes nothing, also for a device that was read before.
func TestIntegrationPressThatIsTakenBack(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	p.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
	p.press(p.requestFor(""))
	p.silent(p.clock.now().Add(-8*24*time.Hour), p.clock.now())
	p.told()
	is := func() (out string) {
		if err := p.pool.QueryRow(t.Context(), `SELECT to_jsonb(s)::text || to_jsonb(d)::text FROM infrastructure_snmp s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before, r := is(), p.requestFor("")
	// It has signed under a record that was made one with this one, which only the last check knows.
	p.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at, same_as) SELECT org_id, 'part', 'part', '198.51.100.77', site_id, address_space_id, now(), infrastructure_device_id FROM infrastructure_devices`)
	p.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id) VALUES ('acme', 'part', now(), now(), 'engine')`)
	p.notRead("what has signed as a part of it", r, "answered over SNMPv3 before")
	p.exec(`DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'part'`)
	if after := is(); after != before {
		t.Errorf("a press that came to nothing left\n%s\nand it was\n%s", after, before)
	}
}

// Names are free or get a number, also those that are addresses.
func TestIntegrationNamesOfPressedGear(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	p.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'a', '10.0.0.5', '198.51.100.71', 'hq', 'lan'), ('acme', 'b', 'attic', '198.51.100.72', 'hq', 'lan')`)
	tx, err := p.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // it only reads
	for name, want := range map[string]string{"": "10.0.0.5 (2)", "attic": "attic (10.0.0.5)", "cellar": "cellar"} {
		if got, err := freeGearName(t.Context(), tx, "acme", name, "10.0.0.5"); err != nil || got != want {
			t.Errorf("%q is called %q, %v, want %q", name, got, err, want)
		}
	}
}

// The database was restored from before a press for an address was over. Its eye has a newer config than any in there, and with
// that, somebody has to press again. What's for a MAC address goes on.
func TestIntegrationARestoredDatabaseEndsPresses(t *testing.T) {
	t.Parallel()
	for name, mac := range map[string]string{"for an address": "", "for a MAC address": oldMAC} {
		p := newPressing(t, true)
		if mac == "" {
			p.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
		}
		p.press(p.requestFor(mac))
		p.mustHear("acme", "east", beat(&enrollv1.AppliedEyeConfig{Version: 900, Sha256: make([]byte, 32)}))
		c := p.east.config()
		if c.GetVersion() != 901 || len(c.GetInfrastructureDevices()) != 1 {
			t.Fatalf("a press %s: the next config is %v", name, c)
		}
		if sent := c.GetInfrastructureDevices()[0].GetCredentials() != nil; sent != (mac != "") {
			t.Errorf("a press %s: the eye gets the community string: %v", name, sent)
		}
	}
}
