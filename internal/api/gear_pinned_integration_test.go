//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// pinned is a yard with an eye that only sends a login to the engine that has proved itself, or to the device's own MAC address, and with
// the devices 1 to n, each read at the address with its number.
func pinned(t *testing.T, n int) *yard {
	t.Helper()
	y := newYard(t)
	y.exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state, asks_for_own_macs) VALUES ('acme', 'east', now(), now(), 0, 'ok', true)`)
	for i := 1; i <= n; i++ {
		y.there(i, homeOf(i), true)
		y.answers(homeOf(i), engineNo(i))
	}
	y.press(y.list())
	for i := 1; i <= n; i++ {
		y.says(i, homeOf(i), homeOf(i))
	}
	y.tend()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, address_space_id, address, 1 FROM infrastructure_devices`)
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac)
		SELECT d.org_id, d.infrastructure_device_id, '0/' || p.n, p.n, 6, true, p.mac FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id, infrastructure_device_id), unnest(h.port_macs) WITH ORDINALITY p (mac, n)`)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at) SELECT org_id, infrastructure_device_id, $1, $1, $1 FROM infrastructure_devices`, y.clock.now())
	return y
}

func homeOf(n int) string { return fmt.Sprintf("10.0.0.%d", n) }

// comes puts a known device at an address. An eye sees one of its MAC addresses there, and it has made up another engine or not.
func (y *yard) comes(n int, ip, engine string) {
	y.t.Helper()
	y.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE closed_at IS NULL AND ip = $1`, ip, y.clock.now())
	y.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', $1::text::macaddr, 'lan', $2, $3, $3)
		ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET last_at = EXCLUDED.last_at`, fmt.Sprintf("00:00:5e:00:%02x:01", n), ip, y.clock.now())
	y.answers(ip, engine)
}

// refuses says that the eye has found another engine at the address of a device, and hasn't sent it the login.
func (y *yard) refuses(names ...string) {
	y.t.Helper()
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error)
		SELECT 'acme', 'east', 'snmp_interfaces', 'device', infrastructure_device_id, $1, $1, $1, false, 'other_device: something else answers' FROM infrastructure_devices WHERE name = ANY ($2)
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_started_at = EXCLUDED.last_started_at, last_ok = false, last_error = EXCLUDED.last_error`, y.clock.now(), names)
}

func (y *yard) records() (s string) {
	y.t.Helper()
	if err := y.pool.QueryRow(y.t.Context(), `SELECT string_agg(name || infrastructure_device_id, ' ' ORDER BY name) FROM infrastructure_devices`).Scan(&s); err != nil {
		y.t.Fatal(err)
	}
	return s
}

// An eye that looks who has the address is told which engine has signed and which MAC addresses are the device's, and an older one isn't.
func TestIntegrationWhatAnEyeIsToldOfADevice(t *testing.T) {
	t.Parallel()
	y := pinned(t, 2)
	y.exec(`UPDATE infrastructure_snmp SET own_macs = ARRAY(SELECT mac FROM infrastructure_interfaces i WHERE i.infrastructure_device_id = infrastructure_snmp.infrastructure_device_id ORDER BY 1 LIMIT 2)`)
	write := func() map[string]*enrollv1.InfrastructureDevice {
		t.Helper()
		// Another name for a device has its eye's config written anew.
		d := call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
		set := d.GetSettings()
		set.Name = strings.TrimSuffix(set.GetName(), "'") + "'"
		call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
		all := map[string]*enrollv1.InfrastructureDevice{}
		for _, d := range y.east.config().GetInfrastructureDevices() {
			all[fmt.Sprintf("%d", d.GetIp()[3])] = d
		}
		return all
	}
	if d := write()["1"]; !d.GetTied() || string(d.GetEngineId()) != engineNo(1) || len(d.GetOwnMacs()) != 2 || fmt.Sprintf("%x", d.GetOwnMacs()[0]) != "00005e000101" {
		t.Errorf("the eye is told %v", d)
	}
	// The other one lists one of them too, so that says nothing.
	y.exec(`UPDATE infrastructure_interfaces SET mac = '00:00:5e:00:01:01' WHERE name = '0/3' AND infrastructure_device_id = (SELECT infrastructure_device_id FROM infrastructure_devices WHERE host(address) = '10.0.0.2')`)
	if d := write()["1"]; len(d.GetOwnMacs()) != 1 || fmt.Sprintf("%x", d.GetOwnMacs()[0]) != "00005e000102" {
		t.Errorf("with another one that lists it, the eye is told %v", d)
	}
	y.exec(`UPDATE eye_heartbeats SET asks_for_own_macs = false`)
	if d := write()["1"]; d.GetTied() || d.GetEngineId() != nil || d.GetOwnMacs() != nil {
		t.Errorf("an older eye is told %v", d)
	}
}

// Two access points have swapped their addresses, and neither ever signs at the other one's: their eye sends nothing there. They're found all
// the same, and each keeps its history.
func TestIntegrationTwoSwapAndNeitherSigns(t *testing.T) {
	t.Parallel()
	for _, engines := range []string{"the same engines", "new engines"} {
		t.Run(engines, func(t *testing.T) {
			t.Parallel()
			y := pinned(t, 3)
			was := y.records()
			y.clock.advance(time.Hour)
			more := 0
			if engines == "new engines" {
				more = 10
			}
			y.exec(`UPDATE infrastructure_state SET answered_at = $1 WHERE infrastructure_device_id = (SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-3')`, y.clock.now())
			y.comes(1, homeOf(2), engineNo(1+more))
			y.comes(2, homeOf(1), engineNo(2+more))
			y.refuses("ap-1", "ap-2")
			y.tend()
			y.read("they're still asked where they were", "ap-1 10.0.0.1", "ap-2 10.0.0.2", "ap-3 10.0.0.3")
			y.tries("and whoever is there is looked at", homeOf(1), homeOf(2))
			y.says(1, homeOf(2), homeOf(2))
			y.says(2, homeOf(1), homeOf(1))
			y.tend()
			y.read("after", "ap-1 10.0.0.2", "ap-2 10.0.0.1", "ap-3 10.0.0.3")
			if now := y.records(); now != was {
				t.Errorf("they aren't the same devices: %s, and they were %s", now, was)
			}
		})
	}
}

// One has died, and another known one gets its address.
func TestIntegrationAKnownOneAtADeadOnesAddress(t *testing.T) {
	t.Parallel()
	y := pinned(t, 2)
	y.clock.advance(time.Hour)
	y.comes(2, homeOf(1), engineNo(12))
	y.refuses("ap-1")
	y.tend()
	y.tries("whoever is there is looked at", homeOf(1))
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error)
		SELECT 'acme', 'east', 'snmp_interfaces', 'device', infrastructure_device_id, $1, $1, $1, false, 'timeout: nobody' FROM infrastructure_devices WHERE name = 'ap-2'`, y.clock.now())
	y.says(2, homeOf(1), homeOf(1))
	y.tend()
	y.read("the dead one is looked for", "ap-1 10.0.0.1 displaced", "ap-2 10.0.0.1")
}

// A stranger has the address of a device. Without anything that says that it's network gear, it gets no login, and when the device is back,
// it's read as before.
func TestIntegrationAStrangerAtADevicesAddress(t *testing.T) {
	t.Parallel()
	y := pinned(t, 2)
	y.clock.advance(time.Hour)
	y.there(9, homeOf(1), false)
	y.answers(homeOf(1), "\x80\x00\x1f\x88\x04laptop")
	y.refuses("ap-1")
	y.tend()
	y.tries("a laptop")
	y.read("it's still asked", "ap-1 10.0.0.1", "ap-2 10.0.0.2")
	y.clock.advance(time.Hour)
	y.there(1, homeOf(1), true)
	y.answers(homeOf(1), engineNo(1))
	y.exec(`UPDATE collection_coverage SET last_ok = true, last_error = '', last_started_at = $1`, y.clock.now())
	y.exec(`UPDATE infrastructure_state SET answered_at = $1`, y.clock.now())
	y.tend()
	y.tries("it's back")
	if g := y.gear(homeOf(1)); g.GetRecord().GetName() != "ap-1" || g.GetState() != apiv1.GearState_GEAR_STATE_READ {
		t.Errorf("it's %v", g)
	}
}

// A stack has another master, whose engine and MAC address nobody knows. Its own login doesn't go there. But it has a mark of its own, so it's
// looked at, and its history goes on.
func TestIntegrationAStackWithANewMaster(t *testing.T) {
	t.Parallel()
	y := pinned(t, 1)
	was := y.records()
	y.clock.advance(time.Hour)
	y.there(9, homeOf(1), true)
	y.answers(homeOf(1), engineNo(19))
	y.refuses("ap-1")
	y.tend()
	y.tries("it's looked at", homeOf(1))
	y.says(1, homeOf(1), homeOf(1))
	y.tend()
	y.read("it goes on", "ap-1 10.0.0.1")
	if now := y.records(); now != was {
		t.Errorf("it isn't the same device: %s, and it was %s", now, was)
	}
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || string(d[0].GetEngineId()) != engineNo(19) || !d[0].GetTied() {
		t.Errorf("the eye is told %v", d)
	}
}

// A device is looked at anew where it was read, because it isn't clear what's there. That's no reason to send the network's login to whoever has
// the address now: it takes the engine that has signed there last, or one of the device's own MAC addresses.
func TestIntegrationWhoIsAtHome(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		engine int
		mac    bool
		early  bool // what's seen there was before it was unclear, and somebody else has the address now
		blind  bool // no eye sees whose the MAC address is that's there now
		ip     bool // its engine ID is made from its address
		tried  []string
	}{
		"the same, and nobody sees who's there": {engine: 19, mac: true, early: true, blind: true},
		"it was there just before":              {engine: 19, mac: true, early: true},
		"an ID that anybody has at the address": {engine: 1, ip: true},
		"somebody else":                         {engine: 19},
		"the same engine":                       {engine: 1, tried: []string{homeOf(1)}},
		"its own MAC address":                   {engine: 19, mac: true, tried: []string{homeOf(1)}},
		"both, as it should be":                 {engine: 1, mac: true, tried: []string{homeOf(1)}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pinned(t, 1)
			y.clock.advance(3 * time.Hour)
			if test.early {
				y.comes(1, homeOf(1), engineNo(test.engine))
				y.clock.advance(10 * time.Minute)
			}
			y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now())
			if test.mac && !test.early {
				y.comes(1, homeOf(1), engineNo(test.engine))
			} else {
				y.there(9, homeOf(1), false)
			}
			if test.blind {
				y.exec(`DELETE FROM bindings`)
			}
			y.answers(homeOf(1), "\x80\x00\x1f\x88\x04x")
			y.exec(`UPDATE engine_answers SET engine_id = $1`, []byte(engineNo(test.engine)))
			if test.ip {
				y.exec(`UPDATE engine_answers SET engine_id = $1`, []byte(fromAddress))
				y.exec(`UPDATE infrastructure_hardware SET engine_id = $1`, []byte(fromAddress))
			}
			y.tend()
			y.tries(name, test.tried...)
		})
	}
}

// fromAddress is an engine ID that's made from the address 10.0.0.1.
const fromAddress = "\x80\x00\x7e\xd9\x01\x0a\x00\x00\x01"

// told is what the eye is told of a device, in a config that's written now.
func (y *yard) told(name string) *enrollv1.InfrastructureDevice {
	y.t.Helper()
	y.again()
	for _, d := range call(y.t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if set := d.GetSettings(); set.GetName() == name {
			for _, set.Name = range []string{name + "'", name} {
				call(y.t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: set})
			}
			for _, x := range y.east.config().GetInfrastructureDevices() {
				if x.GetInfrastructureDeviceId() == d.GetInfrastructureDeviceId() {
					return x
				}
			}
		}
	}
	y.t.Fatalf("%s isn't there", name)
	return nil
}

// A device whose engine ID is made from its address is only sent its login if one of its own MAC addresses answers. So the eye has to know those
// from the first config on. It never gets to read any otherwise.
func TestIntegrationItsMACAddressesAreKnownInTime(t *testing.T) {
	t.Parallel()
	const own = "[00005e000101]"
	is := func(y *yard, what, want string) {
		y.t.Helper()
		var macs []string
		d := y.told("ap-1")
		for _, m := range d.GetOwnMacs() {
			macs = append(macs, fmt.Sprintf("%x", m))
		}
		if got := fmt.Sprint(macs); got != want || !d.GetTied() {
			y.t.Errorf("%s: its own are %s, want %s, and it's tied: %v", what, got, want, d.GetTied())
		}
	}
	admitted := func(t *testing.T) *yard {
		t.Helper()
		y := newYard(t)
		y.there(1, homeOf(1), true)
		y.answers(homeOf(1), fromAddress)
		y.press(y.list())
		y.says(1, homeOf(1), homeOf(1))
		y.tend()
		return y
	}
	lists := func(y *yard) {
		y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac)
			SELECT d.org_id, d.infrastructure_device_id, '0/' || p.n, p.n, 6, true, p.mac FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id, infrastructure_device_id), unnest(h.port_macs) WITH ORDINALITY p (mac, n)`)
	}
	t.Run("it was just found", func(t *testing.T) {
		t.Parallel()
		is(admitted(t), "it hasn't been read yet", own)
	})
	t.Run("it has moved", func(t *testing.T) {
		t.Parallel()
		y := admitted(t)
		y.clock.advance(time.Hour)
		y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
		y.there(1, homeOf(5), true)
		y.answers(homeOf(5), "\x80\x00\x7e\xd9\x01\x0a\x00\x00\x05")
		y.tend()
		y.says(1, homeOf(5), homeOf(5))
		y.tend()
		y.read("it has moved", "ap-1 10.0.0.5")
		is(y, "at its new address", own)
	})
	t.Run("somebody has approved another one, and takes that back", func(t *testing.T) {
		t.Parallel()
		y := admitted(t)
		id, other := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`), "00:00:5e:00:53:66"
		call(t, y.s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: other})
		is(y, "it's approved", "[00005e000101 00005e005366]")
		call(t, y.s.RemoveInfrastructureMac, &apiv1.RemoveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: other})
		is(y, "it isn't any more", own)
	})
	t.Run("it was read before anybody saw it", func(t *testing.T) {
		t.Parallel()
		y := admitted(t)
		lists(y)
		y.exec(`DELETE FROM bindings`)
		is(y, "nobody has seen it", "[]")
		y.shows(homeOf(1)) // which is the MAC address of another port, and it doesn't list that
		is(y, "somebody else was seen", "[]")
		y.exec(`UPDATE interface_sightings SET mac = '00:00:5e:00:01:01'`)
		is(y, "now it was", own)
	})
	t.Run("it was read before the update", func(t *testing.T) {
		t.Parallel()
		y := admitted(t)
		lists(y)
		y.exec(`DELETE FROM bindings`)
		y.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', '00:00:5e:00:01:01', 'lan', '10.0.0.1', now(), now())`)
		y.exec(`UPDATE infrastructure_snmp SET own_macs = '{}'`)
		is(y, "nothing has been written down yet", own)
		// Other hardware has signed there since, and its list is what's stored.
		y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id, port_macs) SELECT org_id, infrastructure_device_id, now() + interval '1 day', now() + interval '1 day', 'stranger', '{00:00:5e:00:01:01}' FROM infrastructure_devices`)
		is(y, "the list is a stranger's", "[]")
	})
}

// An eye that has never reported is new, so it's told whom a login is for from its first config on.
func TestIntegrationANewEyeIsToldWhomALoginIsFor(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	if d := y.told("ap-1"); !d.GetTied() || string(d.GetEngineId()) != engineNo(1) {
		t.Errorf("before its first report, it's told %v", d)
	}
}

// A stack goes on with a MAC address that it lists, and that no eye has ever seen at its address. Its eye refuses it, so it's looked at: it doesn't
// stay unread while the list says that it's read.
func TestIntegrationAMACAddressThatItOnlyLists(t *testing.T) {
	t.Parallel()
	y := pinned(t, 1)
	y.exec(`UPDATE infrastructure_snmp SET told_tied = true, told_own_macs = '{00:00:5e:00:01:01}'`)
	y.clock.advance(time.Hour)
	y.there(1, homeOf(1), true)
	y.exec(`UPDATE bindings SET mac = '00:00:5e:00:01:02' WHERE closed_at IS NULL`)
	y.answers(homeOf(1), engineNo(11))
	y.refuses("ap-1")
	y.tend()
	y.tries("it's looked at", homeOf(1))
	y.says(1, homeOf(1), homeOf(1))
	y.tend()
	y.read("it goes on", "ap-1 10.0.0.1")
}

// Two have swapped their addresses, and one answers there a round before the other one. An eye sees each at the other one's address.
func TestIntegrationTwoSwapOneAfterTheOther(t *testing.T) {
	t.Parallel()
	y := pinned(t, 2)
	y.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`)
	was := y.records()
	y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-' || substr(name, 4)`)
	y.clock.advance(time.Hour)
	for n, ip := range map[int]string{1: homeOf(2), 2: homeOf(1)} {
		y.comes(n, ip, engineNo(n))
	}
	y.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE closed_at IS NULL`, y.clock.now())
	for n, ip := range map[int]string{1: homeOf(2), 2: homeOf(1)} {
		y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
			VALUES ('acme', $1, 'lan', $2, $3::text::macaddr, $4, 1, $5, $5, $5, '15 minutes', '[]')`, fmt.Sprint("swapped ", n), ip, fmt.Sprintf("00:00:5e:00:%02x:01", n), fmt.Sprintf("dev-%d", n), y.clock.now())
	}
	y.clock.advance(25 * time.Minute)
	y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
	y.refuses("ap-1", "ap-2")
	y.tend()
	y.tries("both are looked at", homeOf(1), homeOf(2))
	y.says(2, homeOf(1), homeOf(1))
	y.tend()
	y.read("only one has answered", "ap-1 10.0.0.1 displaced", "ap-2 10.0.0.1")
	y.clock.advance(time.Minute)
	y.says(1, homeOf(2), homeOf(2))
	y.tend()
	y.read("both have", "ap-1 10.0.0.2", "ap-2 10.0.0.1")
	if now := y.records(); now != was {
		t.Errorf("they aren't the same devices: %s, and they were %s", now, was)
	}
	if q := y.questions(); slices.Contains(q, "unclear") {
		t.Errorf("people were asked %v", q)
	}
}

// An older eye doesn't tie logins to their devices. Its page says so for as long as it is, if it reads any.
func TestIntegrationAnOlderEyeSaysSo(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for name, test := range map[string]struct {
		devices map[string]string
		asks    bool
		says    bool
	}{
		"an older one": {map[string]string{"a": "ap-1"}, false, true}, "a newer one": {map[string]string{"a": "ap-1"}, true, false}, "it reads nothing": {nil, false, false},
	} {
		r := &eyeRow{eye: &apiv1.Eye{}, enrolled: &now, heard: &now, clock: &now, devices: test.devices, reported: &eyev1.Heartbeat{AsksForOwnMacs: test.asks}}
		r.assess(now)
		if got := slices.Contains(r.eye.GetProblems(), "This eye is older than the center: update it, so that logins are tied to their devices."); got != test.says {
			t.Errorf("%s: it says %v", name, r.eye.GetProblems())
		}
	}
}

// Somebody else has the address of a device that's read over SNMPv3. Its page names who, so that somebody can say that it's the device. But not
// if the device is there as well.
func TestIntegrationWhoIsThereInstead(t *testing.T) {
	t.Parallel()
	status := onDevice(snmpSystem, "ap", colError,
		"something else answers at this address now: its SNMP engine ID isn't the one that was expected, so it wasn't sent the login, and the MAC address 00:00:5e:00:53:66 isn't one of the device's. If it was replaced, approve that one on its page, and it's read on with its history")
	d := &apiv1.InfrastructureDevice{InfrastructureDeviceId: "ap", Access: &apiv1.InfrastructureDevice_Access{Version: "v3"}}
	judgeInfrastructure(d, &eyeRow{eye: &apiv1.Eye{State: apiv1.EyeState_EYE_STATE_ONLINE}, reported: &eyev1.Heartbeat{Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK}, Collectors: []*eyev1.CollectorStatus{status}}}, "", false, false)
	const short = "another device answers at its address"
	if !d.GetMacMismatch() || d.GetCurrentMac() != "00:00:5e:00:53:66" || d.GetMessage() != short || !strings.Contains(d.GetCollectors()[0].GetMessage(), "approve") {
		t.Errorf("it's %v", d)
	}
	status.Message = "something else answers at this address now: its SNMP engine ID isn't the one that was expected, so it wasn't sent the login, and two devices have its address, the other one with the MAC address 00:00:5e:00:53:66; give one of them another address"
	d = &apiv1.InfrastructureDevice{InfrastructureDeviceId: "ap", Access: &apiv1.InfrastructureDevice_Access{Version: "v3"}}
	judgeInfrastructure(d, &eyeRow{eye: &apiv1.Eye{State: apiv1.EyeState_EYE_STATE_ONLINE}, reported: &eyev1.Heartbeat{Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK}, Collectors: []*eyev1.CollectorStatus{status}}}, "", false, false)
	if d.GetMacMismatch() || d.GetCurrentMac() != "" || d.GetMessage() != "two devices have its address" {
		t.Errorf("with both there, it's %v", d)
	}
	// It has never signed, so nobody knows which of them it is, or whether it's both.
	judged := func(message string) *apiv1.InfrastructureDevice {
		status.Message = "something else answers at this address now: its SNMP engine ID isn't the one that was expected, so it wasn't sent the login, and " + message
		d := &apiv1.InfrastructureDevice{InfrastructureDeviceId: "ap", Access: &apiv1.InfrastructureDevice_Access{Version: "v3"}}
		judgeInfrastructure(d, &eyeRow{eye: &apiv1.Eye{State: apiv1.EyeState_EYE_STATE_ONLINE}, reported: &eyev1.Heartbeat{Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK}, Collectors: []*eyev1.CollectorStatus{status}}}, "", false, false)
		return d
	}
	if d := judged("two devices have its address (00:00:5e:00:53:01, 00:00:5e:00:53:66)"); !d.GetMacMismatch() || d.GetCurrentMac() != "" || !strings.Contains(d.GetMessage(), "at once (00:00:5e:00:53:01, 00:00:5e:00:53:66)") || d.GetMaybeReplaced() {
		t.Errorf("before it has signed, it's %v", d)
	}
	if d := judged("nobody can see whether it's the same device. If it was replaced, say so on its page, and it's read on with its history"); !d.GetMaybeReplaced() || d.GetMacMismatch() || d.GetMessage() != short {
		t.Errorf("behind a router, it's %v", d)
	}
}

// Somebody ticks a device while nobody knows its MAC address, so that's said of its address. Once it has answered and is looked for, that
// doesn't go for whoever has the address now.
func TestIntegrationATickIsForWhoWasThere(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		ticked, home bool
		tried        []string
	}{
		"a server that nobody has ticked": {},
		"somebody has ticked it since":    {ticked: true, tried: []string{homeOf(1)}},
		"it's still there itself":         {home: true, tried: []string{homeOf(1)}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pinned(t, 1)
			y.exec(`UPDATE gear_choices SET about = host(ip), mac = NULL`)
			y.clock.advance(time.Minute)
			y.answered()
			y.clock.advance(3 * time.Hour)
			if test.home {
				y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now())
				y.comes(1, homeOf(1), engineNo(1))
			} else {
				y.there(9, homeOf(1), false)
				y.answers(homeOf(1), "\x80\x00\x00\x09\x01\x0a\x00\x00\x01") // Cisco's number, so it's in the list
				y.refuses("ap-1")
			}
			if test.ticked {
				y.again()
				y.press(y.list(), homeOf(1))
			}
			y.tend()
			y.tries(name, test.tried...)
			if n := y.one(`SELECT count(*)::text FROM gear_choices WHERE wanted = 'read'`); n != "1" {
				t.Errorf("%s choices are kept", n)
			}
		})
	}
	t.Run("one that's to be left alone stays so", func(t *testing.T) {
		t.Parallel()
		y := pinned(t, 1)
		y.exec(`UPDATE gear_choices SET about = host(ip), mac = NULL, wanted = 'leave'`)
		y.clock.advance(3 * time.Hour)
		y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now())
		y.there(9, homeOf(1), true)
		y.answers(homeOf(1), engineNo(9))
		y.tend()
		y.tries("somebody has said to leave the address alone")
	})
}

// The same for a device that's read at another address by now, whoever has moved it.
func TestIntegrationATickEndsWithAMove(t *testing.T) {
	t.Parallel()
	const stranger = "\x80\x00\x00\x09\x01\x0a\x00\x00\x01" // Cisco's number, so it's in the list
	for name, test := range map[string]struct {
		byHand, since, leave bool
		tried                []string
	}{
		"it was found at another address":            {},
		"somebody has entered the other address":     {byHand: true},
		"somebody has ticked the address since":      {since: true, tried: []string{homeOf(1)}},
		"that, and somebody enters the other one":    {byHand: true, since: true, tried: []string{homeOf(1)}},
		"the address is to be left alone, by itself": {leave: true},
		"the address is to be left alone, by hand":   {byHand: true, leave: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pinned(t, 1)
			y.exec(`UPDATE gear_choices SET about = host(ip), mac = NULL`)
			if test.leave {
				y.exec(`UPDATE gear_choices SET wanted = 'leave'`)
			}
			y.clock.advance(time.Minute)
			y.answered()
			y.clock.advance(3 * time.Hour)
			if test.since {
				y.exec(`UPDATE gear_choices SET chosen_at = $1, engine_id = $2`, y.clock.now(), []byte(stranger)) // it's for who answers there then
				y.clock.advance(time.Minute)
			}
			if test.byHand {
				y.again()
				d := call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
				d.Settings.Address = homeOf(5)
				call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: d.GetInfrastructureDeviceId(), Settings: d.GetSettings()})
			} else {
				y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
				y.there(1, homeOf(5), true)
				y.answers(homeOf(5), engineNo(1))
				y.exec(`DELETE FROM engine_answers WHERE host(ip) = $1`, homeOf(1))
				y.tend()
				y.says(1, homeOf(5), homeOf(5))
				y.tend()
			}
			if at := y.one(`SELECT host(address) FROM infrastructure_devices`); at != homeOf(5) {
				t.Fatalf("it's read at %s", at)
			}
			// Until the next reading, it still lists its old address, and nobody else is looked at there.
			y.exec(`UPDATE infrastructure_addresses SET ip = $1`, homeOf(5))
			y.there(9, homeOf(1), false)
			y.answers(homeOf(1), stranger)
			y.tend()
			y.tries(name, test.tried...)
			if left := y.one(`SELECT count(*)::text FROM gear_choices WHERE wanted = 'leave' AND mac IS NULL`); (left == "1") != test.leave {
				t.Errorf("%s choices to leave it alone are kept", left)
			}
		})
	}
}

// A switch behind a router has another engine, and its eye can't see whether it's the same one. Somebody says that it was replaced, with the
// password. Then it's for whoever answers there, and it's still the same record.
func TestIntegrationASwitchWasReplaced(t *testing.T) {
	t.Parallel()
	y := pinned(t, 1)
	was := y.records()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.exec(`UPDATE infrastructure_snmp SET approved_macs = '{00:00:5e:00:01:02}', own_macs = '{00:00:5e:00:01:01}'`)
	if d := y.told("ap-1"); len(d.GetEngineId()) == 0 || len(d.GetOwnMacs()) != 2 {
		t.Fatalf("before that, the eye is told %v", d)
	}
	version := y.east.config().GetVersion()
	d := call(t, y.s.MarkInfrastructureDeviceReplaced, &apiv1.MarkInfrastructureDeviceReplacedRequest{InfrastructureDeviceId: id}).GetDevice()
	if len(d.GetApprovedMacs()) != 0 || y.records() != was {
		t.Errorf("it's %v", d)
	}
	now := y.east.config()
	if d := now.GetInfrastructureDevices()[0]; now.GetVersion() == version || len(d.GetEngineId()) != 0 || len(d.GetOwnMacs()) != 0 || !d.GetTied() || d.GetCredentials() == nil {
		t.Errorf("after it, the eye is told %v", d)
	}
	// What the old one has said until then doesn't say whom the login is for, and the new one has other ports.
	if s := y.one(`SELECT (s.engine_after >= $1)::text || ' ' || d.by_network::text FROM infrastructure_snmp s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)`, int64(version)); s != "true false" { //nolint:gosec // versions count up from 1
		t.Errorf("only later readings count, and it's by its network: %s", s)
	}
	marked := &apiv1.MarkInfrastructureDeviceReplacedRequest{InfrastructureDeviceId: id}
	if version := now.GetVersion(); call(t, y.s.MarkInfrastructureDeviceReplaced, marked).GetDevice() == nil || y.east.config().GetVersion() != version {
		t.Error("saying it again has the eye told anew")
	}
	y.exec(`UPDATE infrastructure_devices SET displaced_at = now()`)
	refused(t, "while it's looked for", y.s.MarkInfrastructureDeviceReplaced, marked, connect.CodeFailedPrecondition, "something else can be at")
	y.exec(`UPDATE infrastructure_devices SET displaced_at = NULL`)
	y.exec(`UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`)
	refused(t, "over SNMPv2c", y.s.MarkInfrastructureDeviceReplaced, marked, connect.CodeFailedPrecondition, "approve its new MAC address instead")
	call(t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
	refused(t, "out of service", y.s.MarkInfrastructureDeviceReplaced, marked, connect.CodeFailedPrecondition, "is out of service")
}

// Which MAC address is a switch's doesn't go by its login. It gets one of its own for SNMPv3, and a stranger at its address doesn't get that
// either. At another address, it's another matter.
func TestIntegrationApprovedMACsStayWithTheAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v2c(hush+" open", nil)}).GetDevice().GetInfrastructureDeviceId()
	f.exec(`UPDATE infrastructure_snmp SET approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr]`)
	for _, test := range []struct {
		what, address string
		stays         int
	}{{"a login of its own", "10.0.0.1", 1}, {"another address", "10.0.0.2", 0}} {
		d := call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "Core", test.address), Access: v3("reader")}).GetDevice()
		if told := east.config().GetInfrastructureDevices()[0]; len(d.GetApprovedMacs()) != test.stays || len(told.GetOwnMacs()) != test.stays || !told.GetTied() {
			t.Errorf("%s: %v are approved, and the eye is told %v", test.what, d.GetApprovedMacs(), told)
		}
	}
}

// A switch is gone, and its announcement is still remembered. Whoever has its address now hasn't announced anything, so it isn't sent the
// network's login for SNMPv3 either.
func TestIntegrationWhoHasntAnnouncedAnything(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n, mac := range []string{"00:00:5e:00:01:01", "00:00:5e:00:53:66"} { // ap-1 has announced itself, and what's at 10.0.0.2 hasn't
		y.there(n+1, homeOf(n+1), false)
		y.answers(homeOf(n+1), engineNo(n+1))
		y.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
			VALUES ('acme', 'east', 'eno2', 'lldp', $1, '1', $2::text::macaddr, $1, '{bridge}', ARRAY[$3::inet], $4, $4)`, fmt.Sprintf("sw-%d", n+1), mac, homeOf(n+1), y.clock.now())
	}
	y.exec(`UPDATE management_networks SET reads_since = now()`)
	y.tend()
	y.tries("only who has announced itself", homeOf(1))
	y.state("the other one", homeOf(2), apiv1.GearState_GEAR_STATE_WAITS, somethingElse)
}

// Somebody has pressed for whoever has an address, with a community string. A laptop is seen there, and that's the end of it. It stays the end when
// the laptop is long gone, and nothing says any more that it was there.
func TestIntegrationAPressIsOverForGood(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	p.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
	p.press(p.requestFor(""))
	if sent, _ := p.told(); !sent {
		t.Fatal("after the press, it isn't read")
	}
	p.exec(`UPDATE bindings SET mac = $1, last_observed = $2 WHERE ip = $3`, laptopMAC, p.clock.now().Add(time.Minute), oldAt)
	if sent, _ := p.told(); sent {
		t.Error("the laptop gets the community string")
	}
	p.exec(`UPDATE bindings SET mac = NULL WHERE ip = $1`, oldAt)
	if sent, _ := p.told(); sent {
		t.Error("whoever comes after the laptop gets the community string")
	}
}

// A switch that's read over SNMPv2c gets a login for SNMPv3. Until it has answered to that, its eye has both, and the new one is tied to the switch as
// well: to the MAC address that somebody has approved for the community string.
func TestIntegrationTheNewLoginIsTied(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: v2c(hush+" open", nil)}).GetLogin().GetLoginId()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: takes(login)}).GetDevice().GetInfrastructureDeviceId()
	f.answered()
	f.exec(`UPDATE infrastructure_snmp SET approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr]`)
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth1", "priv1")})
	d := east.config().GetInfrastructureDevices()[0]
	if got, _ := east.logins(id); got != "open/ then auth1/priv1" || !d.GetTied() || len(d.GetOwnMacs()) != 1 || fmt.Sprintf("%x", d.GetOwnMacs()[0]) != "00005e005301" {
		t.Errorf("the eye is told %s, tied: %v, for %x", got, d.GetTied(), d.GetOwnMacs())
	}
	// Until then, the string is for nobody without one, and the new login would be for whoever is there.
	refused(t, "the last one, while the string is in use", s.RemoveInfrastructureMac, &apiv1.RemoveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "00:00:5e:00:53:01"}, connect.CodeFailedPrecondition, "at least one approved")
}

// The network's login is paused, because too many have turned it down. A device that has signed with it is looked at all the same, where it was read
// and wherever it turns up. If somebody has entered other passphrases since, it hasn't signed with those, though it's still known which engine it
// has. And as long as nobody has asked in vain for it where it's read, somebody else only shows its MAC address.
func TestIntegrationAPauseSparesKnownGear(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		at                int
		changed, answered bool
		alive             bool // it's still read where it was
		hourly            bool // and that was an hour ago, because nobody has asked it since
		vain              bool // it has been asked in vain since
		tried             bool
	}{
		"it's looked at anew where it was":           {at: 1, tried: true},
		"it has moved":                               {at: 5, tried: true},
		"it still answers where it was":              {at: 5, alive: true},
		"it's read once an hour where it was":        {at: 5, alive: true, hourly: true},
		"it doesn't answer any more where it was":    {at: 5, alive: true, hourly: true, vain: true, tried: true},
		"other passphrases, where it was":            {at: 1, changed: true},
		"other passphrases, and it has moved":        {at: 5, changed: true},
		"it has signed with those, where it was":     {at: 1, changed: true, answered: true, tried: true},
		"it has signed with those, and it has moved": {at: 5, changed: true, answered: true, tried: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pinned(t, 1)
			y.exec(`DELETE FROM gear_choices`)                              // whoever presses for something gets past a pause
			y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1'`) // ingest knows that after the first reading
			read := func() {
				y.clock.advance(time.Minute)
				y.exec(`UPDATE infrastructure_state SET answered_at = $1`, y.clock.now())
			}
			read()
			y.clock.advance(time.Hour)
			y.again()
			if test.changed {
				others := longV3()
				others.GetUser().AuthPassphrase += ", and another one"
				call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: others})
			}
			if test.answered || test.alive {
				read()
			}
			if test.hourly {
				y.clock.advance(57 * time.Minute)
			}
			if test.vain {
				y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error) SELECT org_id, poller_eye_id, 'snmp_system', 'device', infrastructure_device_id, $1, $1, $1, false, 'timeout: no answer' FROM infrastructure_devices`, y.clock.now())
			}
			if test.answered { // and its eye has said with which one, see settleLogins
				y.exec(`UPDATE infrastructure_snmp SET login_change_id = NULL, login_changed_at = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL`)
			}
			y.clock.advance(time.Minute)
			if known := y.one(`SELECT (engine_id IS NOT NULL)::text FROM infrastructure_snmp`); known != "true" {
				t.Errorf("which engine it has is known: %s", known)
			}
			y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) SELECT org_id, management_network_id, login_id, $1, $2, 1, 5 FROM management_network_logins`, y.clock.now(), y.clock.now().Add(24*time.Hour))
			if !test.alive {
				y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = CASE WHEN $2 THEN $1::timestamptz END`, y.clock.now(), test.at != 1)
			}
			y.exec(`DELETE FROM engine_answers`) // of two with one engine ID, one waits
			if test.at != 1 {
				y.there(1, homeOf(test.at), true)
			}
			y.answers(homeOf(test.at), engineNo(1))
			y.tend()
			if test.tried {
				y.tries(name, homeOf(test.at))
			} else {
				y.tries(name)
			}
		})
	}
}
