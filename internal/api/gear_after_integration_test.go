//go:build integration

package api

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// One switch of a stack of four goes on at the stack's address, with another MAC address and another engine, and all others are
// off. It's looked at anew there, because the network says that it's gear: neither its engine nor its MAC address is the stack's. Once everybody else was asked, it goes on with the history. If the stack's MAC address is
// seen somewhere else meanwhile, that's waited for, though not for good.
func TestIntegrationTheLastOneOfAStackKeepsTheHistory(t *testing.T) {
	t.Parallel()
	for name, shown := range map[string]string{"nobody else is there": "", "its MAC address is somewhere else": "10.0.0.2", "its MAC address is where it was": "10.0.0.1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newStack(t)
			y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) SELECT org_id, infrastructure_device_id, '2/1', 1, 6, true, '00:00:5e:00:10:01' FROM infrastructure_devices`)
			y.clock.advance(time.Hour)
			y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now())
			y.there(11, "10.0.0.1", true)
			y.answers("10.0.0.1", engineNo(11))
			y.tend()
			y.tries("it's looked at anew", "10.0.0.1")
			y.says(1, "10.0.0.1", "10.0.0.1")
			y.tend()
			y.clock.advance(3 * time.Hour)
			y.round()
			y.tend()
			y.read("the others can come back", "ap-1 10.0.0.1 displaced")
			y.clock.advance(25 * time.Hour)
			if shown != "" {
				y.shows(shown)
			}
			if shown == "10.0.0.2" {
				y.tend()
				y.read("after a day, somebody has its MAC address", "ap-1 10.0.0.1 displaced")
				y.clock.advance(21 * time.Hour)
				y.shows("10.0.0.2")
			}
			y.tend()
			y.read("it goes on", "ap-1 10.0.0.1")
			if n := y.one(`SELECT count(*)::text FROM infrastructure_devices`); n != "1" {
				t.Errorf("there are %s devices", n)
			}
		})
	}
}

// handsOver has devices that are read by hand with an access, and presses to have all of them handed over.
func (y *yard) handsOver(access *apiv1.SnmpAccess, from, to int) {
	y.t.Helper()
	y.again()
	for n := from; n <= to; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		call(y.t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "by hand "+ip, ip), Access: access})
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	req := &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision()}
	for n := from; n <= to; n++ {
		req.HandOverKeys = append(req.HandOverKeys, y.gear(fmt.Sprintf("10.0.0.%d", n)).GetHandOverKey())
	}
	y.again()
	call(y.t, y.s.ReadGear, req)
}

// What's handed over is tried with the login first that it's read with, if the network has that, and then with the others in
// their order.
func TestIntegrationAHandOverBeginsWithItsOwnLogin(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	own := longV3()
	own.GetUser().Name = "second"
	second := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Second", Access: own}).GetLogin().GetLoginId()
	set := y.settings("10.0.0.0/24")
	set.LoginIds = append(set.LoginIds, second)
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
	y.clock.advance(time.Minute) // a press only counts for the network as it was then
	y.handsOver(&apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: second}}, 3, 3)
	if user := y.tried()["10.0.0.3"].GetCredentials().GetUser().GetName(); user != "second" {
		t.Errorf("it's tried with %q first", user)
	}
	y.ends("10.0.0.3", "refused")
	y.clock.advance(6 * time.Minute)
	y.answers("10.0.0.3", engineNo(3))
	y.tend()
	if user := y.tried()["10.0.0.3"].GetCredentials().GetUser().GetName(); user != "gear" {
		t.Errorf("then it's tried with %q", user)
	}
}

// Five that are to be handed over turn down the network's login. They have others that work, so the login isn't paused for new gear.
func TestIntegrationAHandOverPausesNothing(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.handsOver(v3("reader"), 3, 7)
	y.tries("all at once", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7")
	y.exec(`UPDATE gear_tries SET state = 'refused', ended_at = $1 WHERE state = 'trying'`, y.clock.now())
	y.tend()
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("paused are %v", p)
	}
	if q := y.questions(); slices.Contains(q, "paused") {
		t.Errorf("people were asked %v", q)
	}
}

// Once somebody has pressed to have something handed over, the list doesn't offer that again as long as it goes on by itself. It does
// once every login of the network was turned down, or never answered.
func TestIntegrationAHandOverIsOfferedOnce(t *testing.T) {
	t.Parallel()
	for how, times := range map[string]int{"refused": 1, "silent": maxSilent} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.handsOver(v3("reader"), 3, 3)
			offers := func(what string, want bool) {
				t.Helper()
				if g := y.gear("10.0.0.3"); (g.GetHandOverKey() != "") != want || g.GetWhy() == "" || g.GetHandOverProblem() != "" {
					t.Errorf("%s: the list says %v", what, g)
				}
			}
			for n := range times {
				offers(fmt.Sprintf("try %d goes on", n+1), false)
				y.tries("it's tried", "10.0.0.3")
				y.ends("10.0.0.3", how)
				if n+1 < times {
					offers(fmt.Sprintf("try %d has ended", n+1), false)
				}
				y.clock.advance(25 * time.Hour)
				y.answers("10.0.0.3", engineNo(3))
				y.tend()
			}
			offers("it has ended", true)
		})
	}
}

// Somebody names a network and has its gear handed over at once. Until an eye has asked who answers there, the list says that nobody
// has. Only after that it's the device that doesn't answer.
func TestIntegrationAHandOverWaitsForTheFirstQuestion(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.handsOver(v3("reader"), 3, 3)
	y.exec(`UPDATE gear_tries SET state = 'dropped', ended_at = $1`, y.clock.now())
	y.exec(`DELETE FROM engine_answers`)
	if g := y.gear("10.0.0.3"); g.GetHandOverKey() != "" || !strings.Contains(g.GetWhy(), "nobody has asked it yet") || !strings.Contains(g.GetWhy(), "still read with its own") || !strings.Contains(g.GetHelp(), "within minutes") {
		t.Errorf("before the first question: %q, %q", g.GetWhy(), g.GetHelp())
	}
	y.round()
	if g := y.gear("10.0.0.3"); g.GetHandOverKey() == "" || !strings.Contains(g.GetWhy(), "no eye of the network has got an answer") || !strings.Contains(g.GetHelp(), "turn on SNMPv3") {
		t.Errorf("after it: %q, %q", g.GetWhy(), g.GetHelp())
	}
	y.answers("10.0.0.3", engineNo(3))
	call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.3", AddressSpaceId: "lan"})
	if g := y.gear("10.0.0.3"); g.GetHandOverKey() == "" || !strings.Contains(g.GetWhy(), "excluded") {
		t.Errorf("once it's excluded: %v", g)
	}
}

// Somebody leaves an access point out while somebody else still has the list from before, and it's ticked there. That one has to
// look again.
func TestIntegrationWhatWasSaidMeanwhileIsntUndone(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	before := y.list()
	now := y.press(before, "10.0.0.1").GetNow()
	y.again()
	refused(t, "a press on the list from before", y.s.ReadGear, y.pressing(before), connect.CodeAborted, "look at the list again")
	y.state("somebody has left it out", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "isn't to be read")
	if len(now.GetGear()) != 1 || now.GetNetworkRevision() != y.list().GetNetworkRevision() {
		t.Errorf("the answer to a press has the revision %q, and the list %q", now.GetNetworkRevision(), y.list().GetNetworkRevision())
	}
}

// The list says why something can't be handed over in a network that only has a login for SNMPv2c, and why something is in it that
// shows the MAC address of a known switch, before anybody has pressed.
func TestIntegrationTheListSaysWhy(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`UPDATE management_networks SET reads_since = NULL`)
	y.clock.advance(time.Hour)
	y.answered()
	y.shows("10.0.0.9")
	y.answers("10.0.0.9", engineNo(9))
	y.state("a known MAC address", "10.0.0.9", apiv1.GearState_GEAR_STATE_WAITS, "a MAC address of ap-1")

	y.exec(`UPDATE infrastructure_devices SET by_network = false`)
	if g := y.gear("10.0.0.1"); g.GetHandOverKey() == "" || g.GetHandOverProblem() != "" {
		t.Errorf("with a login for SNMPv3: %v", g)
	}
	y.exec(`UPDATE snmp_logins SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`)
	if g := y.gear("10.0.0.1"); g.GetHandOverKey() != "" || !strings.Contains(g.GetHandOverProblem(), "for SNMPv3") {
		t.Errorf("without one: %v", g)
	}
}

// With the switch off, ingest still notices that something else is at the address of a device, and refuses what's read there. The
// settings say so while an eye reads it, and saving them again is enough.
func TestIntegrationSwitchedOffAndDisplaced(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.srv.cfg.ReadsGear, y.srv.cfg.Configs.ReadsGear = false, false
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	save := func(name, address string) *apiv1.UpdateInfrastructureDeviceRequest {
		return &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", name, address)}
	}
	is := func(what, want string) {
		t.Helper()
		if s := y.one(`SELECT name || ' ' || host(address) || ' ' || (displaced_at IS NOT NULL) || ' ' || by_network FROM infrastructure_devices`); s != want {
			t.Errorf("%s: it's %q, want %q", what, s, want)
		}
	}
	if m := call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0].GetMessage(); !strings.Contains(m, "Other hardware answers") {
		t.Errorf("with other hardware there, the settings say %q", m)
	}
	y.again()
	refused(t, "to have the other one read as this one", y.s.UpdateInfrastructureDevice, save("ap-1", "10.0.0.1"), connect.CodeFailedPrecondition, "would get into the history")
	port := save("ap-1", "10.0.0.1")
	port.Settings.Port = 1161
	refused(t, "the same on another port", y.s.UpdateInfrastructureDevice, port, connect.CodeFailedPrecondition, "would get into the history")
	is("refused", "ap-1 10.0.0.1 true true")

	// It isn't clear what's there. Another name doesn't say that it's still the same one.
	y.exec(`UPDATE infrastructure_devices SET other_at = NULL`)
	d := call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
	if d.GetDisplacedAt() == nil || d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR || !strings.Contains(d.GetMessage(), "save its settings as they are") {
		t.Errorf("the settings say %v", d)
	}
	y.clock.advance(time.Hour)
	call(t, y.s.UpdateInfrastructureDevice, save("closet", "10.0.0.1"))
	is("another name", "closet 10.0.0.1 true true")
	named := save("cupboard", "10.0.0.1")
	named.Access = takes(y.login)
	_, err := y.s.UpdateInfrastructureDevice(t.Context(), connect.NewRequest(named))
	if _, why := asked(err); !strings.Contains(why, sayingItsTheSame) {
		t.Errorf("whoever chooses the login that it has already is asked who they are for %q: %v", why, err)
	}
	is("another name with the login that it has, without the password", "closet 10.0.0.1 true true")
	_, err = y.s.UpdateInfrastructureDevice(t.Context(), connect.NewRequest(save("closet", "10.0.0.1")))
	if _, why := asked(err); !strings.Contains(why, sayingItsTheSame) {
		t.Errorf("whoever says that it's still the same is asked who they are for %q: %v", why, err)
	}
	y.again()
	call(t, y.s.UpdateInfrastructureDevice, save("closet", "10.0.0.1"))
	is("the settings as they are", "closet 10.0.0.1 false false")
}

// Something else has got the address of a device while that was looked for. Whoever chooses an eye for it is told that in words.
func TestIntegrationItsAddressIsTaken(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.tend()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.srv.cfg.ReadsGear, y.srv.cfg.Configs.ReadsGear = false, false
	y.again()
	call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "another one", "10.0.0.1"), Access: v3("reader")})
	refused(t, "an eye for it", y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "ap-1", "10.0.0.1")}, connect.CodeAlreadyExists, "already a device at 10.0.0.1")
}

// Something has signed at an address, and it isn't settled what that is. Silence doesn't end that, and neither does a try that we
// have ended ourselves. Somebody who says to leave the device alone does, also at another of its addresses.
func TestIntegrationWhatEndsAMark(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	ip, other := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	unclear := gearTry{state: "unclear", signed: true, looksLike: &apiv1.Named{}, made: at, mac: "00:00:5e:00:01:01", engine: []byte(engineNo(1))}
	leaves := func(about string) map[string]gearChoice {
		return map[string]gearChoice{about: {about: about, wanted: "leave", ip: other, at: at.Add(time.Hour)}}
	}
	for what, test := range map[string]struct {
		since   string
		signed  bool
		choices map[string]gearChoice
		mac     string // who has the address now
		engine  string // what answers there, if that's another one
		open    bool
	}{
		"somebody else has the address now":        {since: "silent", mac: "00:00:5e:00:09:01"},
		"another engine, and nobody sees who":      {since: "silent", engine: engineNo(7)},
		"another engine of the same one":           {since: "silent", mac: "00:00:5e:00:01:01", engine: engineNo(7), open: true},
		"it's still there":                         {since: "silent", mac: "00:00:5e:00:01:01", open: true},
		"nobody has answered since":                {since: "silent", open: true},
		"we have ended one since":                  {since: "dropped", open: true},
		"somebody has turned the login down since": {since: "refused"},
		"another engine has answered since":        {since: "other"},
		"it's something else":                      {since: "done", signed: true},
		"left alone at another address":            {since: "silent", choices: leaves("00:00:5e:00:01:01")},
		"another device is left alone at that one": {since: "silent", choices: leaves("00:00:5e:00:02:01"), open: true},
	} {
		n := &gearNetwork{trusted: at.Add(2 * time.Hour), choices: test.choices, tries: map[netip.Addr][]gearTry{ip: {{state: test.since, signed: test.signed, made: at.Add(time.Minute)}, unclear}}}
		if is := n.isOpen(ip, test.mac, []engineAnswer{{engine: []byte(or(test.engine, engineNo(1)))}}); is != test.open {
			t.Errorf("%s: the address is marked: %t", what, is)
		}
	}
}

// Eyes only ask new addresses at once while gear is read. Otherwise, the list doesn't promise it.
func TestIntegrationTheListPromisesNothing(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	for _, on := range []bool{true, false} {
		y.srv.cfg.ReadsGear = on
		if help := y.gear("10.0.0.1").GetHelp(); !strings.Contains(help, "once a day") || strings.Contains(help, "within minutes") != on {
			t.Errorf("reading gear is on: %t, and the list says %q", on, help)
		}
	}
}

// The database was restored from an older one, and an eye has a newer config than any in there. What it has read by that one before
// a device got another address doesn't count for the new one.
func TestIntegrationARestoredDatabaseAndANewerConfig(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state) VALUES ('acme', 'east', now(), now(), 900, 'ok')
		ON CONFLICT (org_id, eye_id) DO UPDATE SET applied_config_version = EXCLUDED.applied_config_version`)
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.again()
	call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "ap-1", "10.0.0.8")})
	if s := y.one(`SELECT moved_after::text FROM infrastructure_devices`); s != "900" {
		t.Errorf("readings count after version %s", s)
	}
	if v := y.east.config().GetVersion(); v != 901 {
		t.Errorf("the next config is %d", v)
	}
	if s := y.one(`SELECT engine_after::text FROM infrastructure_snmp`); s != "900" {
		t.Errorf("which engine it has counts after version %s", s)
	}
}

// The same for a device that has moved by itself.
func TestIntegrationARestoredDatabaseAndAMove(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.clock.advance(time.Hour)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.exec(`DELETE FROM engine_answers`) // of two with one engine ID, one waits
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.tries("where it is now", "10.0.0.9")
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state) VALUES ('acme', 'east', now(), now(), 900, 'ok')
		ON CONFLICT (org_id, eye_id) DO UPDATE SET applied_config_version = EXCLUDED.applied_config_version`)
	y.tend()
	y.read("it has moved", "ap-1 10.0.0.9")
	if s := y.one(`SELECT engine_after::text FROM infrastructure_snmp`); s != "900" {
		t.Errorf("which engine it has counts after version %s", s)
	}
}

// movesDuringAChange is a device that has got the address 10.0.0.9 while its login is being changed.
func movesDuringAChange(t *testing.T) *yard {
	t.Helper()
	y := newYard(t)
	y.first()
	y.changesLogin()
	y.clock.advance(time.Hour)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.exec(`DELETE FROM engine_answers`)
	y.there(1, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	return y
}

// A device gets another address while its login is being changed, and may only get the new one days later. It's looked for there once
// an hour until then, however often it has refused it or said nothing, and nobody has to press for that.
func TestIntegrationAMoveDuringAChange(t *testing.T) {
	t.Parallel()
	y := movesDuringAChange(t)
	for n, how := range []string{"refused", "silent", "silent", "silent", "silent", "refused"} {
		y.tend()
		y.tries(fmt.Sprintf("hour %d", n), "10.0.0.9")
		y.ends("10.0.0.9", how)
		y.tend()
		y.state("after "+how, "10.0.0.9", apiv1.GearState_GEAR_STATE_WAITS, "login is being changed")
		if at := y.gear("10.0.0.9").GetNextTryAt(); at == nil || at.AsTime().Sub(y.clock.now()) != time.Hour {
			t.Errorf("the next one is at %v", at)
		}
		y.clock.advance(59 * time.Minute)
		y.tend()
		y.tries("before the hour is over")
		y.clock.advance(time.Minute)
	}
	// Somebody who presses needn't wait.
	y.tend()
	y.ends("10.0.0.9", "refused")
	y.tend()
	y.clock.advance(time.Minute)
	y.again()
	y.press(y.list())
	y.tend()
	y.tries("right after a press", "10.0.0.9")
	y.tend()
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("once it has the new one", "ap-1 10.0.0.9")
	if s := y.one(`SELECT count(login_change_id)::text FROM infrastructure_snmp`); s != "0" {
		t.Error("it has answered to the new one, and its login is still being changed")
	}
}

// The clock is two days ahead while a device refuses the new login, or says nothing to it. Once it's set back, nobody knows when that was, so
// it doesn't hold up the next try. From then on, there's an hour in between again.
func TestIntegrationAWrongClockDuringAChange(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"refused", "silent"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			y := movesDuringAChange(t)
			y.clock.advance(48 * time.Hour)
			y.answers("10.0.0.9", engineNo(1))
			y.tend()
			y.tries("by the wrong time", "10.0.0.9")
			y.ends("10.0.0.9", how)
			y.tend()
			y.clock.advance(-48 * time.Hour)
			y.answers("10.0.0.9", engineNo(1))
			y.tend()
			y.tries("it's set back", "10.0.0.9")
			y.ends("10.0.0.9", how)
			y.clock.advance(59 * time.Minute)
			y.tend()
			y.tries("before the hour is over")
			y.clock.advance(time.Minute)
			y.tend()
			y.tries("an hour later", "10.0.0.9")
		})
	}
}

// The clock is set back by a quarter of an hour, a few minutes after a device has refused the new login. That try goes on being the newest one for a
// while, and it's over. The one that's running by then is still the only one.
func TestIntegrationAClockThatsSetBackDuringAChange(t *testing.T) {
	t.Parallel()
	y := movesDuringAChange(t)
	y.clock.advance(15 * time.Minute)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.tries("before it's set back", "10.0.0.9")
	y.clock.advance(4 * time.Minute)
	y.ends("10.0.0.9", "refused")
	y.clock.advance(-15 * time.Minute)
	y.answers("10.0.0.9", engineNo(1))
	for n := range 20 {
		y.tend()
		if s := y.one(`SELECT string_agg(state, ' ' ORDER BY state) FROM gear_tries WHERE host(ip) = '10.0.0.9'`); s != "refused trying" {
			t.Fatalf("%v after that, the tries are %q", time.Duration(n)*30*time.Second, s)
		}
		y.clock.advance(30 * time.Second)
	}
}

// Somebody presses for another address of a device that still answers where it's read, and whose login is being changed. That's one try there, and
// not one in each hour for as long as the change lasts.
func TestIntegrationOnePressIsOneTryDuringAChange(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.changesLogin()
	hour := func() {
		t.Helper()
		y.clock.advance(time.Hour)
		y.answered()
		y.shows("10.0.0.9")
		y.answers("10.0.0.9", engineNo(9))
		y.tend()
	}
	press := func(what string) {
		t.Helper()
		y.again()
		if list := y.list(); y.gear("10.0.0.9").GetTicked() {
			y.press(list)
		} else {
			y.press(list, "10.0.0.9")
		}
		y.tend()
		y.tries(what, "10.0.0.9")
		y.ends("10.0.0.9", "refused")
		y.tend()
	}
	hour()
	y.tries("nobody has pressed")
	press("somebody has pressed")
	for range 3 {
		hour()
		y.tries("hours later")
	}
	press("somebody has pressed again")
}

// Nobody can tell whether an access point has moved, and then its login is changed. It's asked with the new one, takes it, and that doesn't tell
// either. So it isn't asked again just because the change goes on, but once something else has made it clear, and then as soon as without one.
func TestIntegrationUnclearGearDuringAChange(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.again()
	y.changesLogin()
	y.asksAgain("its login is being changed")
	y.says(1, "10.0.0.2", "10.0.0.2")
	y.tend()
	for n := range 4 {
		if s := y.one(`SELECT string_agg(state, ' ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`); s != "dropped unclear" {
			t.Fatalf("after %d hours, the tries are %q", n, s)
		}
		y.clock.advance(changingAgain)
		y.answers("10.0.0.2", engineNo(1))
		y.turnedDown()
		y.tend()
	}
	y.tries("nobody can tell")
	y.settled()
	y.there(9, "10.0.0.1", false)
	y.clock.advance(30 * time.Minute)
	y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
	y.answers("10.0.0.2", engineNo(1))
	y.turnedDown()
	y.asksAgain("the printer has its old address")
	y.says(1, "10.0.0.2", "10.0.0.2")
	y.tend()
	y.read("it has moved", "ap-1 10.0.0.2")
	if s := y.one(`SELECT count(login_change_id)::text FROM infrastructure_snmp`); s != "0" {
		t.Error("it has answered to the new one, and its login is still being changed")
	}
}

// As long as a device answers where it's read, its change ends by itself. Nothing else that looks like it gets the new login before that.
func TestIntegrationNoFirstLookAtWhatIsBeingChanged(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.changesLogin()
	y.clock.advance(time.Hour)
	y.answered()
	y.shows("10.0.0.9")
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	y.tries("while its login is being changed")
	y.state("while its login is being changed", "10.0.0.9", apiv1.GearState_GEAR_STATE_WAITS, "It's looked at after that")
	y.exec(`UPDATE infrastructure_snmp SET login_change_id = NULL, old_credentials = NULL`)
	y.tend()
	y.tries("after that", "10.0.0.9")
}

// Five devices get other addresses while their login is being changed, and refuse the new one there. They're known by their MAC addresses,
// because their engine IDs are others too. That says nothing about the login, so it isn't paused for others.
func TestIntegrationManyMovesDuringAChange(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n := 1; n <= refusedByMany; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.press(y.list())
	for n := 1; n <= refusedByMany; n++ {
		y.says(n, fmt.Sprintf("10.0.0.%d", n))
	}
	y.tend()
	y.changesLogin()
	y.clock.advance(time.Hour)
	y.exec(`UPDATE infrastructure_devices d SET device_id = b.device_id, displaced_at = $1, other_at = $1 FROM bindings b WHERE b.ip = d.address AND b.closed_at IS NULL`, y.clock.now())
	y.exec(`DELETE FROM engine_answers`)
	for n := 1; n <= refusedByMany; n++ {
		ip := fmt.Sprintf("10.0.0.%d", 20+n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(100+n))
	}
	y.tend()
	if n := len(y.tried()); n != refusedByMany {
		t.Fatalf("%d are looked at, so this shows nothing", n)
	}
	for n := 1; n <= refusedByMany; n++ {
		y.ends(fmt.Sprintf("10.0.0.%d", 20+n), "refused")
	}
	y.tend()
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("paused are %v", p)
	}
}

// A device was looked for, and somebody had pressed to have it handed over, when it was taken out of service. Whoever brings it back
// says where it's read, so all of that is over.
func TestIntegrationBroughtBackIsByHand(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.again()
	call(t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
	y.exec(`UPDATE infrastructure_devices SET by_network = true, displaced_at = $1, other_at = $1, hand_over_at = $1`, y.clock.now())
	call(t, y.s.BringInfrastructureDeviceBack, &apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: id, PollerEyeId: "east"})
	if s := y.one(`SELECT concat_ws(' ', poller_eye_id, by_network, displaced_at IS NULL, other_at IS NULL, hand_over_at IS NULL) FROM infrastructure_devices`); s != "east f t t t" {
		t.Errorf("its eye, whether its network looks after it, and whether the rest is over: %s", s)
	}
}

// A stack of three has split. The smallest part is at its address, and with that it's a device of its own there. The other two are
// somewhere else. That's only known to be a move once something else is at the old address, and then they go on with the history.
func TestIntegrationTheLargerPartIsntHeldUp(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.stackOf(1, 2, 3)
	y.clock.advance(time.Hour)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now())
	y.there(11, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(11))
	y.there(12, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(12))
	y.tend()
	y.tries("both are looked at", "10.0.0.1", "10.0.0.2")
	y.says(3, "10.0.0.1", "10.0.0.1")
	y.says(12, "10.0.0.2", "10.0.0.2")
	serials, ports := unitsOf(1, 2)
	y.exec(`UPDATE gear_tries SET serial_numbers = $1::text::text[], port_macs = $2::text::macaddr[] WHERE ip = '10.0.0.2'`, serials, ports)
	y.tend()
	y.clock.advance(3 * time.Hour)
	y.round()
	y.clock.advance(25 * time.Hour)
	for range 3 {
		y.tend()
		y.clock.advance(time.Minute)
	}
	y.read("two of three have the history", "ap-1 10.0.0.2", "ap-3 10.0.0.1")
}

// Somebody has taken the part of a stack out of service that answers at its address, and then the stack goes on there. Its eye is
// told, and reads it.
func TestIntegrationAPartOutOfServiceGoesOn(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.again()
	call(t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: y.one(`SELECT split_into FROM infrastructure_devices WHERE split_into IS NOT NULL`)})
	if n := len(y.east.config().GetInfrastructureDevices()); n != 0 {
		t.Fatalf("the eye still reads %d", n)
	}
	y.clock.advance(3 * time.Hour)
	y.round()
	y.clock.advance(25 * time.Hour)
	y.tend()
	y.read("the stack goes on", "ap-1 10.0.0.1", "ap-1 (part) 10.0.0.1 by nobody")
	if n := len(y.east.config().GetInfrastructureDevices()); n != 1 {
		t.Errorf("the eye reads %d", n)
	}
}

// Nobody could tell what something is, and that becomes clear after more than a week. Nothing else says that it's gear, and it's
// tried again all the same.
func TestIntegrationWhatBecomesClearLate(t *testing.T) {
	t.Parallel()
	for name, shows := range map[string]bool{"it has a MAC address of its own": false, "it shows one of the device that it looked like": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{A,B}', port_macs = '{00:00:5e:00:10:01}'`)
			y.clock.advance(3 * time.Hour)
			y.failed()
			if shows {
				y.shows("10.0.0.9")
			} else {
				y.there(9, "10.0.0.9", true)
			}
			y.answers("10.0.0.9", engineNo(9))
			y.tend()
			y.says(9, "10.0.0.9", "10.0.0.9")
			y.exec(`UPDATE gear_tries SET serial_numbers = '{B}' WHERE ip = '10.0.0.9' AND state = 'trying'`)
			y.tend()
			y.state("only half of it", "10.0.0.9", apiv1.GearState_GEAR_STATE_UNCLEAR, "ap-1")
			y.exec(`DELETE FROM device_types`)
			y.clock.advance(9 * 24 * time.Hour)
			y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{A}'`)
			y.answered() // it's still where it was
			if shows {
				y.shows("10.0.0.9")
			}
			y.answers("10.0.0.9", engineNo(9))
			y.tend()
			y.tries("it's clear now, and five minutes have to be over, as after any try")
			y.clock.advance(betweenTries)
			y.tend()
			y.tries("it's clear now", "10.0.0.9")
		})
	}
}

// The last switch of a stack waits at the stack's address until everybody else was asked. Meanwhile, somebody claims that address, so
// its try is ended, and begins anew once that's over. Its day doesn't: it's the same switch, and nobody else has answered.
func TestIntegrationAContestStartsNoNewDay(t *testing.T) {
	t.Parallel()
	for name, other := range map[string]bool{"nobody else has answered": false, "another one has": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newStack(t)
			y.clock.advance(time.Hour)
			y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now())
			y.there(11, "10.0.0.1", true)
			y.answers("10.0.0.1", engineNo(11))
			y.tend()
			answers := func(n int) {
				t.Helper()
				y.tries("it's looked at", "10.0.0.1")
				y.says(n, "10.0.0.1", "10.0.0.1")
				y.tend()
			}
			claimed := func() {
				t.Helper()
				y.exec(`UPDATE bindings SET contested = true WHERE closed_at IS NULL AND ip = '10.0.0.1'`)
				y.tend()
				y.tries("two have the address")
				y.exec(`UPDATE bindings SET contested = false`)
				y.clock.advance(10 * time.Minute)
				y.answers("10.0.0.1", engineNo(11))
				y.tend()
			}
			answers(1)
			y.clock.advance(20 * time.Hour)
			claimed()
			if other {
				answers(2)
				claimed()
			}
			answers(1)
			y.round()
			y.clock.advance(5 * time.Hour)
			y.tend()
			want := "ap-1 10.0.0.1"
			if other {
				want += " displaced"
			}
			y.read("a day after its first answer", want)
		})
	}
}

// Versions of configs count up for each eye. What's handed over from one eye to another goes by the new one's.
func TestIntegrationAHandOverToAnotherEye(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	y.handsOver(v3("reader"), 3, 3)
	y.exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state) VALUES ('acme', 'west', now(), now(), 900, 'ok')`)
	y.exec(`UPDATE infrastructure_devices SET poller_eye_id = 'west'`)
	y.says(3, "10.0.0.3")
	y.tend()
	if s := y.one(`SELECT d.poller_eye_id || ' ' || d.by_network || ' ' || (s.engine_after < 900) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)`); s != "east true true" {
		t.Errorf("who reads it, whether its network looks after it, and whether that eye's readings count: %s", s)
	}
}
