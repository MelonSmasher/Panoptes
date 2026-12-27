//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
)

// kindOfGear is one way in which gear can be read, and how it comes back.
type kindOfGear struct {
	name, ip string
	v2c      bool
	// network says that its management network finds it again. Otherwise its last eye asks at its old address once a day.
	network, byNetwork bool
	stack, merged      bool
	id                 string
}

// Whatever Panoptes takes out of service itself comes back by itself when it answers again, as the device that it was. Each kind goes
// out by the real decision, and nothing here says beforehand which way back it has.
func TestIntegrationEveryKindComesBack(t *testing.T) {
	t.Parallel()
	kinds := []*kindOfGear{
		{name: "by hand", ip: "192.0.2.100"},
		{name: "by hand, SNMPv2c", ip: "192.0.2.101", v2c: true},
		{name: "a stack by hand", ip: "192.0.2.102", stack: true},
		{name: "made one with another record", ip: "192.0.2.103", merged: true},
		{name: "the login is entered again", ip: "192.0.2.104"},
		{name: "answers the first question of SNMPv3", ip: "192.0.2.105", v2c: true},
		{name: "found by its network", ip: "192.0.2.17", byNetwork: true, network: true},
		{name: "found by its network, whose login is entered again", ip: "192.0.2.81", byNetwork: true},
		{name: "a stack found by its network", ip: "192.0.2.18", byNetwork: true, network: true, stack: true},
		{name: "its network has stopped reading by itself", ip: "192.0.2.33", byNetwork: true},
		{name: "chosen one by one, SNMPv2c", ip: "192.0.2.49", v2c: true, byNetwork: true},
		{name: "found by its network, SNMPv2c", ip: "192.0.2.65", v2c: true, byNetwork: true, network: true},
		{name: "a stack, SNMPv2c", ip: "192.0.2.66", v2c: true, byNetwork: true, network: true, stack: true},
		{name: "chosen, and its network sends by itself now", ip: "192.0.2.67", v2c: true, byNetwork: true, network: true, merged: true},
	}
	f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
	f.srv.cfg.FirstLooks = 20
	logins := map[bool]string{}
	mac := func(k *kindOfGear) string { return "00:00:5e:00:40:" + fmt.Sprintf("%02x", slices.Index(kinds, k)) }
	f, east, old, spare, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
		s := f.as("acme-admin").infrastructure()
		login := func(name string, a *apiv1.SnmpAccess) string {
			return call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: name, Access: a}).GetLogin().GetLoginId()
		}
		logins[false], logins[true] = login("Signs", longV3()), login("String", v2c(hush, nil))
		again := login("Again", longV3())
		is := func(id, name string) string {
			if name == "Again" {
				return again
			}
			return id
		}
		for i, n := range []struct {
			cidr, reads, sends string
			v2c                bool
			login              string
		}{{"192.0.2.16/28", "now()", "NULL", false, ""}, {"192.0.2.32/28", "NULL", "NULL", false, ""}, {"192.0.2.48/28", "NULL", "NULL", true, ""}, {"192.0.2.64/28", "NULL", "now()", true, ""}, {"192.0.2.80/28", "now()", "NULL", false, "Again"}} {
			id := fmt.Sprintf("network-%d", i)
			f.exec(`INSERT INTO management_networks(org_id,management_network_id,site_id,address_space_id,cidr,asks,reads_since,v2c_sent_by_itself_since) VALUES('acme',$1,'hq','lan',$2::text::cidr,true,`+n.reads+`,`+n.sends+`)`, id, n.cidr)
			f.exec(`INSERT INTO management_network_eyes(org_id,management_network_id,eye_id) VALUES('acme',$1,'east')`, id)
			f.exec(`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) VALUES('acme',$1,$2,0)`, id, is(logins[n.v2c], n.login))
		}
		for _, k := range kinds {
			access := takes(logins[k.v2c])
			if strings.Contains(k.name, "login is entered again") {
				access = takes(again)
			}
			k.id = add(k.name, k.ip, access)
			f.exec(`UPDATE infrastructure_devices SET by_network=$2 WHERE infrastructure_device_id=$1`, k.id, k.byNetwork)
			if k.v2c {
				f.exec(`UPDATE infrastructure_snmp SET approved_macs=ARRAY[$2::text::macaddr],withheld='',withheld_since=NULL WHERE infrastructure_device_id=$1`, k.id, mac(k))
				f.exec(`UPDATE infrastructure_hardware SET port_macs=ARRAY[$2::text::macaddr] WHERE infrastructure_device_id=$1`, k.id, mac(k))
			}
			if k.stack {
				f.exec(`UPDATE infrastructure_hardware SET serial_numbers=serial_numbers || ARRAY[$2::text,$3::text] WHERE infrastructure_device_id=$1`, k.id, k.ip+" second", k.ip+" third")
			}
			if k.merged {
				f.exec(`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id,out_of_service_at,same_as) VALUES('acme',$1||'-part',$1||' before','192.0.2.200','hq','lan',now()-interval '30 days',$1)`, k.id)
				f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs) SELECT org_id,infrastructure_device_id||'-part',first_at-interval '90 days',first_at-interval '40 days',serial_numbers,port_macs FROM infrastructure_hardware WHERE infrastructure_device_id=$1`, k.id)
			}
		}
	})
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	names := func(what, where string) []string {
		t.Helper()
		var list []string
		if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(array_agg(d.name ORDER BY d.name),'{}') FROM infrastructure_devices d WHERE d.org_id='acme' AND d.same_as IS NULL AND `+where).Scan(&list); err != nil {
			t.Fatal(what, err)
		}
		return list
	}
	want := func(what, where string, is func(*kindOfGear) bool, more ...string) {
		t.Helper()
		for _, k := range kinds {
			if is(k) {
				more = append(more, k.name)
			}
		}
		slices.Sort(more)
		got := names(what, where)
		slices.Sort(got)
		if !slices.Equal(got, more) {
			t.Errorf("%s: got %q, want %q", what, got, more)
		}
	}
	all := func(*kindOfGear) bool { return true }
	if err := f.srv.retireGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	want("everything silent goes out", `d.retired_after IS NOT NULL`, all, "Old switch", "Spare")
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=out_of_service_at-interval '2 days' WHERE retired_after IS NOT NULL`)
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '2 days'`) // that was in case a last reading was on its way

	// Meanwhile, somebody enters one login again. Those that were off then only know the one before.
	admin := f.as("acme-admin").infrastructure()
	for _, l := range call(t, admin.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins() {
		if l.GetName() == "Again" {
			call(t, admin.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: l.GetLoginId(), Name: "Again", Access: takesAnother()})
		}
	}

	// Everything is switched on again. What answers over SNMPv3 answers its first question, and the MAC addresses of the others are seen.
	now := f.clock.now()
	for _, k := range kinds {
		if !k.v2c || k.name == "answers the first question of SNMPv3" {
			f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at)
				SELECT 'acme','lan',$2::text::inet,'east',coalesce((SELECT engine_id FROM infrastructure_hardware WHERE infrastructure_device_id=$1),'\x8000'),4,$3::timestamptz-interval '1 hour',$3,$3`, k.id, k.ip, now)
		}
		if k.v2c {
			seen := "seen-" + strings.ReplaceAll(k.ip, ".", "-")
			f.device("acme", seen, "active")
			f.bind("acme", seen, "lan", k.ip, noon.Add(-time.Hour), "", time.Time{})
			f.exec(`UPDATE bindings SET mac=$2::text::macaddr,last_observed=$3,last_bound=$3 WHERE device_id=$1`, seen, mac(k), now)
			f.exec(`INSERT INTO device_types(org_id,device_id,type,network_type,confidence,rule,reasons,rules_version,decided_at) VALUES('acme',$1,'','',0.5,'r','[]',1,$2)`, seen, now)
		}
	}
	// A person sees the old record where a press would make a second one.
	for id, ip := range map[string]string{"network-2": "192.0.2.49", "network-3": "192.0.2.65"} {
		for _, g := range call(t, admin.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: id}).GetGear() {
			if slices.Contains(g.GetIpAddresses(), ip) && (g.GetState() != apiv1.GearState_GEAR_STATE_OUT_OF_SERVICE || g.GetV2C().GetMac() != "") {
				t.Errorf("%s is %v, and a press is offered for %q", ip, g.GetState(), g.GetV2C().GetMac())
			}
		}
	}

	before := east.config().GetVersion()
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	daily := `EXISTS (SELECT FROM gear_daily g WHERE g.infrastructure_device_id=d.infrastructure_device_id AND NOT g.closed AND g.last_version IS NULL)`
	want("asked at the old address", daily, func(k *kindOfGear) bool { return !k.network }, "Old switch", "Spare")
	if got := east.config().GetVersion(); got != before+1 {
		t.Errorf("the checks of one eye started with %d configs", got-before)
	}
	guarded := 0
	for _, d := range east.config().GetInfrastructureDevices() {
		if d.GetFirstLook() && (len(d.GetEngineId()) > 0) != (len(d.GetOnlyMacs()) > 0) {
			guarded++
		}
	}
	if n := len(names("in the config", daily)); guarded != n {
		t.Errorf("%d of %d checks name an engine or a MAC address", guarded, n)
	}
	// All but one have answered. They wait for it, or for half an hour.
	f.exec(`UPDATE gear_daily g SET system_at=now(),interfaces_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs FROM infrastructure_hardware h
		WHERE h.infrastructure_device_id=g.infrastructure_device_id AND g.last_version IS NULL AND g.infrastructure_device_id<>$1`, spare)
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := east.config().GetVersion(); got != before+1 {
		t.Errorf("a config for each answer: %d", got-before)
	}
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '31 minutes'`)
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	want("back from the daily check", `d.out_of_service_at IS NULL`, func(k *kindOfGear) bool { return !k.network }, "Old switch", "Still here")
	if got := east.config().GetVersion(); got != before+2 {
		t.Errorf("the checks of one eye ended with %d configs", got-before-1)
	}

	tend := func() {
		t.Helper()
		if err := f.srv.TendGear(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// What was tried before it went out says nothing about now.
	f.exec(`INSERT INTO gear_tries(org_id,try_id,management_network_id,address_space_id,ip,eye_id,login_id,login_entered_at,engine_id,pressed,state,made_at,ended_at,put_away)
		SELECT 'acme','refused-once','network-0','lan','192.0.2.17','east',login_id,entered_at,'old',false,'refused',$1::timestamptz-interval '30 days',$1::timestamptz-interval '30 days',true FROM snmp_logins WHERE name='Signs'`, now)
	tend()
	f.clock.advance(time.Minute)
	for _, k := range kinds {
		if !k.network {
			continue
		}
		if k.v2c {
			for _, sql := range []string{
				`INSERT INTO infrastructure_state(org_id,infrastructure_device_id,answered_at,system_name,system_at,interfaces_at,addresses_at) SELECT org_id,infrastructure_device_id,$3,'back',$3,$3,$3 FROM infrastructure_devices WHERE address=$2::text::inet AND infrastructure_device_id<>$1 AND poller_eye_id IS NOT NULL`,
				`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs) SELECT d.org_id,d.infrastructure_device_id,$3,$3,h.serial_numbers,h.port_macs FROM infrastructure_devices d JOIN infrastructure_hardware h ON h.infrastructure_device_id=$1 WHERE d.address=$2::text::inet AND d.infrastructure_device_id<>$1 AND d.poller_eye_id IS NOT NULL`,
			} {
				f.exec(sql, k.id, k.ip, f.clock.now())
			}
			continue
		}
		f.exec(`UPDATE gear_tries t SET answered_at=$3,system_name='back',boots=4,started_at=$3::timestamptz-interval '1 hour',units_at=$3,interfaces_at=$3,addresses_at=$3,serial_numbers=h.serial_numbers,port_macs=h.port_macs,own_addresses=ARRAY[t.ip]
			FROM infrastructure_hardware h WHERE h.infrastructure_device_id=$1 AND t.ip=$2::text::inet AND t.state='trying'`, k.id, k.ip, f.clock.now())
	}
	tend()
	want("everything is back, and nothing is there twice", `d.out_of_service_at IS NULL`, all, "Old switch", "Still here")
	for _, k := range append(kinds, &kindOfGear{name: "Old switch", ip: "192.0.2.10", id: old}) {
		requireBack(t, f, k.id, k.name, k.ip)
	}
	f.tellsReturns()
	messages, returned := 0, 0
	for _, e := range call(t, f.as("acme-admin").events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"gear.question"}}).GetEvents() {
		if q := e.GetGearQuestion(); q.GetCause() == "returned" {
			messages++
			returned += int(q.GetTotal())
		}
	}
	if returned != len(kinds)+1 || messages != 1 {
		t.Errorf("%d are said to be back, in %d messages, want %d in one", returned, messages, len(kinds)+1)
	}
}

func takesAnother() *apiv1.SnmpAccess {
	a := longV3()
	a.GetUser().AuthPassphrase += " again"
	return a
}

// What couldn't come back by itself stays in the list, and says so.
func TestIntegrationNoWayBackNoWayOut(t *testing.T) {
	f, _, id, spare, witness, _ := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	f.exec(`UPDATE infrastructure_devices SET address='192.0.2.21' WHERE infrastructure_device_id=$1`, spare)
	f.exec(`DELETE FROM infrastructure_contact WHERE infrastructure_device_id=$1`, spare) // nobody looks for this one
	s := f.as("acme-admin").infrastructure()
	stays := func(what string) {
		t.Helper()
		if err := f.srv.retireGear(t.Context()); err != nil {
			t.Fatal(what, err)
		}
		var why string
		var out bool
		if err := f.pool.QueryRow(t.Context(), `SELECT out_of_service_at IS NOT NULL,coalesce(retirement_question,'') FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&out, &why); err != nil || out || why != silence.NoWayBack {
			t.Errorf("%s: out %t, because of %q: %v", what, out, why, err)
		}
		for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
			if d.GetInfrastructureDeviceId() == id && !slices.ContainsFunc(d.GetWarnings(), func(w string) bool { return strings.Contains(w, "couldn't bring it back by itself") }) {
				t.Errorf("%s: the page says %q", what, d.GetWarnings())
			}
		}
	}
	for _, c := range []struct{ name, with, without string }{
		{"it has never said what it's made of", `UPDATE infrastructure_hardware SET serial_numbers='{}',port_macs='{}'`, `UPDATE infrastructure_hardware SET serial_numbers='{OLD1}',port_macs='{00:00:5e:00:7f:01}'`},
		{"it's unclear whether other hardware is there", `UPDATE infrastructure_hardware SET part_since=now()-interval '20 days',unclear_since=now()-interval '19 days',part_ports='{00:00:5e:00:7f:02}'`, `UPDATE infrastructure_hardware SET part_since=NULL,unclear_since=NULL,part_ports='{}'`},
		{"another record has the same hardware", `INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id,out_of_service_at) VALUES('acme','twin','Twin','192.0.2.99','hq','lan',now()-interval '1 year')`, `DELETE FROM infrastructure_devices WHERE infrastructure_device_id='twin'`},
		{"nothing keeps its login from others", `UPDATE infrastructure_snmp SET priv_protocol='none'`, `UPDATE infrastructure_snmp SET priv_protocol='aes128'`},
		{"its network is gone", `UPDATE infrastructure_devices SET by_network=true`, `UPDATE infrastructure_devices SET by_network=false`},
	} {
		only := " WHERE infrastructure_device_id=$1"
		if strings.HasPrefix(c.with, "INSERT") {
			f.exec(c.with)
			f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs) SELECT org_id,'twin',first_at,last_at,serial_numbers,port_macs FROM infrastructure_hardware WHERE infrastructure_device_id=$1`, id)
			stays(c.name)
			f.exec(c.without)
			continue
		}
		f.exec(c.with+only, id)
		stays(c.name)
		f.exec(c.without+only, id)
	}
	if err := f.srv.retireGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	var out bool
	if err := f.pool.QueryRow(t.Context(), `SELECT retired_after=14 FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&out); err != nil || !out {
		t.Fatalf("it has a way back now, and stays: %v", err)
	}
}

// After a power cut, the switches of a stack start one after the other.
func TestIntegrationAStackThatStartsComesBack(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	yard := func(t *testing.T) (y *yard, id string, look func(what string, serials, ports string)) {
		y, id = retiredYard(t)
		y.exec(`UPDATE infrastructure_hardware SET serial_numbers='{SN1,SN2,SN3}',port_macs=$1::text::macaddr[]`, "{"+strings.Join([]string{strings.Trim(macs(1), "{}"), strings.Trim(macs(2), "{}"), strings.Trim(macs(3), "{}")}, ",")+"}")
		y.there(1, ip, false)
		return y, id, func(what, serials, ports string) {
			t.Helper()
			y.answers(ip, engineNo(9))
			y.tend()
			y.tries(what, ip)
			y.says(1, ip, ip)
			y.exec(`UPDATE gear_tries SET serial_numbers=$1::text::text[],port_macs=$2::text::macaddr[] WHERE state='trying'`, serials, ports)
			y.tend()
		}
	}
	all := "{" + strings.Join([]string{strings.Trim(macs(1), "{}"), strings.Trim(macs(2), "{}"), strings.Trim(macs(3), "{}")}, ",") + "}"
	t.Run("the others answer a few minutes later", func(t *testing.T) {
		t.Parallel()
		y, id, look := yard(t)
		look("the first one is up", "{SN1}", macs(1))
		y.tend()
		y.tries("not again at once")
		if q := y.questions(); slices.Contains(q, "unclear") {
			t.Errorf("a person is asked about a stack that's starting: %v", q)
		}
		y.clock.advance(6 * time.Minute)
		look("all are up", "{SN1,SN2,SN3}", all)
		requireBack(t, y.fixture, id, "ap-1", ip)
	})
	t.Run("a person is asked after a day, once", func(t *testing.T) {
		t.Parallel()
		y, id, look := yard(t)
		for i := range 9 {
			look(fmt.Sprintf("try %d", i), "{SN1}", macs(1))
			y.clock.advance(6 * time.Minute)
			if i == 6 {
				y.answers(ip, engineNo(9))
				y.tend()
				y.tries("not every few minutes for a whole day")
			}
			if i >= 6 {
				y.clock.advance(time.Hour)
			}
		}
		if q := y.questions(); slices.Contains(q, "unclear") {
			t.Errorf("asked too early: %v", q)
		}
		// What nobody could tell is asked again after a day, and five minutes after that has been decided.
		nextDay := func() {
			t.Helper()
			y.clock.advance(25 * time.Hour)
			y.answers(ip, engineNo(9))
			y.tend()
			y.clock.advance(6 * time.Minute)
		}
		for range 2 {
			nextDay()
			look("a day later", "{SN1}", macs(1))
			if g := y.gear(ip); g.GetState() != apiv1.GearState_GEAR_STATE_UNCLEAR {
				t.Errorf("the list says %v, because %q", g.GetState(), g.GetWhy())
			}
		}
		n := 0
		for _, q := range y.questions() {
			if q == "unclear" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("a person was asked %d times", n)
		}
		nextDay()
		look("the rest is there after all", "{SN1,SN2,SN3}", all)
		requireBack(t, y.fixture, id, "ap-1", ip)
	})
}

// Over SNMPv2c, the serial numbers come about a minute after everything else.
func TestIntegrationAStackOverV2CWaitsForItsNumbers(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	ip := p.there("20", extreme+"20", "switch", true)
	p.save(true)
	p.is("first look", ip)
	p.clock.advance(time.Minute)
	p.answers("20", "sw-20", "S20")
	p.is("read", ip)
	var name string
	if err := p.pool.QueryRow(t.Context(), `SELECT name FROM infrastructure_devices WHERE by_network`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	p.exec(`UPDATE infrastructure_hardware SET serial_numbers='{S20,S21,S22}',port_macs='{00:04:96:01:00:20,00:04:96:01:00:21,00:04:96:01:00:22}'`)
	id := retireForReturn(t, p.fixture)
	p.exec(`UPDATE bindings SET last_observed=$1,last_bound=$1`, p.clock.now())
	made := func(serials string) {
		t.Helper()
		p.exec(`UPDATE infrastructure_hardware SET serial_numbers=$2::text::text[],port_macs='{00:04:96:01:00:20,00:04:96:01:00:21,00:04:96:01:00:22}' WHERE infrastructure_device_id<>$1`, id, serials)
	}
	look := func(what string) {
		t.Helper()
		p.is(what, ip)
		p.clock.advance(time.Minute)
		p.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, system_name, system_at, interfaces_at, addresses_at) SELECT org_id, infrastructure_device_id, $2, 'sw-20', $2, $2, $2 FROM infrastructure_devices WHERE infrastructure_device_id<>$1`, id, p.clock.now())
		p.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at) SELECT org_id, infrastructure_device_id, $2, $2 FROM infrastructure_devices WHERE infrastructure_device_id<>$1`, id, p.clock.now())
	}
	// It was seen twice before its SNMP was up. That costs a day, and not a week.
	for i := range 2 {
		p.exec(`INSERT INTO gear_tries(org_id,try_id,management_network_id,address_space_id,ip,mac,eye_id,login_id,login_entered_at,engine_id,pressed,state,made_at,ended_at,put_away)
			SELECT 'acme','silent-'||$1::text,$2,'lan',$3::text::inet,$4::text::macaddr,'east',login_id,entered_at,'',false,'silent',$5::timestamptz,$5::timestamptz,true FROM snmp_logins WHERE login_id=$6`,
			fmt.Sprint(i), p.network, ip, extreme+"20", p.clock.now().Add(-time.Duration(25+i)*time.Hour), p.login)
	}
	p.exec(`UPDATE infrastructure_devices SET out_of_service_at=out_of_service_at-interval '2 days' WHERE infrastructure_device_id=$1`, id)
	look("first look after its return")
	made("{}")
	p.is("the serial numbers aren't there yet", ip)
	made("{S20}")
	p.is("two of three are still starting")
	p.is("not again at once")
	p.clock.advance(6 * time.Minute)
	look("asked again")
	made("{S20,S21,S22}")
	p.is("back", ip)
	requireBack(t, p.fixture, id, name, ip)
}

// Whoever deletes a switch that's being looked for ends that. Its eye doesn't keep the login.
func TestIntegrationDeletedDuringItsDailyCheck(t *testing.T) {
	f, east, id, _, _, _ := retirementFixture(t)
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '2 days',retired_after=14 WHERE infrastructure_device_id=$1`, id)
	asked := func(want bool) {
		t.Helper()
		if got := slices.ContainsFunc(east.config().GetInfrastructureDevices(), func(d *enrollv1.InfrastructureDevice) bool { return d.GetFirstLook() }); got != want {
			t.Fatalf("its eye has a login for the check: %t, want %t", got, want)
		}
	}
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	asked(true)
	call(t, f.as("acme-admin").infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	asked(false)
}

// A login is changed while a switch is out of service. It only knows the old one, unless somebody has entered the new one on it. So the daily
// checks take turns, and never have both.
func TestIntegrationDailyCheckDuringALoginChange(t *testing.T) {
	t.Parallel()
	for _, v2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("SNMPv2c %t", v2), func(t *testing.T) {
			t.Parallel()
			var id, login string
			before, after := longV3(), takesAnother()
			if v2 {
				before, after = v2c(hush, nil), v2c(hush+" again", nil)
			}
			f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
			f, east, _, _, _, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
				login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: before}).GetLogin().GetLoginId()
				id = add("Cupboard", "192.0.2.40", takes(login))
			})
			f.exec(`UPDATE infrastructure_snmp SET approved_macs=CASE WHEN version='v2c' THEN (SELECT h.port_macs FROM infrastructure_hardware h WHERE h.infrastructure_device_id=$1) ELSE '{}' END,withheld='',withheld_since=NULL WHERE infrastructure_device_id=$1`, id)
			f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '9 days',retired_after=14 WHERE infrastructure_device_id=$1`, id)
			s := f.as("acme-admin").infrastructure()
			call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: after})
			returns := func() {
				t.Helper()
				if err := f.srv.checkReturns(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			secret := func(c *enrollv1.SnmpCredentials) string {
				return c.GetUser().GetAuthPassphrase() + c.GetCommunity().GetCommunity()
			}
			var worked, entered string
			if worked, entered = before.GetUser().GetAuthPassphrase(), after.GetUser().GetAuthPassphrase(); v2 {
				worked, entered = before.GetCommunity().GetCommunity(), after.GetCommunity().GetCommunity()
			}
			for day, want := range []string{worked, entered, worked} {
				returns()
				var got []string
				for _, d := range east.config().GetInfrastructureDevices() {
					if d.GetFirstLook() {
						got = append(got, secret(d.GetCredentials()))
						if len(d.GetEngineId())+len(d.GetOnlyMacs()) == 0 || d.GetLoginChange() != nil {
							t.Errorf("day %d: anybody can have it, or it has both", day)
						}
					}
				}
				if !slices.Equal(got, []string{want}) {
					t.Fatalf("day %d: its eye has %d logins for the check, or the wrong one", day, len(got))
				}
				if day < 2 { // nobody answers
					f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '45 minutes'`)
					returns()
					f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '25 hours'`)
				}
			}
			f.exec(`UPDATE gear_daily g SET system_at=now(),interfaces_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs FROM infrastructure_hardware h WHERE h.infrastructure_device_id=g.infrastructure_device_id AND g.last_version IS NULL`)
			returns()
			requireBack(t, f, id, "Cupboard", "192.0.2.40")
			// It goes on with the one that worked, and its eye tries the new one next to that, as with any other.
			for _, d := range east.config().GetInfrastructureDevices() {
				if d.GetInfrastructureDeviceId() == id && (secret(d.GetCredentials()) != worked || secret(d.GetLoginChange().GetNewCredentials()) != entered) {
					t.Error("after its return, it's read with another login than the one that worked")
				}
			}
		})
	}
}

// A network that Panoptes has made because of gear that somebody has set up only tries the login as long as that's read with it. At a site with
// a single switch, that's the very one that goes out. So it isn't its own way back, and its last eye asks at its old address instead.
func TestIntegrationASingleSwitchIsNotItsOwnWayBack(t *testing.T) {
	f, east, id, spare, witness, _ := retirementFixture(t)
	for _, stmt := range onTheFloor {
		f.exec(stmt)
	}
	f.exec(`UPDATE management_networks SET by_itself=true,goes_on=true`)
	f.exec(`UPDATE infrastructure_snmp s SET login_id=l.login_id,login_copy=s.credentials FROM snmp_logins l WHERE l.name='Floor'`)
	f.exec(`UPDATE infrastructure_devices SET by_network=true,was_by_hand=true`)
	read := func(id string, well bool) {
		t.Helper()
		f.exec(`INSERT INTO collection_coverage(org_id,eye_id,method,target_kind,target,since,last_started_at,last_completed_at,last_ok,last_error)
			VALUES('acme','east','snmp_system','device',$1,now()-interval '1 day',now(),now(),$2,CASE WHEN $2 THEN '' ELSE 'timeout: no answer' END)
			ON CONFLICT (org_id,eye_id,method,target_kind,target) DO UPDATE SET last_ok=EXCLUDED.last_ok,last_error=EXCLUDED.last_error`, id, well)
	}
	finds := func(what, id string, want bool) {
		t.Helper()
		found, err := infrastructureService{f.srv}.lookedForByNetworks(t.Context(), f.pool, "acme", []string{id})
		if got := len(found) == 1; err != nil || got != want {
			t.Errorf("%s: its network finds it again: %t, want %t: %v", what, got, want, err)
		}
	}
	finds("nothing is read there", id, false)
	read(id, true)
	finds("only the one that goes out is read there", id, false)
	finds("another one is read there", spare, true)
	read(id, false)
	read(witness, true)
	finds("another one is read there", id, true)
	f.exec(`UPDATE infrastructure_snmp SET login_change_id='change' WHERE infrastructure_device_id=$1`, witness)
	finds("the login of the other one is being changed", id, false)
	f.exec(`UPDATE infrastructure_snmp SET login_change_id=NULL,login_id=NULL,login_copy=NULL WHERE infrastructure_device_id=$1`, witness)
	finds("the other one is read with another login", id, false)

	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	if err := f.srv.retireGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=out_of_service_at-interval '2 days' WHERE retired_after IS NOT NULL`)
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '2 days'`)
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	asked := 0
	for _, d := range east.config().GetInfrastructureDevices() {
		if d.GetFirstLook() {
			asked++
		}
	}
	if asked != 2 {
		t.Fatalf("%d of the two that went out are asked at their old addresses", asked)
	}
	f.exec(`UPDATE gear_daily g SET system_at=now(),interfaces_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs FROM infrastructure_hardware h WHERE h.infrastructure_device_id=g.infrastructure_device_id AND g.last_version IS NULL`)
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireBack(t, f, id, "Old switch", "192.0.2.10")
}
