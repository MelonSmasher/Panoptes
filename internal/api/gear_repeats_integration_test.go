//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// What refuses a login is asked again after a day, and then once a week. These are the limits of that.

// refusedAt writes down that gear refused the network's login then.
func (y *yard) refusedAt(n int, ip string, at time.Time) {
	y.t.Helper()
	y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at, put_away)
		SELECT 'acme', $7, $2, 'lan', $1::inet, $6::macaddr, 'east', login_id, entered_at, $4, false, 'refused', $5, $5, true FROM snmp_logins WHERE login_id = $3`,
		ip, y.id, y.login, []byte(engineNo(n)), at, fmt.Sprintf("00:00:5e:00:%02x:01", n), fmt.Sprintf("old-%d", n))
}

func (y *yard) triedNow() (all []string) {
	for ip := range y.tried() {
		all = append(all, ip)
	}
	slices.Sort(all)
	return all
}

const oneCisco, anotherCisco = "\x80\x00\x00\x09\x01\x02\x03\x04", "\x80\x00\x00\x09\x01\x09\x09\x09"

// Somebody has pressed for something that only may be gear, behind a router, and it refuses. That was one try: nobody goes on sending the login there
// each week. Months later, something else has the address.
func TestIntegrationAPressIsForOneTry(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.41"
	y := newYard(t)
	y.press(y.list())
	y.answers(ip, oneCisco)
	y.tend()
	y.tries("nobody has pressed")
	g := y.gear(ip)
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: g.GetKey(), Read: true}}})
	y.tries("somebody has", ip)
	y.ends(ip, "refused")
	for _, d := range []time.Duration{10 * time.Minute, silentAgain, stillSilent, 2 * stillSilent} {
		y.clock.advance(d + time.Hour)
		y.answers(ip, oneCisco)
		y.tend()
		y.tries(fmt.Sprintf("%v later", d))
		y.again()
		if g := y.gear(ip); g.GetState() != apiv1.GearState_GEAR_STATE_REFUSED || g.GetNextTryAt() != nil || !g.GetNeedsPerson() {
			t.Errorf("%v later, the list says %v", d, g)
		}
	}
	y.exec(`DELETE FROM engine_answers`)
	y.clock.advance(triesKept)
	y.tend()
	y.exec(`DELETE FROM gear_tries`) // as forget does, whatever the clock is trusted for here
	y.answers(ip, anotherCisco)
	y.tend()
	y.tries("something else has the address")
}

// A login is paused. Whoever was pressed for before, and has refused it since, isn't asked in that time because of that press.
func TestIntegrationAUsedPressDoesntEndAPause(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.press(y.list())
	y.tries("somebody has pressed", "10.0.0.2")
	y.ends("10.0.0.2", "refused")
	y.clock.advance(time.Minute)
	y.tend()
	y.clock.advance(silentAgain + time.Hour)
	y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, y.id, y.login, y.clock.now(), y.clock.now().Add(time.Hour))
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("during the pause")
	y.clock.advance(61 * time.Minute)
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("after it", "10.0.0.2")
	// It refuses once more. The pause in between doesn't make that news.
	y.ends("10.0.0.2", "refused")
	y.clock.advance(time.Minute)
	y.tend()
	y.again()
	if q := y.questions(); !slices.Equal(q, []string{"refused"}) {
		t.Errorf("people were asked %v", q)
	}
}

// Twelve have refused the login a day ago, and do so again. After five of them, the others wait until an hour is over: some directories lock an account
// after a few wrong passphrases.
func TestIntegrationRepeatsHaveABrake(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	all := func() {
		for n := 1; n <= 12; n++ {
			y.answers(fmt.Sprintf("10.0.0.%d", n), engineNo(n))
		}
		y.tend()
	}
	for n := 1; n <= 12; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.refusedAt(n, ip, y.clock.now().Add(-silentAgain-time.Minute))
	}
	seen := map[string]bool{}
	refuse := func(what string) {
		t.Helper()
		now := y.triedNow()
		if len(now) != triesInNetwork {
			t.Errorf("%s, %v are tried", what, now)
		}
		for _, ip := range now {
			if seen[ip] {
				t.Errorf("%s, %s is tried again", what, ip)
			}
			seen[ip] = true
			y.ends(ip, "refused")
		}
	}
	all()
	refuse("at first")
	for range 5 {
		y.clock.advance(10 * time.Minute)
		all()
		if now := y.triedNow(); len(now) != 0 {
			t.Errorf("%v are tried within the hour", now)
		}
	}
	for _, g := range y.list().GetGear() {
		if g.GetScheduled() || g.GetNextTryAt() == nil {
			t.Errorf("the list says %v", g)
		}
	}
	y.clock.advance(11 * time.Minute)
	all()
	refuse("after an hour")
}

// Twenty have refused the login months ago, when nobody was asked again by itself. They aren't all asked at once now, but each at a time of its own
// within a week, and once.
func TestIntegrationOldRefusalsAreSpreadOverAWeek(t *testing.T) {
	t.Parallel()
	const many = 20
	y := newYard(t)
	y.press(y.list())
	for n := 1; n <= many; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.refusedAt(n, ip, y.clock.now().Add(-60*24*time.Hour))
	}
	times, days := map[string]int{}, map[int]bool{}
	for step := range int(stillSilent / (4 * time.Hour)) {
		for n := 1; n <= many; n++ {
			y.answers(fmt.Sprintf("10.0.0.%d", n), engineNo(n))
		}
		y.tend()
		now := y.triedNow()
		if len(now) >= triesInNetwork {
			t.Errorf("%d are asked at once", len(now))
		}
		for _, ip := range now {
			times[ip]++
			days[step/6] = true
			y.ends(ip, "refused")
		}
		y.clock.advance(4 * time.Hour)
	}
	for ip, n := range times {
		if n != 1 {
			t.Errorf("%s is asked %d times within the week", ip, n)
		}
	}
	if len(times) < many-1 || len(days) < 4 { // one can have its time right at the end
		t.Errorf("%d of %d are asked, on %d days", len(times), many, len(days))
	}
}

// While a network was left alone, somebody has entered another login and another eye for it in an older version, which shows it without any. It goes on
// with what it had, and the log says what has gone.
func TestIntegrationLookedAtAgainAfterAnOlderVersion(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.hasWest()
	open := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old", Access: v2c("for reading", nil)}).GetLogin().GetLoginId()
	alone := func(on bool) *apiv1.ManagementNetwork {
		return call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: y.id, Alone: on}).GetNetwork()
	}
	alone(true)
	y.exec(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', $1, $2, 0)`, y.id, open)
	y.exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', $1, 'west')`, y.id)
	is := func(what string, m *apiv1.ManagementNetwork) {
		t.Helper()
		if set := m.GetSettings(); !slices.Equal(set.GetLoginIds(), []string{y.login}) || !slices.Equal(set.GetEyeIds(), []string{"east"}) || set.GetReadV2CByItself() {
			t.Errorf("%s: %v", what, set)
		}
	}
	is("left alone", call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0])
	is("looked at again", alone(false))
	if n := y.one(`SELECT (SELECT count(*) FROM paused_network_logins) || ' ' || (SELECT count(*) FROM management_network_logins)`); n != "0 1" {
		t.Errorf("logins that are paused, and that aren't: %s", n)
	}
	if said := y.one(`SELECT details::text FROM audit_log WHERE action = 'management_network.looked_at_again' ORDER BY at DESC, entry_id DESC LIMIT 1`); !strings.Contains(said, "logins") {
		t.Errorf("the log says %s", said)
	}
}

// The only switch that a network goes by is read by an eye that has been shut out. The network gets another eye, and that one has no switch to go by.
// So it's one like any other from now on, or nothing new would ever get the login.
func TestIntegrationLookedAtAgainByAnEyeWithoutASwitch(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	y.hasWest()
	y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
	y.tend()
	id := y.one(`SELECT management_network_id FROM management_networks WHERE by_itself`)
	for _, alone := range []bool{true, false} {
		if !alone {
			y.exec(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'east'`)
		}
		call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: alone})
	}
	if got := y.one(`SELECT string_agg(eye_id, ' ') || ' ' || (SELECT by_itself FROM management_networks) FROM management_network_eyes`); got != "west false" {
		t.Errorf("its eyes, and whether it goes by a switch: %s", got)
	}
}

// A network has two logins, and a device refuses both, again and again. People hear of it once.
func TestIntegrationTwoRefusedLoginsAreSaidOnce(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.2"
	y := newYard(t)
	y.secondLogin()
	y.press(y.list())
	y.there(2, ip, true)
	for _, wait := range []time.Duration{0, silentAgain + time.Hour, stillSilent + time.Hour} {
		y.clock.advance(wait)
		for try := range 2 {
			y.answers(ip, engineNo(2))
			y.tend()
			y.tries(fmt.Sprintf("%v later, login %d", wait, try+1), ip)
			y.ends(ip, "refused")
			y.clock.advance(time.Minute)
			y.tend() // it waits a few minutes for the next one
			y.clock.advance(betweenTries)
		}
		y.answers(ip, engineNo(2))
		y.tend()
	}
	y.again()
	if q := y.questions(); !slices.Equal(q, []string{"refused"}) {
		t.Errorf("people were asked %v", q)
	}
}

// Three times, a device hasn't answered the login, and then somebody enters another passphrase for it. That's a new one, so nobody waits a week. One
// that somebody has left out isn't asked again, and the list doesn't say that it will be.
func TestIntegrationWhatEndsTheWait(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.2"
	y := newYard(t)
	y.press(y.list())
	y.there(2, ip, true)
	for range maxSilent {
		y.answers(ip, engineNo(2))
		y.tend()
		y.tries("while it's silent", ip)
		y.ends(ip, "silent")
		y.clock.advance(10 * time.Minute)
	}
	y.answers(ip, engineNo(2))
	y.tend()
	y.tries("after three times")
	if g := y.gear(ip); !g.GetGaveUp() || g.GetNextTryAt() == nil {
		t.Errorf("after three times: %v", g)
	}
	y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES ('acme', $1, '00:00:5e:00:02:01', $2, '00:00:5e:00:02:01', 'leave', $3, 'somebody')`, y.id, ip, y.clock.now())
	if g := y.gear(ip); g.GetGaveUp() || g.GetNextTryAt() != nil {
		t.Errorf("left out: %v", g)
	}
	y.exec(`DELETE FROM gear_choices`)
	y.exec(`UPDATE snmp_logins SET entered_at = entered_at + interval '1 second'`)
	y.tend()
	y.tries("with another passphrase", ip)
}

// A network has two logins. Somebody has pressed for something that only may be gear, and it refuses the first one. It gets the second one too: a press
// is for one try of each. After that, it's over.
func TestIntegrationAPressIsForEachLogin(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.41"
	y := newYard(t)
	y.secondLogin()
	y.press(y.list())
	y.answers(ip, oneCisco)
	y.tend()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear(ip).GetKey(), Read: true}}})
	var logins []string
	for range 4 {
		if len(y.triedNow()) > 0 {
			logins = append(logins, y.one(`SELECT l.name FROM gear_tries t JOIN snmp_logins l USING (org_id, login_id) WHERE t.state = 'trying'`))
			y.ends(ip, "refused")
		}
		y.clock.advance(betweenTries + time.Minute)
		y.answers(ip, oneCisco)
		y.tend()
	}
	if !slices.Equal(logins, []string{"Gear", "Second"}) {
		t.Errorf("tried are %v", logins)
	}
}

// secondLogin gives the network another login.
func (y *yard) secondLogin() string {
	y.t.Helper()
	second := longV3()
	second.GetUser().AuthPassphrase += ", the second one"
	id := call(y.t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Second", Access: second}).GetLogin().GetLoginId()
	y.exec(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', $1, $2, 1)`, y.id, id)
	return id
}

// Five have just refused the first login. A sixth, which refused it a day ago, gets the second one at once. Another one hasn't answered once, for example
// because it was starting. It hasn't refused anything, so nobody is told so.
func TestIntegrationTheBrakeIsForOneLogin(t *testing.T) {
	t.Parallel()
	for what, second := range map[string]bool{"with a second login": true, "with one login": false} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			if second {
				y.secondLogin()
			}
			y.press(y.list())
			now := y.clock.now()
			for n := 1; n <= 5; n++ {
				ip := fmt.Sprintf("10.0.0.%d", n)
				y.there(n, ip, true)
				y.refusedAt(n, ip, now.Add(-time.Minute))
			}
			const ip = "10.0.0.6"
			y.there(6, ip, true)
			y.answers(ip, engineNo(6))
			if y.refusedAt(6, ip, now.Add(-silentAgain-time.Hour)); !second {
				y.exec(`UPDATE gear_tries SET state = 'silent' WHERE host(ip) = $1`, ip)
			}
			// These five have refused it before, so they pause nothing.
			y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at, put_away)
				SELECT org_id, 'before-' || try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at - interval '1 day', ended_at - interval '1 day', true FROM gear_tries WHERE host(ip) <> $1`, ip)
			y.tend()
			if len(y.list().GetPaused()) != 0 {
				t.Fatal("the login is paused")
			}
			if second {
				y.tries("with the second one", ip)
				if name := y.one(`SELECT l.name FROM gear_tries t JOIN snmp_logins l USING (org_id, login_id) WHERE t.state = 'trying'`); name != "Second" {
					t.Errorf("it's tried with %s", name)
				}
				return
			}
			y.tries("within the hour")
			if g := y.gear(ip); g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || g.GetNeedsPerson() || g.GetNextTryAt() == nil || g.GetWhy() == "" {
				t.Errorf("the list says %v", g)
			}
			if q := y.questions(); len(q) != 0 && slices.Contains(y.heardOf(), "00:00:5e:00:06:01") {
				t.Errorf("people have been told of it: %v", q)
			}
			y.clock.advance(time.Hour)
			y.answers(ip, engineNo(6))
			y.tend()
			y.tries("after it", ip)
		})
	}
}

// heardOf are those that people have been told refused the login.
func (y *yard) heardOf() []string {
	return strings.Fields(y.one(`SELECT coalesce(string_agg(about, ' '), '') FROM gear_told WHERE cause = 'refused'`))
}

// Five that have refused the login before do so again, and thirty seconds later five new ones turn up. They wait too, or that would be ten wrong
// passphrases within a minute. Whoever has the login tried again by hand lifts that.
func TestIntegrationTheBrakeHoldsNewGearToo(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	add := func(from int) {
		for n := from; n < from+5; n++ {
			ip := fmt.Sprintf("10.0.0.%d", n)
			y.there(n, ip, true)
			y.answers(ip, engineNo(n))
		}
	}
	add(1)
	for n := 1; n <= 5; n++ {
		y.refusedAt(n, fmt.Sprintf("10.0.0.%d", n), y.clock.now().Add(-silentAgain-time.Minute))
	}
	y.tend()
	for _, ip := range y.triedNow() {
		y.ends(ip, "refused")
	}
	y.clock.advance(30 * time.Second)
	add(6)
	y.tend()
	y.tries("new ones within the minute")
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("paused are %v", p)
	}
	if g := y.gear("10.0.0.6"); g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || g.GetNeedsPerson() || g.GetNextTryAt() == nil {
		t.Errorf("the list says %v", g)
	}
	y.clock.advance(time.Minute)
	y.again()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), TryAgainLoginIds: []string{y.login}})
	y.tend()
	y.tries("somebody has it tried again", "10.0.0.10", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9")
}

// One host makes up five MAC addresses, one after the other, and refuses with each. That holds nothing back.
func TestIntegrationOneHostDoesntSetOffTheBrake(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	for n := 1; n <= 5; n++ {
		y.there(n, "10.0.0.66", true)
		y.refusedAt(n, "10.0.0.66", y.clock.now().Add(-time.Duration(n)*time.Minute))
	}
	y.there(7, "10.0.0.7", true)
	y.answers("10.0.0.7", engineNo(7))
	y.tend()
	y.tries("another one", "10.0.0.7")
}

// After a restore, a network that Panoptes has made waits, because its login is older than one that was in use. Somebody has it go on, with the password.
// Then new gear gets the login, also while the switch that the network was made for isn't read with it.
func TestIntegrationLookedAtAgainWithAnOldLogin(t *testing.T) {
	t.Parallel()
	for what, want := range map[string]string{"after a restore": "false", "only left alone": "true"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := aloneYard(t)
			y.hasRange("10.0.0.0/24")
			y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
			y.tend()
			id := y.one(`SELECT management_network_id FROM management_networks WHERE by_itself`)
			if what == "after a restore" {
				y.exec(`UPDATE management_networks SET reads_since = NULL, outdated_logins = ARRAY[$1::text]`, y.login)
			} else {
				call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: true})
			}
			call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: id, Alone: false})
			if got := y.one(`SELECT concat(by_itself, ' ', outdated, reads_since IS NOT NULL) FROM management_networks`); got != map[string]string{"false": "f t", "true": "t t"}[want] {
				t.Errorf("whether it goes by its switch, and whether it goes on: %s", got)
			}
		})
	}
}
