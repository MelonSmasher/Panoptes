//go:build integration

package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// movedToAPrinter is an access point that has moved from 10.0.0.1 to 10.0.0.2, and answers there with its login. Its old address is disputed at
// first, and somebody there turns the login down. So nobody can tell whether it has moved.
func movedToAPrinter(t *testing.T, edit ...func(*Config)) *yard {
	t.Helper()
	y := newYard(t, edit...)
	y.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`)
	y.first()
	y.clock.advance(time.Hour)
	y.there(1, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(1))
	y.there(9, "10.0.0.1", false)
	y.exec(`UPDATE bindings SET contested = true WHERE host(ip) = '10.0.0.1' AND closed_at IS NULL`)
	y.turnedDown()
	y.tend()
	y.tries("it's looked at", "10.0.0.2")
	y.clock.advance(time.Minute)
	y.says(1, "10.0.0.2", "10.0.0.2")
	y.tend()
	y.isUnclear("its old address is disputed")
	// It was found by itself, as if after the press. Whatever somebody has pressed for gets past more than what's found.
	y.exec(`DELETE FROM gear_choices`)
	return y
}

// turnedDown says that an eye has asked ap-1 now, and that somebody there has turned down the login.
func (y *yard) turnedDown() {
	y.t.Helper()
	y.failed()
	y.exec(`UPDATE collection_coverage SET last_error = 'auth: it turns down the login' WHERE target_kind = 'device'`)
}

func (y *yard) isUnclear(what string) {
	y.t.Helper()
	if s := y.one(`SELECT string_agg(state, ' ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`); s != "unclear" {
		y.t.Errorf("%s: the tries are %q, want one that's unclear", what, s)
	}
	y.read(what, "ap-1 10.0.0.1")
}

// settled says that nobody disputes any address now.
func (y *yard) settled() {
	y.t.Helper()
	y.exec(`UPDATE bindings SET contested = false WHERE closed_at IS NULL`)
}

// asksAgain is what follows once it's clear: a login goes to the new address like to any other, five minutes after the last try at the earliest,
// and that decides.
func (y *yard) asksAgain(what string) {
	y.t.Helper()
	y.tend()
	y.tries(what + ", at once")
	y.clock.advance(betweenTries)
	y.tend()
	y.tries(what, "10.0.0.2")
	y.read(what+", and it hasn't answered yet", "ap-1 10.0.0.1")
}

// The printer gets the address for good, and its eye asks there again and again, and is turned down each time. The only thing that's missing is
// that it has asked since the printer is there. With that it's clear that the access point can have moved, so it's asked again at its new
// address, and then it has.
func TestIntegrationAnUnclearTryIsAskedAgain(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.clock.advance(30 * time.Minute)
	y.turnedDown()
	y.clock.advance(time.Minute)
	y.settled()
	y.there(9, "10.0.0.1", false) // from now on, and nobody else
	y.tend()
	y.isUnclear("the printer has only just got it")
	y.clock.advance(30 * time.Minute)
	y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
	y.tend()
	y.isUnclear("nobody has asked the printer since")
	y.turnedDown()
	y.asksAgain("somebody has asked the printer")
	y.says(1, "10.0.0.2", "10.0.0.2")
	y.tend()
	y.read("it has moved", "ap-1 10.0.0.2")
	if n := y.one(`SELECT count(*)::text FROM infrastructure_devices`); n != "1" {
		t.Errorf("there are %s devices", n)
	}
}

// Its old address is the printer's, then it's disputed again while it's asked, and then it's the printer's again. It was asked once because of
// that, and that was no use. So it isn't asked again before a day is over.
func TestIntegrationWhatWasNoUseWaitsForADay(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.clock.advance(30 * time.Minute)
	y.settled()
	y.there(9, "10.0.0.1", false)
	theirs := func() {
		t.Helper()
		y.clock.advance(30 * time.Minute)
		y.settled()
		y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
		y.answers("10.0.0.2", engineNo(1))
		y.turnedDown()
	}
	theirs()
	y.asksAgain("it's the printer's")
	y.exec(`UPDATE bindings SET contested = true WHERE host(ip) = '10.0.0.1' AND closed_at IS NULL`)
	y.says(1, "10.0.0.2", "10.0.0.2")
	y.tend()
	const states = `SELECT string_agg(state, ' ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`
	for range 10 {
		theirs()
		y.tend()
		if s := y.one(states); s != "dropped unclear" {
			t.Fatalf("the tries are %q", s)
		}
	}
	y.clock.advance(20 * time.Hour)
	theirs()
	y.tend()
	if s := y.one(states); s != "dropped dropped" {
		t.Errorf("a day later, the tries are %q", s)
	}
}

// While nobody can tell whether the access point has moved, another one has its new address for a while. Then the first one is back there, and by now
// it's clear. What came of the other one says nothing about it.
func TestIntegrationAnUnclearTryAfterAnotherDevice(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"silent", "refused"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			y := movedToAPrinter(t)
			y.clock.advance(30 * time.Minute)
			y.settled()
			y.there(5, "10.0.0.2", true)
			y.answers("10.0.0.2", engineNo(5))
			y.tend()
			y.tries("another one is there", "10.0.0.2")
			y.ends("10.0.0.2", state)
			y.clock.advance(10 * time.Minute)
			y.there(1, "10.0.0.2", true)
			y.answers("10.0.0.2", engineNo(1))
			y.there(9, "10.0.0.1", false)
			y.clock.advance(30 * time.Minute)
			y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
			y.turnedDown()
			y.asksAgain("the first one is back")
			y.says(1, "10.0.0.2", "10.0.0.2")
			y.tend()
			y.read("it has moved", "ap-1 10.0.0.2")
		})
	}
}

// Half of a stack that somebody has set up by hand turns up at another address, and nothing else of it does. So it's that stack, and nobody changes
// its address by itself. That's just as true two days later, and it isn't asked again every day because of it.
func TestIntegrationHalfAStackIsntAskedEachDay(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.exec(`UPDATE infrastructure_devices SET by_network = false`)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices`, y.clock.now())
	y.clock.advance(time.Hour)
	y.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE closed_at IS NULL`, y.clock.now())
	y.there(12, "10.0.0.2", true)
	day := func() {
		t.Helper()
		y.failed()
		y.answers("10.0.0.2", engineNo(12))
		y.round()
		y.clock.advance(25 * time.Minute) // it takes a while until everybody whom it has found was tried
		y.tend()
	}
	day()
	y.tries("half of it is looked at", "10.0.0.2")
	y.says(12, "10.0.0.2", "10.0.0.2")
	serials, ports := unitsOf(1, 2)
	y.exec(`UPDATE gear_tries SET serial_numbers = $1::text::text[], port_macs = $2::text::macaddr[] WHERE ip = '10.0.0.2'`, serials, ports)
	y.clock.advance(25 * time.Hour)
	day()
	is := func(what string) {
		t.Helper()
		if s := y.one(`SELECT string_agg(state || ', ' || why, '; ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`); s != "unclear, it's ap-1, whose address was set up by hand; change it in its settings" {
			t.Fatalf("%s: the tries are %q", what, s)
		}
		if told := y.one(`SELECT count(*)::text FROM gear_told WHERE cause = 'unclear' AND about = '10.0.0.2'`); told != "1" {
			t.Fatalf("%s: people count as told %s times", what, told)
		}
	}
	is("a day later")
	for n := range 4 {
		y.clock.advance(24 * time.Hour)
		day()
		is(fmt.Sprintf("%d days later", n+2))
	}
}

// The clock is two days ahead. What was no use an hour ago wasn't a day ago because of that, as long as nobody knows whether the clock is right. Once
// it's set back, what was tried by the wrong time holds nothing up, and it's asked again once and not over and over.
func TestIntegrationAnUnclearTryAndAWrongClock(t *testing.T) {
	t.Parallel()
	var behind time.Duration
	y := movedToAPrinter(t, func(c *Config) {
		c.trustedAtFirst = func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now.Add(-behind), nil }
	})
	theirs := func() {
		t.Helper()
		y.settled()
		y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
		y.answers("10.0.0.2", engineNo(1))
		y.turnedDown()
	}
	const states = `SELECT string_agg(state, ' ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`
	is := func(what, want string) {
		t.Helper()
		y.tend()
		if s := y.one(states); s != want {
			t.Fatalf("%s: the tries are %q, want %q", what, s, want)
		}
	}
	y.clock.advance(30 * time.Minute)
	y.settled()
	y.there(9, "10.0.0.1", false)
	y.clock.advance(30 * time.Minute)
	theirs()
	y.asksAgain("it's the printer's")
	y.exec(`UPDATE bindings SET contested = true WHERE host(ip) = '10.0.0.1' AND closed_at IS NULL`)
	y.says(1, "10.0.0.2", "10.0.0.2")
	is("it was no use", "dropped unclear")

	behind = 48 * time.Hour
	y.clock.advance(behind)
	theirs()
	is("the clock is ahead, and nobody knows whether it's right", "dropped unclear")
	behind = 0
	is("somebody has said that it's right", "dropped dropped")
	y.clock.advance(betweenTries)
	is("so it's asked again", "dropped dropped trying")
	y.ends("10.0.0.2", "silent")

	y.clock.advance(-48 * time.Hour)
	theirs()
	is("it was wrong, and it's set back", "dropped dropped trying silent") // the last one was made two days from now
	for range 3 {
		y.clock.advance(time.Minute)
		is("it's asked once", "dropped dropped trying silent")
	}

	// A day later, only what was no use by the wrong time would still count. Nobody knows when that was.
	y.exec(`UPDATE bindings SET contested = true WHERE host(ip) = '10.0.0.1' AND closed_at IS NULL`)
	y.says(1, "10.0.0.2", "10.0.0.2")
	is("it was no use again", "dropped dropped unclear silent")
	y.clock.advance(25 * time.Hour)
	theirs()
	is("a day later", "dropped dropped dropped silent")
}

// It looks like two devices, and a person puts the second one away. That's noticed, though nothing has changed about the first one. Until then, the
// list says which one it looks like.
func TestIntegrationOneOfTwoIsPutAway(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.clock.advance(30 * time.Minute)
	y.settled()
	y.there(9, "10.0.0.1", false)
	y.clock.advance(30 * time.Minute)
	y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
	second := db.NewID()
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network) SELECT org_id, $1, 'ap-1 (part)', '10.0.0.7', site_id, address_space_id, false FROM infrastructure_devices`, second)
	y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) SELECT org_id, $1, first_at, last_at, serial_numbers, port_macs, engine_id FROM infrastructure_hardware`, second)
	y.turnedDown()
	y.tend()
	if s := y.one(`SELECT state || ', ' || why FROM gear_tries WHERE host(ip) = '10.0.0.2'`); !strings.Contains(s, "unclear, it looks like more than one device that's known") {
		t.Errorf("with two, the try is %q", s)
	}
	y.exec(`UPDATE infrastructure_devices SET out_of_service_at = $1 WHERE infrastructure_device_id = $2`, y.clock.now(), second)
	y.asksAgain("the second one is put away")
}

// A stranger has the new address by now, with an engine of its own. Neither that the old address is settled nor that somebody enters another
// passphrase sends the network's login there: nothing says that it's gear. If the access point itself is still there, it's asked again, also
// after more than a week, though nothing else marks it.
func TestIntegrationAStrangerWhereItWasUnclear(t *testing.T) {
	t.Parallel()
	const stranger = "\x80\x00\x1f\x88\x04stranger"
	for name, change := range map[string]string{
		"the old address is settled": `UPDATE bindings SET contested = false WHERE closed_at IS NULL`,
		"another passphrase":         `UPDATE snmp_logins SET entered_at = entered_at + interval '1 second'`,
	} {
		for who, test := range map[string]struct {
			device int  // who has the address
			blind  bool // nobody sees its MAC address
			engine string
			tried  bool
		}{
			"a stranger":                           {device: 7, engine: stranger},
			"a stranger, and nobody sees who":      {device: 7, blind: true, engine: stranger},
			"nobody sees who, and it's the engine": {device: 1, blind: true, engine: engineNo(1), tried: true},
			"it's still there":                     {device: 1, engine: engineNo(1), tried: true},
			"it's still there with another engine": {device: 1, engine: engineNo(21), tried: true},
		} {
			for _, days := range []int{1, 10} {
				tried := test.tried && (!test.blind || days < 7) // it was too long ago
				t.Run(fmt.Sprintf("%s, %s, %d days", name, who, days), func(t *testing.T) {
					t.Parallel()
					y := movedToAPrinter(t)
					y.exec(`UPDATE device_types SET type = '', network_type = ''`)
					y.settled()
					y.there(9, "10.0.0.1", false)
					y.there(test.device, "10.0.0.2", false)
					if test.blind {
						y.exec(`DELETE FROM bindings WHERE host(ip) = '10.0.0.2'`)
					}
					y.clock.advance(time.Duration(days) * 24 * time.Hour)
					y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
					y.exec(change)
					y.turnedDown()
					ever := false
					for range 10 {
						y.answers("10.0.0.2", test.engine)
						y.tend()
						ever = ever || len(y.tried()) > 0
						y.read("nothing moves by what was said before", "ap-1 10.0.0.1")
						y.clock.advance(time.Minute)
					}
					if ever != tried {
						t.Errorf("it was tried again: %v, want %v", ever, tried)
					}
				})
			}
		}
	}
}

// Nobody has pressed since the network was changed, so no login goes anywhere by itself.
func TestIntegrationAnUnclearTryInAPausedNetwork(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.clock.advance(30 * time.Minute)
	y.settled()
	y.there(9, "10.0.0.1", false)
	y.clock.advance(4 * time.Hour)
	y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
	y.exec(`UPDATE management_networks SET reads_since = NULL, widened_at = $1`, y.clock.now())
	y.turnedDown()
	for range 10 {
		y.tend()
		y.tries("somebody has to press first")
		y.isUnclear("somebody has to press first")
		y.read("somebody has to press first", "ap-1 10.0.0.1")
		y.clock.advance(time.Minute)
	}
}

// Its old address changes hands every minute, and each time something else is clear. That's one more try, and not one every minute.
func TestIntegrationAnUnclearTryThatFlips(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.clock.advance(30 * time.Minute)
	made := func() string { return y.one(`SELECT count(*)::text FROM gear_tries WHERE host(ip) = '10.0.0.2'`) }
	y.exec(`DELETE FROM bindings WHERE host(ip) = '10.0.0.1'`)
	last, since := made(), 0
	for n := range 40 {
		y.clock.advance(time.Minute)
		since++
		// A failed reading that nobody has answered makes it clear, and another MAC address there is another state each time.
		y.failed()
		y.exec(`UPDATE infrastructure_devices SET device_id = NULL`)
		y.there(20+n, "10.0.0.1", false)
		y.tend()
		if now := made(); now != last {
			if since < 5 {
				t.Errorf("minute %d: another try after %d minutes", n, since)
			}
			last, since = now, 0
			// It answers at once, and it's just as unclear as before.
			y.says(1, "10.0.0.2", "10.0.0.2")
			y.exec(`UPDATE gear_tries SET state = 'unclear', ended_at = $1, looks_like = (SELECT infrastructure_device_id FROM infrastructure_devices) WHERE state = 'trying'`, y.clock.now())
		}
	}
	if last != "2" { // each time, the same is clear, and that was no use
		t.Errorf("%s tries were made in 40 minutes, want the first and one more", last)
	}
}

// The login that it has answered isn't the network's any more, or not with these passphrases. So it's asked again, if somebody can.
func TestIntegrationAnUnclearTryForAnotherLogin(t *testing.T) {
	t.Parallel()
	const both = `UPDATE infrastructure_state SET answered_at = now() + interval '1 year'`
	const elsewhere = `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'elsewhere', 'lan', '10.9.0.0/24', 'hq')`
	joined := []string{`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen) SELECT org_id, 'its-other-part', version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen FROM devices WHERE device_id = 'dev-1'`,
		`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:01:01', 'dev-1'), ('acme', '00:00:5e:00:01:02', 'dev-1') ON CONFLICT DO NOTHING`,
		`INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, past, said, decided_by, decided_at) VALUES ('acme', 'one', 'merge', 'dev-1', 'its-other-part', '{}', '{}', '{}', 'acme-member', now())`}
	const another = `UPDATE snmp_logins SET entered_at = entered_at + interval '1 second'`
	for name, test := range map[string]struct {
		change []string
		want   string
	}{
		"other passphrases":        {[]string{another}, "dropped"},
		"nothing has changed":      {nil, "unclear"},
		"the network has no login": {[]string{`DELETE FROM management_network_logins`}, "unclear"},
		"it's a visitor's":         {[]string{another, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at) VALUES ('acme', 'v', 'lan', '10.0.0.2/32', '{}', false, false, now())`}, "unclear"},
		"the network has no eye":   {[]string{`DELETE FROM management_network_eyes`}, "unclear"},
		"another login instead": {[]string{`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) SELECT org_id, 'another', 'Another', credentials, version, username, auth_protocol, priv_protocol FROM snmp_logins`,
			`DELETE FROM management_network_logins`, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) SELECT org_id, management_network_id, 'another', 0 FROM management_networks`}, "dropped"},
		"nobody has pressed since":                               {[]string{another, `UPDATE management_networks SET reads_since = NULL, goes_on = false`}, "unclear"},
		"it's to be left alone":                                  {[]string{another, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) SELECT org_id, management_network_id, mac::text, ip, mac, 'leave', made_at + interval '1 minute', 'somebody' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, "unclear"},
		"somebody has said so when its MAC address wasn't known": {[]string{another, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) SELECT org_id, management_network_id, host(ip), ip, 'leave', made_at + interval '1 minute', 'somebody' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, "unclear"},
		"another one is to be left alone":                        {[]string{another, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) SELECT org_id, management_network_id, '00:00:5e:00:77:01', ip, '00:00:5e:00:77:01', 'leave', made_at + interval '1 minute', 'somebody' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, "dropped"},
		"it's to be left alone in another network":               {[]string{another, elsewhere, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) SELECT org_id, 'elsewhere', '00:00:5e:00:01:01', '10.9.0.1', '00:00:5e:00:01:01', 'leave', made_at + interval '1 minute', 'somebody' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, "unclear"},
		"it's made of two":                                       {append([]string{another, elsewhere}, joined...), "dropped"},
		"its other part is to be left alone in another network":  {append([]string{another, elsewhere, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) SELECT org_id, 'elsewhere', '00:00:5e:00:01:02', '10.9.0.1', '00:00:5e:00:01:02', 'leave', made_at + interval '1 minute', 'somebody' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, joined...), "unclear"},
		"somebody wanted to wait":                                {[]string{another, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) SELECT org_id, management_network_id, host(ip), ip, 'wait', made_at + interval '1 minute', 'somebody' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, "dropped"},
		"it's to be handed over":                                 {[]string{another, `UPDATE gear_tries SET hand_over = looks_like, hand_over_at = made_at WHERE host(ip) = '10.0.0.2'`}, "unclear trying"}, // it says nothing about new gear
		"it was tried again since": {[]string{another, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at)
			SELECT org_id, 'another', management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, 'silent', made_at + interval '30 seconds', made_at + interval '40 seconds' FROM gear_tries WHERE host(ip) = '10.0.0.2'`}, "unclear silent"},
		"nobody has let its eye in": {[]string{another, `UPDATE eye_keys SET approved = false`}, "unclear"},
		"only a community string":   {[]string{another, `UPDATE snmp_logins SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`}, "unclear"},
		"another eye instead": {[]string{`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`,
			`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'west', 'U' || repeat('B', 55), 'X' || repeat('B', 55), true)`,
			`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '10.0.0.251', 24, true, false, now())`,
			`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) SELECT org_id, address_space_id, ip, 'west', engine_id, boots, started_at, first_at, answered_at FROM engine_answers`,
			`DELETE FROM management_network_eyes`, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) SELECT org_id, management_network_id, 'west' FROM management_networks`}, "dropped"},
		"both have answered": {[]string{another, both}, "unclear"},
		"both have answered, and the other one is out of service": {[]string{another, both, `UPDATE infrastructure_devices SET out_of_service_at = now(), poller_eye_id = NULL`}, "unclear"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := movedToAPrinter(t)
			y.exec(`INSERT INTO gear_told (org_id, management_network_id, cause, about, told_at) SELECT org_id, management_network_id, 'unclear', host(ip), made_at FROM gear_tries ON CONFLICT DO NOTHING`)
			for _, sql := range test.change {
				y.exec(sql)
			}
			y.clock.advance(time.Minute)
			y.tend()
			if s := y.one(`SELECT string_agg(state, ' ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`); s != test.want {
				t.Errorf("the tries are %q, want %q", s, test.want)
			}
			if told := y.one(`SELECT count(*)::text FROM gear_told WHERE cause = 'unclear' AND about = '10.0.0.2'`); (told == "0") != (test.want == "dropped") {
				t.Errorf("people count as told %s times", told)
			}
		})
	}
}

// Nobody can tell whether it's the access point, and then somebody deletes that one. That ends the try as well, though its new address and its
// engine say nothing, and no eye sees its MAC address. It isn't asked again because of that.
func TestIntegrationAnUnclearTryAtADeletedOne(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.exec(`UPDATE gear_tries SET engine_id = $1, mac = NULL`, []byte(engineNo(21)))
	y.exec(`DELETE FROM bindings WHERE host(ip) = '10.0.0.2'`)
	y.answers("10.0.0.2", engineNo(21))
	y.tend()
	y.isUnclear("before anybody deletes it")
	y.again()
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)})
	for range 4 {
		y.clock.advance(betweenTries)
		y.answers("10.0.0.2", engineNo(21))
		y.tend()
		y.tries("somebody has deleted it")
	}
	if s := y.one(`SELECT state || ' ' || why FROM gear_tries WHERE host(ip) = '10.0.0.2'`); s != "dropped somebody has deleted the device" {
		t.Errorf("the try is %q", s)
	}
}

// It's clear that the access point can have moved, and what has its new address is known to be a printer by now. The mark is for gear.
func TestIntegrationAnUnclearTryAtAPrinter(t *testing.T) {
	t.Parallel()
	const alsoGear = "\x80\x00\x00\x09\x04printer" // Cisco's number
	for name, test := range map[string]struct {
		typ, engine string
		tried       []string
	}{
		"a printer":                              {typ: "printer", engine: engineNo(1)},
		"a printer of a maker of gear":           {typ: "printer", engine: alsoGear},
		"an access point":                        {typ: "WAP", engine: engineNo(1), tried: []string{"10.0.0.2"}},
		"an access point of the printer's maker": {typ: "WAP", engine: alsoGear, tried: []string{"10.0.0.2"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := movedToAPrinter(t)
			y.exec(`UPDATE device_types SET type = $1, network_type = NULL WHERE device_id = 'dev-1'`, test.typ)
			y.exec(`UPDATE engine_answers SET engine_id = $1 WHERE host(ip) = '10.0.0.2'`, []byte(test.engine))
			y.clock.advance(30 * time.Minute)
			y.settled()
			y.there(9, "10.0.0.1", false)
			y.clock.advance(30 * time.Minute)
			y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
			y.turnedDown()
			y.tend()
			y.clock.advance(betweenTries)
			y.tend()
			y.tries("it's "+name, test.tried...)
		})
	}
}

// The network's login is paused, because too many have turned it down. Whoever has signed with it is asked with it all the same. But somebody has
// entered other passphrases since, and nobody has signed with those.
func TestIntegrationAPauseIsForNewPassphrases(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		changed bool
		tried   []string
	}{"it has signed with it": {tried: []string{"10.0.0.2"}}, "with other passphrases": {changed: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := movedToAPrinter(t)
			if test.changed {
				y.exec(`UPDATE snmp_logins SET entered_at = entered_at + interval '1 second'`)
				y.exec(`UPDATE infrastructure_snmp SET engine_id = NULL`) // see forgetEngine
			}
			y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) SELECT org_id, management_network_id, login_id, $1, $2, 1, 5 FROM management_network_logins`, y.clock.now(), y.clock.now().Add(24*time.Hour))
			y.clock.advance(30 * time.Minute)
			y.settled()
			y.there(9, "10.0.0.1", false)
			y.clock.advance(30 * time.Minute)
			y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
			y.turnedDown()
			y.tend()
			y.clock.advance(betweenTries)
			y.tend()
			y.tries(name, test.tried...)
		})
	}
}

// Something has signed at an address, and nobody can tell which device it is. Another one has the address the next day. Nobody offers to send it a
// community string, which anybody can read who gets it, until a week is over. The mark for the encrypted login is stricter than that.
func TestIntegrationNoCommunityStringWhereItWasUnclear(t *testing.T) {
	t.Parallel()
	y := movedToAPrinter(t)
	y.again()
	login := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Read", Access: v2c("readable", nil)}).GetLogin().GetLoginId()
	y.exec(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', $1, $2, 1)`, y.id, login)
	for _, test := range []struct {
		days    int
		offered bool
	}{{1, false}, {7, true}} {
		y.clock.advance(time.Duration(test.days) * 24 * time.Hour)
		y.again()
		y.there(7, "10.0.0.2", true)
		y.answers("10.0.0.2", engineNo(7))
		if g := y.gear("10.0.0.2"); (g.GetV2C() != nil) != test.offered || g.GetMac() != "00:00:5e:00:07:01" {
			t.Errorf("%d days later, it's offered as %v, want %v: %v", test.days, g.GetV2C(), test.offered, g)
		}
	}
}

// A network that made itself because of a switch only sends its login anywhere while that's read well. What's unclear there waits for that, too: if
// the try were put away before, nobody would ask again, and the list wouldn't say any more what it looks like.
func TestIntegrationAnUnclearTryInANetworkThatMadeItself(t *testing.T) {
	t.Parallel()
	for what, want := range map[string]string{"its switch is read": "dropped", "its switch is gone": "unclear"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := movedToAPrinter(t)
			y.again() // that takes the password
			id := y.byHand("sw-hand", "10.0.0.50", y.sharedGear(), true)
			y.exec(`UPDATE management_networks SET by_itself = true`)
			if want == "unclear" {
				call(t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
			}
			y.exec(`UPDATE snmp_logins SET entered_at = entered_at + interval '1 second'`)
			y.clock.advance(time.Minute)
			y.tend()
			if s := y.one(`SELECT string_agg(state, ' ' ORDER BY made_at) FROM gear_tries WHERE host(ip) = '10.0.0.2'`); s != want {
				t.Errorf("the tries are %q, want %q", s, want)
			}
		})
	}
}
