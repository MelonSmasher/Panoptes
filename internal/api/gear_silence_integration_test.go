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
)

// A MAC address that belongs to gear already read over SNMPv3 appears somewhere else.
// Its silent day mustn't let a community string go to the other address.
func TestIntegrationSilenceDoesNotOfferACommunityString(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		SELECT 'acme', 'core', 'Core', '192.0.2.10', site_id, 'lan', eye_id FROM eyes WHERE org_id = 'acme' AND eye_id = 'east'`)
	p.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'core', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	p.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs)
		VALUES ('acme', 'core', $1, $1, '{00:00:5e:00:53:11}')`, p.clock.now())
	p.exec(`INSERT INTO infrastructure_silent_days (org_id, infrastructure_device_id, day, at, reason)
		VALUES ('acme', 'core', $1::timestamptz::date, $1, 'sweep')`, p.clock.now())
	ctx := t.Context()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	check := tender{tx: tx, org: "acme", at: p.clock.now()}
	candidate := func(mac string) *find {
		return &find{Gear: &apiv1.Gear{V2C: &apiv1.Gear_V2C{IpAddress: "192.0.2.51", Mac: mac}}}
	}
	for mac, want := range map[string]int{"00:00:5e:00:53:11": 0, "00:00:5e:00:53:12": 1} {
		got, err := check.notForUs(ctx, &gearNetwork{space: "lan"}, []*find{candidate(mac)})
		if err != nil || len(got) != want {
			t.Errorf("for %s, %d offers, want %d: %v", mac, len(got), want, err)
		}
	}
}

// unheard is what ingest writes down when the eye has asked a first look in vain, from one time to another.
func (y *yard) unheard(ip string, from, to int) {
	y.t.Helper()
	for n := from; n <= to; n++ {
		y.exec(`INSERT INTO collection_runs (org_id, eye_id, snapshot_id, started_at, completed_at, received_at, method, target_kind, target, config_version, complete, errors, rows, counted_from, counted_until)
			SELECT org_id, eye_id, try_id || '-' || $2::text, made_at, made_at, made_at, 'snmp_system', 'device', try_id, 1, false, '[{"code": "timeout", "message": "nobody"}]', 0, made_at, made_at FROM gear_tries WHERE host(ip) = $1 AND state = 'trying'`, ip, fmt.Sprint(n))
	}
}

// second adds another login to the network, with the same user and another encryption, and returns which of the two a first look has.
func (y *yard) second() func(ip string) string {
	y.t.Helper()
	other := longV3()
	other.GetUser().PrivProtocol = "aes256"
	id := call(y.t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Core", Access: other}).GetLogin().GetLoginId()
	set := y.settings("10.0.0.0/24")
	set.LoginIds = append(set.LoginIds, id)
	call(y.t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
	return func(ip string) string {
		y.t.Helper()
		d := y.tried()[ip]
		if d == nil {
			return "none"
		}
		return map[string]string{"SNMP_PRIV_PROTOCOL_AES256": "Core", "SNMP_PRIV_PROTOCOL_AES128": "Gear"}[d.GetCredentials().GetUser().GetPrivProtocol().String()]
	}
}

// Something answers the question for its engine, and says nothing to the login that it gets. That can be one with another encryption, so it gets the
// next one, and after the last the first again. Each answer to the question for its engine is good for one turn.
func TestIntegrationTheNextLoginAfterSilence(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	y := newYard(t)
	gets := y.second()
	y.exec(`UPDATE management_networks SET reads_since = $1`, y.clock.now())
	y.there(1, ip, true)
	is := func(what, login string) {
		t.Helper()
		y.tend()
		if got := gets(ip); got != login {
			t.Errorf("%s, it gets %s, want %s", what, got, login)
		}
	}
	says := func(what string, state apiv1.GearState, why string, person bool) {
		t.Helper()
		y.again()
		if g := y.gear(ip); g.GetState() != state || g.GetWhy() != why || g.GetNeedsPerson() != person {
			t.Errorf("%s: %v because %q, for a person: %v, want %v because %q, %v", what, g.GetState(), g.GetWhy(), g.GetNeedsPerson(), state, why, person)
		}
	}
	const waits, silent = apiv1.GearState_GEAR_STATE_WAITS, apiv1.GearState_GEAR_STATE_UNREACHABLE
	for day := 1; day <= maxSilent; day++ {
		y.answers(ip, engineNo(1))
		is("first", "Gear")
		y.unheard(ip, 1, eyeAsks-1)
		y.clock.advance(4 * time.Minute)
		is("the eye still asks", "Gear")
		y.unheard(ip, eyeAsks, eyeAsks)
		is("it has asked for the last time", "none")
		if day == 1 {
			says("after the first login", waits, "it hasn't answered with the login Gear, so Core is next", false)
		}
		y.clock.advance(betweenTries - time.Minute)
		is("right after that", "none")
		y.clock.advance(time.Minute)
		is("five minutes later", "Core")
		y.clock.advance(4 * time.Minute)
		y.unheard(ip, 1, eyeAsks)
		is("after the last one", "none")
		if day == 1 {
			says("after both", silent, "it hasn't answered with the logins Gear and Core", false)
		}
		y.clock.advance(time.Hour)
		is("before it has said again who it is", "none")
		y.clock.advance(24 * time.Hour)
	}
	// Each has had three turns. From then on, it's one after a day, and then one a week.
	y.answers(ip, engineNo(1))
	is("after three days, and a day since", "Gear")
	y.unheard(ip, 1, eyeAsks)
	y.clock.advance(4 * time.Minute)
	is("after that one", "none")
	y.clock.advance(betweenTries)
	is("and the other one", "Core")
	y.unheard(ip, 1, eyeAsks)
	y.clock.advance(4 * time.Minute)
	is("after both", "none")
	y.clock.advance(3 * 24 * time.Hour)
	y.answers(ip, engineNo(1))
	is("within the week", "none")
	says("then", silent, "it answers when it's asked who it is, and not once it gets the logins Gear and Core", true)
	if n := y.one(`SELECT string_agg(l.name || ' ' || t.n, ', ' ORDER BY l.name) FROM snmp_logins l JOIN (SELECT login_id, count(*) AS n FROM gear_tries WHERE state = 'silent' GROUP BY 1) t USING (login_id)`); n != "Core 4, Gear 4" {
		t.Errorf("it was silent with %s", n)
	}
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("silence has paused %v", p)
	}
}

// If the eye doesn't say how it went, that's waited for as long as before.
func TestIntegrationNoWordAboutATry(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	y := newYard(t)
	gets := y.second()
	y.exec(`UPDATE management_networks SET reads_since = $1`, y.clock.now())
	y.there(1, ip, true)
	y.answers(ip, engineNo(1))
	for _, step := range []struct {
		wait time.Duration
		want string
	}{{0, "Gear"}, {answerWithin - time.Minute, "Gear"}, {2 * time.Minute, "none"}, {betweenTries, "Core"}} {
		y.clock.advance(step.wait)
		if y.tend(); gets(ip) != step.want {
			t.Errorf("%v later, it gets %s, want %s", step.wait, gets(ip), step.want)
		}
	}
}

// Most gear of a maker takes one login, and gear of another maker the other one. So new gear gets the one first that's usual for its maker.
func TestIntegrationTheUsualLoginOfAMakerFirst(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	gets := y.second()
	y.press(y.list())
	other := func(n int) string { return fmt.Sprintf("\x80\x00\x01\x02\x04gear-%d", n) }
	// Without the first bit, its first bytes are no maker's.
	made := func(n int) string { return fmt.Sprintf("switch-%d", n) }
	for n, engine := range map[int]string{1: engineNo(1), 2: other(2), 6: made(6)} {
		y.there(n, homeOf(n), true)
		y.answers(homeOf(n), engine)
	}
	y.tend()
	for _, n := range []int{1, 2, 6} {
		y.says(n, homeOf(n), homeOf(n))
	}
	y.tend()
	y.read("one of each", "ap-1 10.0.0.1", "ap-2 10.0.0.2", "ap-6 10.0.0.6")
	y.exec(`UPDATE infrastructure_snmp s SET login_id = l.login_id FROM snmp_logins l, infrastructure_devices d WHERE l.name = 'Core' AND d.infrastructure_device_id = s.infrastructure_device_id AND d.name IN ('ap-2', 'ap-6')`)
	for n, engine := range map[int]string{3: engineNo(3), 4: other(4), 5: strings.Replace(other(5), "\x02", "\x03", 1), 7: made(7)} {
		y.there(n, homeOf(n), true)
		y.answers(homeOf(n), engine)
	}
	y.tend()
	for n, want := range map[int]string{3: "Gear", 4: "Core", 5: "Gear", 7: "Gear"} {
		if got := gets(homeOf(n)); got != want {
			t.Errorf("new gear %d gets %s first, want %s", n, got, want)
		}
	}
}

// Several eyes can get an answer on one day, and several logins can be of one user. So each of them gets no more than two turns a day.
func TestIntegrationTwoRoundsADay(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	y := newYard(t)
	gets := y.second()
	y.exec(`UPDATE management_networks SET reads_since = $1`, y.clock.now())
	y.there(1, ip, true)
	for n, step := range []struct {
		wait  time.Duration
		wants []string
	}{{0, []string{"Gear", "Core"}}, {2 * time.Hour, []string{"Gear", "Core"}}, {2 * time.Hour, []string{"none"}}, {20 * time.Hour, []string{"Gear", "Core"}}} {
		y.clock.advance(step.wait)
		y.answers(ip, engineNo(1))
		for _, want := range step.wants {
			if y.tend(); gets(ip) != want {
				t.Errorf("round %d: it gets %s, want %s", n+1, gets(ip), want)
			}
			y.ends(ip, "silent")
			y.clock.advance(betweenTries + time.Minute)
		}
	}
}

// It says nothing to one login and turns down the other one. The list says so while it waits for its next turn.
func TestIntegrationSilenceAndThenARefusal(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	y := newYard(t)
	gets := y.second()
	y.exec(`UPDATE management_networks SET reads_since = $1`, y.clock.now())
	y.there(1, ip, true)
	y.answers(ip, engineNo(1))
	for _, step := range [][2]string{{"Gear", "silent"}, {"Core", "refused"}} {
		if y.tend(); gets(ip) != step[0] {
			t.Errorf("it gets %s, want %s", gets(ip), step[0])
		}
		y.ends(ip, step[1])
		y.clock.advance(betweenTries + time.Minute)
	}
	y.tend()
	y.again()
	if g := y.gear(ip); gets(ip) != "none" || g.GetState() != apiv1.GearState_GEAR_STATE_UNREACHABLE || g.GetWhy() != "it hasn't answered with the login Gear" || g.GetNextTryAt() == nil {
		t.Errorf("it gets %s, and it's %v because %q, until %v", gets(ip), g.GetState(), g.GetWhy(), g.GetNextTryAt().AsTime())
	}
}

// What's to be handed over says nothing to the login that it's read with. Each of the others gets a turn before any gets a second one, and three in
// vain are enough once all have had one. If somebody enters a login anew, it hasn't had one.
func TestIntegrationAHandOverTriesEachLogin(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.3"
	for name, test := range map[string]struct {
		others []string
		anew   int // after how many tries somebody enters the network's first login anew
		want   string
	}{
		"two logins":                    {others: []string{"second"}, want: "second gear second"},
		"two, and one is entered anew":  {others: []string{"second"}, anew: 2, want: "second gear gear second"},
		"five logins, and each has one": {others: []string{"second", "third", "fourth", "fifth"}, want: "second gear third fourth fifth"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			set := y.settings("10.0.0.0/24")
			first := set.GetLoginIds()[0]
			for _, user := range test.others {
				own := longV3()
				own.GetUser().Name = user
				set.LoginIds = append(set.LoginIds, call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: user, Access: own}).GetLogin().GetLoginId())
			}
			call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
			y.clock.advance(time.Minute) // a press only counts for the network as it was then
			y.handsOver(&apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: set.GetLoginIds()[1]}}, 3, 3)
			var got []string
			for n := 1; n <= 7; n++ {
				d := y.tried()[ip]
				if d == nil {
					break
				}
				got = append(got, d.GetCredentials().GetUser().GetName())
				y.ends(ip, "silent")
				if n == test.anew {
					y.again()
					anew := longV3()
					anew.GetUser().AuthPassphrase += ", anew"
					call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: first, Name: "Gear", Access: anew})
				}
				y.clock.advance(betweenTries + time.Minute)
				y.answers(ip, engineNo(3))
				y.tend()
			}
			if s := strings.Join(got, " "); s != test.want {
				t.Errorf("it gets %s, want %s", s, test.want)
			}
			y.again()
			if g := y.gear(ip); g.GetHandOverKey() == "" || !strings.Contains(g.GetWhy(), "it hasn't answered with the login") {
				t.Errorf("then it's %q, and it can be handed over again: %v", g.GetWhy(), g.GetHandOverKey() != "")
			}
		})
	}
}

// A network has two logins with SNMPv3, and a community string that it sends by itself. The first login is held back, because many have refused it, or it's
// paused. A new switch gets the second one and says nothing to it. The community string can be read by anybody on the way, so it still waits: the switch
// may well take the first login, which it hasn't had yet.
func TestIntegrationACommunityStringWaitsForAHeldLogin(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.6"
	for _, what := range []string{"nothing holds it back", "many have refused it", "it's paused"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.second()
			set := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()[0].GetSettings()
			set.LoginIds = append(set.LoginIds, call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Open", Access: v2c("for reading", nil)}).GetLogin().GetLoginId())
			set.ReadV2CByItself = true
			call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
			now := y.clock.now()
			y.exec(`UPDATE management_networks SET reads_since = $1`, now)
			switch what {
			case "many have refused it":
				for n := 11; n <= 15; n++ {
					at := fmt.Sprintf("10.0.0.%d", n)
					y.there(n, at, true)
					y.refusedAt(n, at, now)
				}
				// They have done so before, so that pauses nothing.
				y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at, put_away)
					SELECT org_id, 'before-' || try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at - interval '1 day', ended_at - interval '1 day', true FROM gear_tries`)
			case "it's paused":
				y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, y.id, y.login, now, now.Add(time.Hour))
			}
			y.there(6, ip, true)
			y.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen)
				VALUES ('acme', 'east', 'eno2', 'lldp', 'sw-new', '1', '00:00:5e:00:06:01', 'sw-new', '{bridge}', ARRAY[$1::inet], $2, $2)`, ip, now)
			had := func() string {
				return y.one(`SELECT coalesce(string_agg(l.name, ' ' ORDER BY t.made_at), '') FROM gear_tries t JOIN snmp_logins l USING (org_id, login_id) WHERE host(t.ip) = $1`, ip)
			}
			open := func() bool {
				return slices.ContainsFunc(y.east.config().GetInfrastructureDevices(), func(d *enrollv1.InfrastructureDevice) bool {
					return d.GetCredentials().GetCommunity() != nil
				})
			}
			// silent has it say nothing to what it's tried with now.
			silent := func() {
				y.answers(ip, engineNo(6))
				y.tend()
				y.unheard(ip, 1, eyeAsks)
				y.clock.advance(betweenTries + time.Minute)
				y.tend()
			}
			silent()
			if what == "nothing holds it back" {
				if open() {
					t.Error("the community string goes out after the first login")
				}
				y.clock.advance(betweenTries)
				silent()
				if !open() || had() != "Gear Core Open" && had() != "Gear Core" {
					t.Errorf("after both, the community string goes out: %v, tried are %q", open(), had())
				}
				return
			}
			if had() != "Core" {
				t.Fatalf("tried are %q", had())
			}
			if open() {
				t.Error("the community string goes out, and the switch hasn't had the first login yet")
			}
			if g := y.gear(ip); g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || g.GetNextTryAt() == nil || g.GetNextTryAt().AsTime().After(now.Add(time.Hour)) {
				t.Errorf("the list says %v", g)
			}
			y.clock.advance(time.Hour)
			silent()
			if had() != "Core Gear" && had() != "Core Gear Open" || !open() {
				t.Errorf("after both, the community string goes out: %v, tried are %q", open(), had())
			}
		})
	}
}
