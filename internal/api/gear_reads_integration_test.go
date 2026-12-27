//go:build integration

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// yard is an organization with a management network, 10.0.0.0/24, whose gear can be read by itself.
type yard struct {
	*fixture
	east  *keyedEye
	admin *browser
	s     apiv1connect.InfrastructureServiceClient
	id    string
	login string
}

func newYard(t *testing.T, edit ...func(*Config)) *yard {
	t.Helper()
	return newYardOn(t, dbtest.New(t), edit...)
}

func newYardOn(t *testing.T, d *dbtest.DB, edit ...func(*Config)) *yard {
	t.Helper()
	f := newFixtureOn(t, d.App, append([]func(*Config){withKey(t), keepsSecrets(t), func(c *Config) { c.ReadsGear = true }}, edit...)...)
	f.networks()
	y := &yard{fixture: f, east: f.enrolled("acme", "east"), admin: f.as("acme-admin")}
	f.exec(`UPDATE eye_keys SET approved = true`)
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.250', 24, true, false, now())`)
	y.s = y.admin.infrastructure()
	y.login = call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: longV3()}).GetLogin().GetLoginId()
	y.id = call(t, y.s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: y.settings("10.0.0.0/24")}).GetNetwork().GetManagementNetworkId()
	return y
}

// longV3 is a login whose passphrases nobody can guess.
func longV3() *apiv1.SnmpAccess {
	a := v3("gear")
	a.GetUser().AuthPassphrase, a.GetUser().PrivPassphrase = hush+" and quite long", hush+" and longer still"
	return a
}

func (y *yard) settings(cidr string) *apiv1.ManagementNetworkSettings {
	return &apiv1.ManagementNetworkSettings{Cidr: cidr, AddressSpaceId: "lan", LoginIds: []string{y.login}, EyeIds: []string{"east"}}
}

// macs are the ports of a device by its number, and its own address is the first one.
func macs(n int) string {
	return fmt.Sprintf("{00:00:5e:00:%02x:01,00:00:5e:00:%02x:02,00:00:5e:00:%02x:03}", n, n, n)
}

func engineNo(n int) string { return fmt.Sprintf("\x80\x00\x7e\xd9\x04gear-%d", n) }

// there puts a device at an address, as the network shows it, and says whether something strong says that it's gear.
func (y *yard) there(n int, ip string, strong bool) {
	y.t.Helper()
	id, mac := fmt.Sprintf("dev-%d", n), fmt.Sprintf("00:00:5e:00:%02x:01", n)
	now := y.clock.now()
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, 'hq', $2, $2, $2, $2) ON CONFLICT DO NOTHING`, id, now)
	if strong {
		y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, 'WAP', 'WAP', 0.85, 'r', '{}', 1, $2) ON CONFLICT DO NOTHING`, id, now)
	}
	y.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE closed_at IS NULL AND (device_id = $1 OR ip = $3)`, id, now, ip)
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', $1, 'lan', $2, $3::text::macaddr, $4, 1, $5, $5, $5, '15 minutes', '[]')`, id+" "+ip+" "+now.Format(time.RFC3339Nano), ip, mac, id, now)
}

// answers says that something at an address has answered the question for its engine.
func (y *yard) answers(ip, engine string) {
	y.t.Helper()
	now := y.clock.now()
	y.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', $1, 'east', $2, 3, $3, $4, $4)
		ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET engine_id = EXCLUDED.engine_id, started_at = EXCLUDED.started_at, answered_at = EXCLUDED.answered_at`, ip, []byte(engine), now.Add(-time.Hour), now)
}

func (y *yard) tend() {
	y.t.Helper()
	if err := y.srv.TendGear(context.WithoutCancel(y.t.Context())); err != nil {
		y.t.Fatal(err)
	}
}

func (y *yard) list() *apiv1.ListGearResponse {
	y.t.Helper()
	return call(y.t, y.s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: y.id})
}

// gear is one of the list, by one of its addresses, or an empty one.
func (y *yard) gear(ip string) *apiv1.Gear {
	y.t.Helper()
	for _, g := range y.list().GetGear() {
		if slices.Contains(g.GetIpAddresses(), ip) {
			return g
		}
	}
	return &apiv1.Gear{}
}

// press chooses all of a list as it's ticked, apart from these addresses, which are the other way round.
func (y *yard) press(list *apiv1.ListGearResponse, but ...string) *apiv1.ReadGearResponse {
	y.t.Helper()
	return call(y.t, y.s.ReadGear, y.pressing(list, but...))
}

func (y *yard) pressing(list *apiv1.ListGearResponse, but ...string) *apiv1.ReadGearRequest {
	req := &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: list.GetNetworkRevision()}
	for _, g := range list.GetGear() {
		if g.GetKey() != "" {
			req.Choices = append(req.Choices, &apiv1.ReadGearRequest_Choice{Key: g.GetKey(), Read: g.GetTicked() != slices.Contains(but, g.GetIpAddresses()[0])})
		}
	}
	return req
}

func (y *yard) state(what, ip string, want apiv1.GearState, why string) {
	y.t.Helper()
	if g := y.gear(ip); g.GetState() != want || !strings.Contains(g.GetWhy(), why) || (why == "") != (g.GetWhy() == "") {
		y.t.Errorf("%s: what's at %s is %v, because %q, want %v, because of %q", what, ip, g.GetState(), g.GetWhy(), want, why)
	}
}

// tried are the first looks in the eye's config, by address, each with its engine.
func (y *yard) tried() map[string]*enrollv1.InfrastructureDevice {
	y.t.Helper()
	all := map[string]*enrollv1.InfrastructureDevice{}
	for _, d := range y.east.config().GetInfrastructureDevices() {
		if d.GetFirstLook() {
			ip := d.GetIp()
			all[fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])] = d
		}
	}
	return all
}

func (y *yard) tries(what string, want ...string) {
	y.t.Helper()
	var got []string
	for ip, d := range y.tried() {
		got = append(got, ip)
		if d.GetCredentials().GetUser().GetName() != "gear" || len(d.GetEngineId()) == 0 {
			y.t.Errorf("%s: the try at %s is for the engine %x, with the user %q", what, ip, d.GetEngineId(), d.GetCredentials().GetUser().GetName())
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		y.t.Errorf("%s: the eye tries %v, want %v", what, got, want)
	}
}

// says is what ingest writes down when the device with a number has answered a first look at an address.
func (y *yard) says(n int, ip string, own ...string) {
	y.t.Helper()
	now := y.clock.now()
	y.exec(`UPDATE gear_tries SET answered_at = $2, system_name = $3, boots = 3, started_at = $4, units_at = $2, interfaces_at = $2, addresses_at = $2, serial_numbers = ARRAY[$5::text], port_macs = $6::text::macaddr[], own_addresses = $7::text[]::inet[]
		WHERE ip = $1 AND state = 'trying'`, ip, now, fmt.Sprintf("ap-%d", n), now.Add(-time.Hour), fmt.Sprintf("SN%d", n), macs(n), append([]string{}, own...))
}

// ends is what ingest writes down when a first look has gone wrong.
func (y *yard) ends(ip, state string) {
	y.t.Helper()
	y.exec(`UPDATE gear_tries SET state = $2, ended_at = $3 WHERE ip = $1 AND state = 'trying'`, ip, state, y.clock.now())
}

// read are the devices that are read because of the network, and where.
func (y *yard) read(what string, want ...string) {
	y.t.Helper()
	rows, err := y.pool.Query(y.t.Context(), `SELECT name || ' ' || host(address) || CASE WHEN displaced_at IS NOT NULL THEN ' displaced' WHEN poller_eye_id IS NULL THEN ' by nobody' ELSE '' END FROM infrastructure_devices WHERE by_network ORDER BY name`)
	if err != nil {
		y.t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			y.t.Fatal(err)
		}
		got = append(got, line)
	}
	if !slices.Equal(got, want) {
		y.t.Errorf("%s: read are %q, want %q", what, got, want)
	}
}

// questions are the causes of the questions that people were asked, in order.
func (y *yard) questions() (causes []string) {
	y.t.Helper()
	for _, e := range call(y.t, y.admin.events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"gear.question"}}).GetEvents() {
		causes = append(causes, e.GetGearQuestion().GetCause())
	}
	slices.Reverse(causes)
	return causes
}

// Whoever has no network yet has to know as well, before anything is made for it.
func TestIntegrationWhetherGearIsReadIsSaidWithoutANetwork(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		y := newYard(t, func(c *Config) { c.ReadsGear = on })
		call(t, y.s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: y.id})
		if got := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}); len(got.GetNetworks()) != 0 || got.GetReadsGear() != on {
			t.Errorf("with ReadsGear %v, it says %v", on, got)
		}
	}
}

// While it's switched off, nobody can press, and nothing goes out by itself.
func TestIntegrationGearIsOnlyListedWhileItsOff(t *testing.T) {
	t.Parallel()
	y := newYard(t, func(c *Config) { c.ReadsGear = false })
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	list := y.list()
	if g := list.GetGear()[0]; list.GetCanRead() || list.GetCannotRead() == "" || g.GetKey() != "" || g.GetTicked() {
		t.Errorf("the list says that it can be read: %v", list)
	}
	refused(t, "a press", y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: list.GetNetworkRevision()}, connect.CodeFailedPrecondition, "only lists")
	y.exec(`UPDATE management_networks SET reads_since = now()`)
	y.tend()
	y.tries("switched off")
}

// Nothing is read before the first press. That reads what was ticked, and after it, only what's surely gear is read by
// itself. What wasn't ticked stays out.
func TestIntegrationGearIsReadAfterThePress(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.there(2, "10.0.0.2", true)
	y.there(3, "10.0.0.3", false)
	y.there(4, "10.0.0.4", true) // which doesn't answer over SNMPv3
	for n := 1; n <= 3; n++ {
		y.answers(fmt.Sprintf("10.0.0.%d", n), engineNo(n))
	}
	y.exec(`UPDATE engine_answers SET engine_id = '\x8000000901020304' WHERE ip = '10.0.0.3'`) // Cisco's number, and nothing else says so
	for range 3 {
		y.tend()
		y.clock.advance(time.Hour)
	}
	y.tries("before the press")
	list := y.list()
	for ip, want := range map[string]struct {
		group  apiv1.GearGroup
		ticked bool
	}{"10.0.0.1": {apiv1.GearGroup_GEAR_GROUP_SURE, true}, "10.0.0.3": {apiv1.GearGroup_GEAR_GROUP_MAYBE, false}, "10.0.0.4": {apiv1.GearGroup_GEAR_GROUP_NOT_NOW, false}} {
		if g := y.gear(ip); g.GetGroup() != want.group || g.GetTicked() != want.ticked || (g.GetKey() == "") != (want.group == apiv1.GearGroup_GEAR_GROUP_NOT_NOW) {
			t.Errorf("%s is in %v, ticked: %v, with the key %q, want %v", ip, g.GetGroup(), g.GetTicked(), g.GetKey(), want)
		}
	}
	y.clock.advance(24 * time.Hour)
	for n := 1; n <= 3; n++ {
		y.exec(`UPDATE engine_answers SET answered_at = $1`, y.clock.now())
	}
	if _, err := y.s.ReadGear(t.Context(), connect.NewRequest(y.pressing(list))); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "your password again") {
		t.Errorf("a press without a password: %v", err)
	}
	y.admin = y.as("acme-admin")
	y.s = y.admin.infrastructure()

	resp := y.press(list, "10.0.0.2")
	if resp.GetReading() != 1 || len(resp.GetChanged()) != 0 || resp.GetNow().GetGoesOn().GetSince() == nil {
		t.Errorf("the press says %v", resp)
	}
	y.tries("after the press", "10.0.0.1")
	if e := y.tried()["10.0.0.1"].GetEngineId(); string(e) != engineNo(1) {
		t.Errorf("it's for the engine %q", e)
	}
	y.state("being tried", "10.0.0.1", apiv1.GearState_GEAR_STATE_TRYING, "")
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.read("once it has answered", "ap-1 10.0.0.1")
	y.tries("once it has answered")
	if all := y.east.config().GetInfrastructureDevices(); len(all) != 1 || all[0].GetFirstLook() || all[0].GetCredentials().GetUser().GetName() != "gear" {
		t.Errorf("the eye reads %v", all)
	}
	y.state("read", "10.0.0.1", apiv1.GearState_GEAR_STATE_READ, "")

	// Days later, there's more.
	for range 3 {
		y.clock.advance(24 * time.Hour)
		y.exec(`UPDATE engine_answers SET answered_at = $1`, y.clock.now())
		y.tend()
	}
	y.tries("what wasn't ticked, and what's only maybe gear")
	y.state("not ticked", "10.0.0.2", apiv1.GearState_GEAR_STATE_NOT_WANTED, "isn't to be read")
	y.there(5, "10.0.0.5", true)
	y.answers("10.0.0.5", engineNo(5))
	y.tend()
	y.tries("a new one", "10.0.0.5")

	// It stays out at another address too. Somebody can still have it read.
	y.there(2, "10.0.0.22", true)
	y.answers("10.0.0.22", engineNo(2))
	y.tend()
	y.tries("the one that wasn't ticked, elsewhere", "10.0.0.5")
	y.admin = y.as("acme-admin")
	y.s = y.admin.infrastructure()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear("10.0.0.22").GetKey(), Read: true}}})
	y.tries("after all", "10.0.0.22", "10.0.0.5")
}

// What was shown is what's read.
func TestIntegrationThePressIsForWhatWasShown(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.1", engineNo(1))
	y.answers("10.0.0.2", engineNo(2))
	list := y.list()
	y.answers("10.0.0.2", engineNo(7)) // another engine
	y.there(3, "10.0.0.3", true)       // and one more
	y.answers("10.0.0.3", engineNo(3))
	resp := y.press(list)
	if len(resp.GetChanged()) != 2 {
		t.Errorf("%d have changed: %v", len(resp.GetChanged()), resp.GetChanged())
	}
	y.tend()
	y.tries("what was shown", "10.0.0.1")
	y.state("another engine", "10.0.0.2", apiv1.GearState_GEAR_STATE_WAITS, "wasn't in the list")
	y.press(y.list())
	y.tries("after another look", "10.0.0.1", "10.0.0.2", "10.0.0.3")

	// The network isn't what somebody has looked at any more.
	list = y.list()
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: y.settings("10.0.0.0/23")})
	refused(t, "a press for another network", y.s.ReadGear, y.pressing(list), connect.CodeAborted, "look at the list again")
	y.there(4, "10.0.1.4", true)
	y.answers("10.0.1.4", engineNo(4))
	y.tend()
	if y.tried()["10.0.1.4"] != nil {
		t.Error("a larger network goes on by itself before anybody has looked at it")
	}
}

// Whatever stops being so while a login is being tried ends the try, and the login leaves the eye's config.
func TestIntegrationATryEndsWithItsReason(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"two have the address":     `UPDATE bindings SET contested = true WHERE closed_at IS NULL`,
		"a virtual address":        `UPDATE bindings SET device_id = NULL WHERE closed_at IS NULL`,
		"an exclusion":             `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '10.0.0.1/32')`,
		"the eye is shut out":      `UPDATE eye_keys SET approved = false`,
		"another eye's network":    `DELETE FROM management_network_eyes`,
		"without its login":        `DELETE FROM management_network_logins`,
		"others were entered":      `UPDATE snmp_logins SET entered_at = entered_at + interval '1 second'`,
		"an eye has the address":   `INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`,
		"nobody knows who's there": `INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ('acme', 'lan', '10.0.0.1', now(), now(), now())`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.there(1, "10.0.0.1", true)
			y.answers("10.0.0.1", engineNo(1))
			y.press(y.list())
			y.tries("at first", "10.0.0.1")
			y.exec(change)
			if name == "an eye has the address" {
				y.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.0.1', 24, true, false, now())`)
			}
			y.tend()
			var state string
			if err := y.pool.QueryRow(t.Context(), `SELECT state FROM gear_tries ORDER BY made_at LIMIT 1`).Scan(&state); err != nil || state != "dropped" {
				t.Errorf("the try is %s: %v", state, err)
			}
			if name != "others were entered" { // those are tried in a few minutes
				y.clock.advance(time.Hour)
				y.tend()
			}
			y.tries("after that")
		})
	}
}

// A login that a device has turned down isn't tried on it again. If many turn it down, it isn't tried on anything new for a
// while, and what's read already goes on.
func TestIntegrationALoginThatIsTurnedDown(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(100, "10.0.0.100", true)
	y.answers("10.0.0.100", engineNo(100))
	y.press(y.list())
	y.says(100, "10.0.0.100")
	y.tend()
	all := func(from, to int) {
		for n := from; n <= to; n++ {
			ip := fmt.Sprintf("10.0.0.%d", n)
			y.there(n, ip, true)
			y.answers(ip, engineNo(n))
		}
	}
	all(1, 4)
	y.tend()
	for n := 1; n <= 4; n++ {
		y.ends(fmt.Sprintf("10.0.0.%d", n), "refused")
	}
	y.tend()
	y.state("turned down", "10.0.0.1", apiv1.GearState_GEAR_STATE_REFUSED, "refused every login")
	for range 3 {
		y.clock.advance(10 * time.Minute)
		y.answers("10.0.0.1", engineNo(1001)) // another engine ID doesn't make it another device
		y.tend()
	}
	y.tries("four have turned it down")
	if n := len(y.list().GetPaused()); n != 0 {
		t.Errorf("%d logins are paused after four", n)
	}
	all(5, 5)
	y.tend()
	y.ends("10.0.0.5", "refused")
	y.tend()
	all(6, 6)
	y.tend()
	y.tries("five have")
	paused := y.list().GetPaused()
	if len(paused) != 1 || paused[0].GetRefusedBy() != 5 || paused[0].GetUntil().AsTime().Sub(paused[0].GetSince().AsTime()) != time.Hour {
		t.Fatalf("paused are %v", paused)
	}
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() == nil {
		t.Errorf("what's read already isn't any more: %v", d)
	}
	if q := y.questions(); !slices.Contains(q, "paused") || !slices.Contains(q, "refused") {
		t.Errorf("people were asked %v", q)
	}
	y.admin = y.as("acme-admin")
	y.s = y.admin.infrastructure()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), TryAgainLoginIds: []string{y.login}})
	y.tries("somebody wants it tried again", "10.0.0.6")

	// Entering others for the login has it tried on all of them.
	y.clock.advance(time.Hour)
	others := longV3()
	others.GetUser().AuthPassphrase += ", and another one"
	y.again() // that takes the password
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: others})
	for n := 1; n <= 6; n++ {
		y.answers(fmt.Sprintf("10.0.0.%d", n), engineNo(n))
	}
	y.tend()
	y.clock.advance(10 * time.Minute)
	y.tend()
	if n := len(y.tried()); n != 5 {
		t.Errorf("with other passphrases, %d are tried at once", n)
	}
}

// The pause gets longer each time, until the login has worked.
func TestIntegrationPausesGetLonger(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	n := 0
	for _, want := range []time.Duration{time.Hour, 4 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		for range 5 {
			n++
			ip := fmt.Sprintf("10.0.0.%d", n)
			y.there(n, ip, true)
			y.answers(ip, engineNo(n))
		}
		y.tend()
		for i := n - 4; i <= n; i++ {
			y.ends(fmt.Sprintf("10.0.0.%d", i), "refused")
		}
		y.tend()
		paused := y.list().GetPaused()
		if len(paused) != 1 || paused[0].GetUntil().AsTime().Sub(paused[0].GetSince().AsTime()) != want {
			t.Fatalf("after %d, paused are %v, want %v", n, paused, want)
		}
		y.clock.advance(want + time.Minute)
	}
}

// Of two with one engine ID, one waits an hour at most. What's read already never does.
func TestIntegrationOneEngineAtATime(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.1", engineNo(1))
	y.answers("10.0.0.2", engineNo(1))
	y.press(y.list())
	if n := len(y.tried()); n != 1 {
		t.Fatalf("%d are tried at once", n)
	}
	first := "10.0.0.1"
	if y.tried()[first] == nil {
		first = "10.0.0.2"
	}
	second := map[string]string{"10.0.0.1": "10.0.0.2", "10.0.0.2": "10.0.0.1"}[first]
	y.says(map[string]int{"10.0.0.1": 1, "10.0.0.2": 2}[first], first)
	y.tend()
	y.tries("once the first one is read", second)
	y.says(map[string]int{"10.0.0.1": 1, "10.0.0.2": 2}[second], second)
	y.tend()
	y.read("two that were restored from one configuration", "ap-1 10.0.0.1", "ap-2 10.0.0.2")
}

// A router with many addresses is read once, at one of them.
func TestIntegrationARouterWithManyAddresses(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	own := []string{}
	for i := range 30 {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		own = append(own, ip)
		if i == 0 {
			y.there(1, ip, true)
		} else {
			y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
				VALUES ('acme', $1, 'lan', $1::text::inet, '00:00:5e:00:01:01', 'dev-1', 1, $2, $2, $2, '15 minutes', '[]')`, ip, y.clock.now())
		}
		y.answers(ip, engineNo(1))
	}
	y.press(y.list())
	y.tries("one at a time", "10.0.0.1")
	y.says(1, "10.0.0.1", own...)
	y.tend()
	for range 3 {
		y.clock.advance(time.Hour)
		y.tend()
	}
	y.tries("it's read")
	y.read("it's read", "ap-1 10.0.0.1")
}

// A power cut shuffles the addresses of the access points. Each is found again by its hardware, with its history, and none
// is taken for another.
func TestIntegrationAccessPointsChangePlaces(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n := 1; n <= 3; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.press(y.list())
	for n := 1; n <= 3; n++ {
		y.says(n, fmt.Sprintf("10.0.0.%d", n))
	}
	y.tend()
	y.read("before", "ap-1 10.0.0.1", "ap-2 10.0.0.2", "ap-3 10.0.0.3")
	ids := func() (s string) {
		if err := y.pool.QueryRow(t.Context(), `SELECT string_agg(name || infrastructure_device_id, ' ' ORDER BY name) FROM infrastructure_devices`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	was := ids()

	y.clock.advance(time.Hour)
	at := map[int]string{1: "10.0.0.2", 2: "10.0.0.3", 3: "10.0.0.1"}
	for n, ip := range at {
		y.there(n, ip, true)
		y.answers(ip, engineNo(n+10)) // and each has made up another engine
	}
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now()) // which ingest has seen by the hardware
	y.tend()
	y.tries("each is looked at as if it were new", "10.0.0.1", "10.0.0.2", "10.0.0.3")
	for n, ip := range at {
		y.says(n, ip)
	}
	y.tend()
	y.read("after", "ap-1 10.0.0.2", "ap-2 10.0.0.3", "ap-3 10.0.0.1")
	if now := ids(); now != was {
		t.Errorf("they aren't the same devices: %s, and they were %s", now, was)
	}
	if n := len(y.east.config().GetInfrastructureDevices()); n != 3 {
		t.Errorf("the eye reads %d devices", n)
	}
}

// Two routers have moved, and one of them has another engine since. What's known of how it told whom it reaches was the other one's.
func TestIntegrationAnotherEngineTellsAnew(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n := 1; n <= 2; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.press(y.list())
	for n := 1; n <= 2; n++ {
		y.says(n, fmt.Sprintf("10.0.0.%d", n))
	}
	y.tend()
	y.read("before", "ap-1 10.0.0.1", "ap-2 10.0.0.2")
	y.exec(`INSERT INTO router_states (org_id, infrastructure_device_id, told_until, shown) SELECT org_id, infrastructure_device_id, $1, true FROM infrastructure_devices`, y.clock.now())

	y.clock.advance(time.Hour)
	for n, engine := range map[int]string{1: engineNo(11), 2: engineNo(2)} {
		ip := fmt.Sprintf("10.0.0.1%d", n)
		y.there(n, ip, true)
		y.answers(ip, engine)
	}
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.tend()
	for n := 1; n <= 2; n++ {
		y.says(n, fmt.Sprintf("10.0.0.1%d", n))
	}
	y.tend()
	y.read("after", "ap-1 10.0.0.11", "ap-2 10.0.0.12")
	var known string
	if err := y.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(name, ', ' ORDER BY name), '') FROM router_states JOIN infrastructure_devices USING (org_id, infrastructure_device_id)`).Scan(&known); err != nil {
		t.Fatal(err)
	}
	if known != "ap-2" {
		t.Errorf("it's known how %q told whom they reach, want ap-2 only", known)
	}
}

// A host that passes on our questions to a real switch, and one whose hardware is in doubt: a person has to say what it is.
func TestIntegrationWhatIsInDoubtWaitsForAPerson(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.says(1, "10.0.0.9", "10.0.0.1")
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices`, y.clock.now().Add(time.Minute))
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', '10.0.0.1', 1 FROM infrastructure_devices`)
	y.tend()
	y.read("it passes on our questions", "ap-1 10.0.0.1")
	g := y.gear("10.0.0.9")
	if g.GetState() != apiv1.GearState_GEAR_STATE_UNCLEAR || g.GetLooksLike().GetName() != "ap-1" || !strings.Contains(g.GetWhy(), "looks like ap-1") {
		t.Errorf("it's %v", g)
	}
	if q := y.questions(); !slices.Contains(q, "unclear") {
		t.Errorf("people were asked %v", q)
	}
	for range 3 {
		y.clock.advance(24 * time.Hour)
		y.answers("10.0.0.9", engineNo(1))
		y.exec(`UPDATE infrastructure_state SET answered_at = $1`, y.clock.now())
		y.tend()
	}
	y.tries("nobody has said what it is")
	y.admin = y.as("acme-admin")
	y.s = y.admin.infrastructure()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear("10.0.0.9").GetKey(), Read: true}}})
	y.tries("somebody says that it's one of its own", "10.0.0.9")
	y.says(1, "10.0.0.9", "10.0.0.1")
	y.tend()
	y.read("it's one of its own", "ap-1 10.0.0.1", "ap-1 (10.0.0.9) 10.0.0.9")
}

// A network that's gone, or doesn't name the login any more, takes the login from what was read because of it.
func TestIntegrationWithoutItsNetworkNothingIsRead(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1")
	y.tend()
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() == nil {
		t.Fatalf("it isn't read: %v", d)
	}
	call(t, y.s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: y.id})
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() != nil || d[0].GetWithheldBecause() == "" {
		t.Errorf("without its network, the eye gets %v", d)
	}
}

// Two switches are read, and an administrator says that they're one. One goes on. If the other address still answers, that
// holds, and people are asked about it.
func TestIntegrationWhatAPersonHasMadeOneStaysOne(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.1", engineNo(1))
	y.answers("10.0.0.2", engineNo(2))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.says(2, "10.0.0.2", "10.0.0.2")
	y.tend()
	y.exec(`UPDATE infrastructure_devices d SET device_id = 'dev-' || right(d.name, 1)`)
	y.exec(`UPDATE devices SET kind = 'infrastructure'`)
	member := y.as("acme-member").same()
	if _, err := member.MergeDevices(t.Context(), connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: "dev-1", OtherDeviceId: "dev-2"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("somebody who isn't an administrator stops a switch from being read: %v", err)
	}
	call(t, y.admin.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "dev-1", OtherDeviceId: "dev-2"})
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 {
		t.Errorf("the eye reads %d", len(d))
	}
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices WHERE name = 'ap-1'`, y.clock.now().Add(time.Hour))
	y.clock.advance(10 * time.Minute)
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("the other address answers, and gets no login")
	g := y.gear("10.0.0.2")
	if g.GetState() != apiv1.GearState_GEAR_STATE_READ || !g.GetBothAnswer() || g.GetLooksLike().GetName() != "ap-1" || !strings.Contains(g.GetHelp(), "undo that") {
		t.Errorf("the list says %v", g)
	}
	if q := y.questions(); !slices.Contains(q, "merged") {
		t.Errorf("people were asked %v", q)
	}
	for range 3 {
		y.clock.advance(time.Hour)
		y.answers("10.0.0.2", engineNo(2))
		y.tend()
	}
	y.tries("it isn't tried again and again")
}

// A passphrase that can be guessed takes a tick, whatever the page asks for.
func TestIntegrationAShortPassphraseTakesATick(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	if s := y.list().GetShortLogins(); len(s) != 0 {
		t.Errorf("%v have a short passphrase", s)
	}
	short := longV3()
	short.GetUser().PrivPassphrase = "15 characters.."
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: short})
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	list := y.list()
	if s := list.GetShortLogins(); len(s) != 1 || s[0].GetName() != "Gear" {
		t.Errorf("%v have a short passphrase", s)
	}
	press := y.pressing(list)
	refused(t, "a press without the tick", y.s.ReadGear, press, connect.CodeInvalidArgument, "fewer than 16")
	press.ShortPassphrasesAccepted = true
	call(t, y.s.ReadGear, press)
	y.tries("with it", "10.0.0.1")

	// It can't be walked around by changing the login afterwards.
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: longV3()})
	change := &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: short}
	refused(t, "a short one afterwards", y.s.UpdateSnmpLogin, change, connect.CodeInvalidArgument, "fewer than 16")
	change.ShortPassphrasesAccepted = true
	call(t, y.s.UpdateSnmpLogin, change)
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Another name"})
}

// Somebody who excludes one address of a switch means the switch. It isn't read at another one either, by itself or
// because it was read before, until somebody who has seen that has it read all the same.
func TestIntegrationAnExcludedAddressMeansTheSwitch(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1", "10.0.0.7")
	y.tend()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', '10.0.0.7', 1 FROM infrastructure_devices`)
	set := y.admin.settings()
	stopped := func(cidr string) (s string) {
		for _, x := range call(t, set.PreviewExclusion, &apiv1.PreviewExclusionRequest{Cidr: cidr, AddressSpaceId: "lan"}).GetStopped() {
			s += x.GetSwitch().GetName() + " " + x.GetAddress() + " " + x.GetExcluded() + ";"
		}
		return s
	}
	for cidr, want := range map[string]string{"10.0.0.7": "ap-1 10.0.0.1 10.0.0.7;", "10.0.0.0/30": "ap-1 10.0.0.1 10.0.0.1;", "10.0.0.6/31": "", "10.0.0.9": ""} {
		if got := stopped(cidr); got != want {
			t.Errorf("an exclusion of %s stops %q, want %q", cidr, got, want)
		}
	}
	given := func(what string, want bool) {
		t.Helper()
		if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || (d[0].GetCredentials() != nil) != want {
			t.Errorf("%s: the eye gets %v", what, d)
		}
	}
	call(t, set.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.6/31", AddressSpaceId: "lan"})
	given("a network that it has an address in", true)
	call(t, set.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.7", AddressSpaceId: "lan"})
	given("just this address", false)
	y.state("just this address", "10.0.0.1", apiv1.GearState_GEAR_STATE_LEFT_ALONE, "10.0.0.7 is excluded")
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear("10.0.0.1").GetKey(), Read: true}}})
	given("somebody has it read all the same", true)

	// A new one says at its first look that it has an excluded address.
	call(t, set.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.8", AddressSpaceId: "lan"})
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.says(2, "10.0.0.2", "10.0.0.2", "10.0.0.8")
	y.tend()
	for range 3 {
		y.clock.advance(time.Hour)
		y.answers("10.0.0.2", engineNo(2))
		y.tend()
	}
	y.read("the new one", "ap-1 10.0.0.1")
	y.tries("the new one isn't tried again")
	y.state("the new one", "10.0.0.2", apiv1.GearState_GEAR_STATE_LEFT_ALONE, "10.0.0.8 is excluded")
}

// Ten have answered, and one of them can't be worked on, however often. The other nine are read, and the one is tried again
// in each round without anything else having to wait for it.
func TestIntegrationOneThatFailsHoldsUpNobody(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	broken := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Broken", Access: longV3()}).GetLogin().GetLoginId()
	set := y.settings("10.0.0.0/24")
	set.LoginIds = append(set.LoginIds, broken)
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
	for n := 1; n <= 10; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.press(y.list())
	if n := len(y.tried()); n != 5 {
		t.Errorf("%d are tried at once in one network", n)
	}
	for n := 1; n <= 10; n++ {
		if y.tried()[fmt.Sprintf("10.0.0.%d", n)] == nil {
			y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
				SELECT org_id, 'try-' || $2::text, management_network_id, address_space_id, $1::text::inet, $3::text::macaddr, eye_id, login_id, login_entered_at, $4, pressed, state, made_at FROM gear_tries ORDER BY made_at LIMIT 1`,
				fmt.Sprintf("10.0.0.%d", n), fmt.Sprint(n), fmt.Sprintf("00:00:5e:00:%02x:01", n), []byte(engineNo(n)))
		}
	}
	for n := 1; n <= 10; n++ {
		y.says(n, fmt.Sprintf("10.0.0.%d", n))
	}
	// All of them call themselves the same, too.
	y.exec(`UPDATE gear_tries SET system_name = 'switch'`)
	y.exec(`UPDATE gear_tries SET login_id = $1, login_entered_at = (SELECT entered_at FROM snmp_logins WHERE login_id = $1) WHERE ip = '10.0.0.4'`, broken)
	y.exec(`UPDATE snmp_logins SET credentials = 'nobody can open this' WHERE login_id = $1`, broken)
	for range 3 {
		y.tend()
		var read, names int
		if err := y.pool.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT name) FROM infrastructure_devices WHERE poller_eye_id IS NOT NULL`).Scan(&read, &names); err != nil || read != 9 || names != 9 {
			t.Fatalf("%d are read, with %d names: %v", read, names, err)
		}
		y.clock.advance(time.Minute)
	}
	if d := y.east.config().GetInfrastructureDevices(); len(d) < 9 {
		t.Errorf("the eye reads %d", len(d))
	}
	if !strings.Contains(y.log.String(), "left out this time") {
		t.Error("nobody has logged that one couldn't be worked on")
	}
}

// A copy of a running switch, with its serial number, its ports and its engine ID, next to it. Its record stays where it
// is, and people are asked. If the switch is silent and the copy isn't, that's a move, and people hear of it.
func TestIntegrationACopyNextToTheRunningOne(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', '10.0.0.1', 1 FROM infrastructure_devices`)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices`, y.clock.now())
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("between two readings of the real one", "ap-1 10.0.0.1")
	y.exec(`UPDATE infrastructure_state SET answered_at = $1`, y.clock.now().Add(time.Minute))
	y.tend()
	y.read("the real one answers", "ap-1 10.0.0.1")
	if q := y.questions(); !slices.Equal(q, []string{"unclear"}) {
		t.Errorf("people were asked %v", q)
	}
}

// Five refusals pause a login, but not five that one host has made up, one after the other.
func TestIntegrationWhoIsGoneDoesntPauseALogin(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	for n := 1; n <= 8; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
		y.tend()
		y.ends(ip, "refused")
		y.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE ip = $1 AND closed_at IS NULL`, ip, y.clock.now())
		y.tend()
		y.clock.advance(time.Minute)
	}
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("paused are %v", p)
	}
}

// With thousands of devices and many networks, a round reads what belongs to excluded addresses once, and nothing at all if
// nobody has excluded a single address. The same goes for what has signed.
func TestIntegrationExclusionsAreReadOnce(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n := 1; n <= 200; n++ {
		y.there(n, fmt.Sprintf("10.0.0.%d", n), false)
	}
	networks := call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks()
	table := "bindings"
	reads := func(rounds int) (n int) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), y.pool, func(tx pgx.Tx) error {
			// The connection can still have counts of what it did before.
			const read = `SELECT coalesce(sum(coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0)), 0)::integer FROM pg_stat_xact_user_tables WHERE relname = $1`
			var before int
			if err := tx.QueryRow(t.Context(), read, table).Scan(&before); err != nil {
				return err
			}
			defer func() { n -= before }()
			once := &gearRound{}
			for range rounds {
				if _, err := (infrastructureService{y.srv}).loadGearNetwork(t.Context(), tx, "acme", networks[0], once); err != nil {
					return err
				}
			}
			return tx.QueryRow(t.Context(), read, table).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := reads(10); n != 0 {
		t.Errorf("without an exclusion, %d rows are read", n)
	}
	call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.7", AddressSpaceId: "lan"})
	if one, ten := reads(1), reads(10); one == 0 || ten != one {
		t.Errorf("one network reads %d rows, and ten read %d", one, ten)
	}
	y.clock.advance(time.Minute)
	y.answers("10.0.0.9", engineNo(9))
	y.there(9, "10.0.0.9", true)
	y.press(y.list())
	y.says(9, "10.0.0.9")
	y.tend()
	y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-9'`)
	table = "infrastructure_snmp"
	if one, ten := reads(1), reads(10); one == 0 || ten != one {
		t.Errorf("one network reads %d logins, and ten read %d", one, ten)
	}
}

// Somebody excludes the address that a switch is read at, and it has another one. That one is offered, and after the
// press it's read there, as the same device.
func TestIntegrationExcludedWhereItIsRead(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1", "10.0.0.40")
	y.tend()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', ip, 1 FROM infrastructure_devices, unnest('{10.0.0.1,10.0.0.40}'::inet[]) ip`)
	var was string
	if err := y.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices`).Scan(&was); err != nil {
		t.Fatal(err)
	}
	y.answers("10.0.0.40", engineNo(1))
	call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.1", AddressSpaceId: "lan"})
	y.clock.advance(time.Hour)
	y.tend()
	y.tries("excluded")
	g := y.gear("10.0.0.40")
	if g.GetState() != apiv1.GearState_GEAR_STATE_LEFT_ALONE || !strings.Contains(g.GetWhy(), "10.0.0.1 is excluded") || !strings.Contains(g.GetHelp(), "10.0.0.40") || g.GetKey() == "" || g.GetTicked() {
		t.Fatalf("the list offers %v", g)
	}
	y.admin = y.as("acme-admin")
	y.s = y.admin.infrastructure()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: g.GetKey(), Read: true}}})
	y.tries("after the press", "10.0.0.40")
	y.says(1, "10.0.0.40", "10.0.0.1", "10.0.0.40")
	y.tend()
	y.read("at the other one", "ap-1 10.0.0.40")
	var is string
	if err := y.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices`).Scan(&is); err != nil || is != was {
		t.Errorf("it's %s, and was %s: %v", is, was, err)
	}
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() == nil || d[0].GetFirstLook() {
		t.Errorf("the eye gets %v", d)
	}
}

// Five hosts turn the login down, and it's paused for new gear. An access point that has signed with it goes on, though it
// isn't clear yet which one it is. When the five turn it down again, that's nothing new, and there's no other pause.
func TestIntegrationAPauseIsForStrangers(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	y.there(20, "10.0.0.20", true)
	y.answers("10.0.0.20", engineNo(20))
	y.tend()
	y.exec(`UPDATE gear_tries SET answered_at = $1`, y.clock.now()) // it has signed, and hasn't said yet what it's made of
	five := func(press bool) {
		t.Helper()
		for n := 1; n <= 5; n++ {
			ip := fmt.Sprintf("10.0.0.%d", n)
			y.there(n, ip, true)
			y.answers(ip, engineNo(n))
		}
		if press {
			y.admin = y.as("acme-admin")
			y.s = y.admin.infrastructure()
			req := &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision()}
			for n := 1; n <= 5; n++ {
				req.Choices = append(req.Choices, &apiv1.ReadGearRequest_Choice{Key: y.gear(fmt.Sprintf("10.0.0.%d", n)).GetKey(), Read: true})
			}
			call(t, y.s.ReadGear, req)
		}
		y.tend()
		if n := len(y.tried()); n != 6 {
			t.Fatalf("%d are tried, with the one that has signed", n)
		}
		for n := 1; n <= 5; n++ {
			y.ends(fmt.Sprintf("10.0.0.%d", n), "refused")
		}
		y.tend()
	}
	five(false)
	if p := y.list().GetPaused(); len(p) != 1 {
		t.Fatalf("paused are %v", p)
	}
	y.ends("10.0.0.20", "other") // it has made up another engine
	y.clock.advance(10 * time.Minute)
	y.answers("10.0.0.20", engineNo(21))
	y.tend()
	y.tries("the one that has signed", "10.0.0.20")

	y.exec(`UPDATE gear_tries SET answered_at = $1 WHERE state = 'trying'`, y.clock.now())
	y.clock.advance(2 * time.Hour)
	y.exec(`UPDATE gear_tries SET answered_at = $1 WHERE state = 'trying'`, y.clock.now())
	five(true)
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("the same five pause it again: %v", p)
	}
}

// Approving a device as a single device (printer/UPS/storage) while a management-network try is
// in progress drops the try immediately, keeps it out of the eye's config, and prevents TendGear
// from admitting the device as a switch (which would otherwise revoke the single approval).
func TestIntegrationSingleApprovalDropsGearTry(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	call(t, y.admin.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.tries("before single approval", "10.0.0.1")

	singleLogin := call(t, y.s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "UPSes", Access: v3("ups-ro")}).GetLogin().GetLoginId()
	call(t, y.s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
		DeviceId: "dev-1", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS, AddressSpaceId: "lan", Address: "10.0.0.1", Port: 161, EyeId: "east", LoginId: singleLogin,
	}})

	// 1. SaveSingleSnmp immediately drops the active try and removes it from the eye's config.
	y.tries("after SaveSingleSnmp")
	var state, why string
	if err := y.pool.QueryRow(t.Context(), `SELECT state, why FROM gear_tries WHERE org_id = 'acme' AND ip = '10.0.0.1'`).Scan(&state, &why); err != nil {
		t.Fatal(err)
	}
	if state != "dropped" || why != singleTryDroppedWhy {
		t.Errorf("dropped try = (%q, %q), want (%q, %q)", state, why, "dropped", singleTryDroppedWhy)
	}
	cfg := y.east.config()
	if len(cfg.GetInfrastructureDevices()) != 0 {
		t.Errorf("eye config still has gear tries: %v", cfg.GetInfrastructureDevices())
	}
	if len(cfg.GetSingleDevices()) != 1 || cfg.GetSingleDevices()[0].GetTarget().GetDeviceId() != "dev-1" {
		t.Errorf("eye config missing single device: %v", cfg.GetSingleDevices())
	}

	// 2. Even if an in-flight trying row exists (or its answer arrives) while approved as a single
	// device, mayuse.Tries marks SingleApproved, Configs.Write omits it, and TendGear drops it
	// without admitting a switch or deleting single_approvals.
	y.exec(`UPDATE gear_tries SET state = 'trying', why = '', ended_at = NULL, put_away = false WHERE org_id = 'acme' AND ip = '10.0.0.1'`)
	tries, err := mayuse.Tries(t.Context(), y.pool, "acme", "east")
	if err != nil || len(tries) != 1 || !tries[0].SingleApproved {
		t.Fatalf("mayuse.Tries = (%+v, %v), want 1 try with SingleApproved=true", tries, err)
	}
	if err := pgx.BeginFunc(t.Context(), y.pool, func(tx pgx.Tx) error {
		_, err := y.srv.cfg.Configs.Write(t.Context(), tx, "acme", "east", 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 0 {
		t.Errorf("Configs.Write included a try for a single-approved device: %v", d)
	}
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.tries("after TendGear on answered try")
	y.read("no switch admitted")
	if got := call(t, y.s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "dev-1"}); got.GetApproval() == nil {
		t.Errorf("TendGear revoked the single-device approval: ended=%v", got.GetEnded())
	}

	// 3. A try at another IP whose own_addresses include the single-approved IP is dropped in admit().
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("second IP trying", "10.0.0.2")
	y.says(2, "10.0.0.2", "10.0.0.2", "10.0.0.1")
	y.tend()
	y.read("admit refused device owning single-approved IP")
	if got := call(t, y.s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "dev-1"}); got.GetApproval() == nil {
		t.Errorf("admit on second IP revoked the single-device approval: ended=%v", got.GetEnded())
	}
}

// A storage box can say over LLDP that it's a bridge. Once it has answered as a storage box, no login of its network goes there by itself:
// neither after somebody has stopped reading it, nor after its approval has ended by itself. A press for it still counts.
func TestIntegrationWhatHasAnsweredAsAStorageBoxIsNotTriedByItself(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		pressed bool // somebody had pressed for it before
		ends    func(y *yard)
		ip      string // where it is afterwards
	}{
		"somebody stops it": {ends: func(y *yard) {
			call(t, y.s.StopSingleSnmp, &apiv1.StopSingleSnmpRequest{DeviceId: "dev-1"})
		}, ip: "10.0.0.1"},
		"somebody stops it, and had pressed before": {pressed: true, ends: func(y *yard) {
			call(t, y.s.StopSingleSnmp, &apiv1.StopSingleSnmpRequest{DeviceId: "dev-1"})
		}, ip: "10.0.0.1"},
		"another one gets its address": {ends: func(y *yard) {
			y.there(2, "10.0.0.1", false)
			if e := call(t, y.s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "dev-1"}); e.GetApproval() != nil || e.GetEnded().GetWhy() != "address_taken" {
				t.Fatalf("its approval hasn't ended by itself: %v", e)
			}
			y.there(1, "10.0.0.3", true)
		}, ip: "10.0.0.3"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			call(t, y.admin.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
			// Its network reads by itself.
			y.there(9, "10.0.0.9", true)
			y.answers("10.0.0.9", engineNo(9))
			if c.pressed {
				y.there(1, "10.0.0.1", true)
				y.answers("10.0.0.1", engineNo(1))
			}
			y.press(y.list())

			if !c.pressed {
				y.there(1, "10.0.0.1", true)
			}
			login := call(t, y.s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Storage", Access: v3("storage-ro")}).GetLogin().GetLoginId()
			call(t, y.s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
				DeviceId: "dev-1", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_STORAGE, AddressSpaceId: "lan", Address: "10.0.0.1", Port: 161, EyeId: "east", LoginId: login,
			}})
			// Ingest writes that down once it has given the values of one.
			y.exec(`INSERT INTO single_kinds (org_id, device_id, kind, since) VALUES ('acme', 'dev-1', 3, $1)`, y.clock.now())
			y.answers("10.0.0.1", engineNo(1))
			y.tend()
			y.tries("while it's read as a storage box", "10.0.0.9")

			c.ends(y)
			y.clock.advance(time.Minute)
			y.answers(c.ip, engineNo(1))
			y.tend()
			y.tries("after that", "10.0.0.9")
			y.state("after that", c.ip, apiv1.GearState_GEAR_STATE_WAITS, "it has answered as a printer, a battery backup or a storage box")
			g := y.gear(c.ip)
			if g.GetTicked() || g.GetKey() == "" {
				t.Fatalf("in the list, it's ticked, or can't be: %v", g)
			}

			call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: g.GetKey(), Read: true}}})
			y.tries("somebody has pressed for it", c.ip, "10.0.0.9")
		})
	}
}
