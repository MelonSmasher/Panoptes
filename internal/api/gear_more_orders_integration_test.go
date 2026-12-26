//go:build integration

package api

import (
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// breaks makes a change to a table fail from now on.
func breaks(t *testing.T, d *dbtest.DB, table, when, condition string) {
	t.Helper()
	owner, err := pgxpool.New(t.Context(), d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	for _, sql := range []string{
		`CREATE FUNCTION breaks_` + table + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'this goes wrong in this test'; END $$`,
		`CREATE TRIGGER breaks BEFORE ` + when + ` ON ` + table + ` FOR EACH ROW WHEN (` + condition + `) EXECUTE FUNCTION breaks_` + table + `()`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
}

func (y *yard) again() {
	y.admin = y.as("acme-admin")
	y.s = y.admin.infrastructure()
}

func (y *yard) one(sql string, args ...any) (s string) {
	y.t.Helper()
	if err := y.pool.QueryRow(y.t.Context(), sql, args...).Scan(&s); err != nil {
		y.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

// first has the device ap-1 read at 10.0.0.1, which lists that address, and answers now.
func (y *yard) first() {
	y.t.Helper()
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', '10.0.0.1', 1 FROM infrastructure_devices`)
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) SELECT org_id, infrastructure_device_id, '0/1', 1, 6, true, '00:00:5e:00:10:01' FROM infrastructure_devices`)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at) SELECT org_id, infrastructure_device_id, $1, $1, $1 FROM infrastructure_devices`, y.clock.now())
}

func (y *yard) answered() {
	y.t.Helper()
	y.exec(`UPDATE infrastructure_state SET answered_at = $1`, y.clock.now())
}

// failed says that an eye has asked ap-1 now, and nobody was there.
func (y *yard) failed() {
	y.t.Helper()
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error)
		SELECT 'acme', 'east', 'snmp_interfaces', 'device', infrastructure_device_id, $1, $1, $1, false, 'timeout: nobody' FROM infrastructure_devices WHERE name = 'ap-1'
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_started_at = EXCLUDED.last_started_at, last_ok = false, last_error = EXCLUDED.last_error`, y.clock.now())
}

// shows says that an eye has seen the MAC address of ap-1 at an address. Ingest makes no device of it, and writes that
// down. Its first port has another one, which is in a block for virtual gateways, and those move between routers.
func (y *yard) shows(ip string) {
	y.t.Helper()
	y.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', '00:00:5e:00:10:01', 'lan', $1, $2, $2)
		ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET last_at = EXCLUDED.last_at`, ip, y.clock.now())
}

// Something has answered, and then other credentials are entered. The step that ends its try goes wrong. The answer was for
// the old ones, so nothing is read because of it.
func TestIntegrationAnAnswerCountsForItsLogin(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1")
	breaks(t, d, "gear_tries", "UPDATE", "NEW.state = 'dropped'")
	y.clock.advance(time.Minute)
	others := longV3()
	others.GetUser().AuthPassphrase += ", and another one"
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: others})
	y.tend()
	y.read("with an answer to other credentials")
}

// If a login can't be paused, it isn't tried on anything new either.
func TestIntegrationWithoutAPauseNothingBegins(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	y.press(y.list())
	for n := 1; n <= 5; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.tend()
	for n := 1; n <= 5; n++ {
		y.ends(fmt.Sprintf("10.0.0.%d", n), "refused")
	}
	breaks(t, d, "gear_pauses", "INSERT", "true")
	y.there(6, "10.0.0.6", true)
	y.answers("10.0.0.6", engineNo(6))
	y.tend()
	y.tries("the pause has gone wrong")
}

// Somebody presses for seven, and two of them have to wait. Then the network gets another login. Nobody has said that this
// one may go to those two. What was to be left alone still is.
func TestIntegrationAPressIsntForWhatComesLater(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n := 1; n <= 8; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.press(y.list(), "10.0.0.8")
	y.tries("five at once", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5")
	y.clock.advance(time.Minute)
	set := y.settings("10.0.0.0/24")
	set.LoginIds = append(set.LoginIds, call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Another", Access: longV3()}).GetLogin().GetLoginId())
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
	for n := 1; n <= 5; n++ {
		y.says(n, fmt.Sprintf("10.0.0.%d", n))
	}
	y.tend()
	y.tend()
	y.read("those that were tried before", "ap-1 10.0.0.1", "ap-2 10.0.0.2", "ap-3 10.0.0.3", "ap-4 10.0.0.4", "ap-5 10.0.0.5")
	y.tries("with another login")

	// Somebody looks at the list again while one of the two isn't there, and presses.
	y.exec(`UPDATE engine_answers SET answered_at = answered_at - interval '10 days' WHERE ip = '10.0.0.7'`)
	y.press(y.list())
	y.tries("after another press", "10.0.0.6")
	y.answers("10.0.0.7", engineNo(7))
	y.exec(`DELETE FROM device_types WHERE device_id = 'dev-7'`) // and now, only its maker says that it can be gear
	y.exec(`UPDATE engine_answers SET engine_id = '\x8000000901020304' WHERE ip = '10.0.0.7'`)
	y.tend()
	y.tries("the other one is back", "10.0.0.6")
	y.state("not ticked", "10.0.0.8", apiv1.GearState_GEAR_STATE_NOT_WANTED, "isn't to be read")
}

// Whoever has a login tried again doesn't want it paused in the next minute, because of those who had turned it down before.
func TestIntegrationTryingAgainStartsAnew(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	five := func(from int) {
		for n := from; n < from+5; n++ {
			ip := fmt.Sprintf("10.0.0.%d", n)
			y.there(n, ip, true)
			y.answers(ip, engineNo(n))
		}
		y.tend()
		for n := from; n < from+5; n++ {
			y.ends(fmt.Sprintf("10.0.0.%d", n), "refused")
		}
		y.tend()
	}
	five(3)
	if p := y.list().GetPaused(); len(p) != 1 {
		t.Fatalf("paused are %v", p)
	}
	y.clock.advance(time.Minute)
	y.again()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), TryAgainLoginIds: []string{y.login}})
	y.tend()
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("a moment later, it's paused again: %v", p)
	}
	y.clock.advance(time.Minute)
	five(8)
	if p := y.list().GetPaused(); len(p) != 1 || p[0].GetUntil().AsTime().Sub(p[0].GetSince().AsTime()) != time.Hour {
		t.Errorf("after five new ones, paused are %v", p)
	}
}

// Reading gear by itself is switched off while something is being tried, or a database comes from where it was on. The eye's
// config is without it at once, and the tries end.
func TestIntegrationSwitchedOffMeansOff(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.tries("switched on", "10.0.0.1")
	y.srv.cfg.ReadsGear, y.srv.cfg.Configs.ReadsGear = false, false
	call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.77", AddressSpaceId: "lan"}) // any change
	y.tries("in the next config")
	y.tend()
	y.tries("switched off")
	if s := y.one(`SELECT state || ' ' || put_away FROM gear_tries`); s != "dropped true" {
		t.Errorf("the try is %s", s)
	}
}

// migrates returns what takes a database back to before the migration of this, and forward again.
func (f *fixture) migrates(t *testing.T, d *dbtest.DB) (down, up func()) {
	t.Helper()
	list, err := fs.Glob(db.Migrations(), "*_enrollment_gear_reads_itself.sql")
	if err != nil || len(list) != 1 {
		t.Fatalf("looking for the migration: %v, %v", list, err)
	}
	version, err := goose.NumericComponent(list[0])
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.New(t.Context(), d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	conn := stdlib.OpenDBFromPool(owner)
	t.Cleanup(func() { _ = conn.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, conn, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	return func() {
			t.Helper()
			if _, err := p.DownTo(t.Context(), version-1); err != nil {
				t.Fatal(strings.ReplaceAll(err.Error(), "\n", " "))
			}
		}, func() {
			t.Helper()
			if _, err := p.Up(t.Context()); err != nil {
				t.Fatal(strings.ReplaceAll(err.Error(), "\n", " "))
			}
		}
}

// Going back to a version that doesn't know about gear that's read by itself works, also if one switch is looked for whose
// address another one has. That version would take the login for one that somebody has set by hand, so it's taken back.
func TestIntegrationGearOnTheWayDown(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	y.first()
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.tend()
	y.there(2, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(2))
	y.tend()
	y.says(2, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.read("before", "ap-1 10.0.0.1 displaced", "ap-2 10.0.0.1")

	down, _ := y.migrates(t, d)
	down()
	if s := y.one(`SELECT string_agg(name || ' ' || (out_of_service_at IS NOT NULL) || ' ' || coalesce(poller_eye_id, 'nobody'), ', ' ORDER BY name) FROM infrastructure_devices`); s != "ap-1 true nobody, ap-2 false nobody" {
		t.Errorf("after going down: %s", s)
	}
	if s := y.one(`SELECT (SELECT count(*) FROM infrastructure_snmp) || ' ' || (config_incomplete_since IS NOT NULL) FROM eyes WHERE org_id = 'acme' AND eye_id = 'east'`); s != "0 true" {
		t.Errorf("logins that are left, and whether the eye gets a new config: %s", s)
	}
}

// Somebody enters another passphrase for the network's login. What's read because of the network goes on being read with the one
// that it has signed with, until it takes the new one.
func TestIntegrationAnotherPassphraseStopsNothing(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	others := longV3()
	others.GetUser().AuthPassphrase += ", and another one"
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: others})
	was, now := longV3().GetUser().GetAuthPassphrase(), others.GetUser().GetAuthPassphrase()
	gets := func(what, next string) {
		t.Helper()
		d := y.east.config().GetInfrastructureDevices()
		if len(d) != 1 || d[0].GetCredentials().GetUser().GetAuthPassphrase() != was || d[0].GetLoginChange().GetNewCredentials().GetUser().GetAuthPassphrase() != next {
			t.Errorf("%s: the eye gets %v", what, d)
		}
	}
	gets("another passphrase", now)
	y.tend()
	gets("a round later", now)
	// It hasn't proved itself with the new one, so that's kept back while two have its address.
	y.exec(`UPDATE bindings SET contested = true WHERE closed_at IS NULL`)
	call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.77", AddressSpaceId: "lan"})
	gets("two have its address", "")
}

// After an outage of more than an hour, a switch says its name before its interfaces are read. That's refused until then,
// and says nothing about who it is. And a copy that waits elsewhere doesn't get its history.
func TestIntegrationAnOutageDisplacesNobody(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	was := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	y.says(1, "10.0.0.9") // the same hardware, and it doesn't say which addresses it has
	y.tend()
	y.clock.advance(2 * time.Hour)
	reads := func(method string) {
		y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
			SELECT 'acme', 'east', $2, 'device', infrastructure_device_id, $1, $1, $1, true, $1, $1, $1, $1 FROM infrastructure_devices WHERE name = 'ap-1'`, y.clock.now(), method)
	}
	reads("snmp_system")
	y.tend()
	y.read("its name was read", "ap-1 10.0.0.1")
	// If its interfaces were read too, and nothing it says is taken for its own, it's looked at anew, and stays who it is.
	reads("snmp_interfaces")
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(11))
	y.tend()
	y.read("it isn't clear who that is", "ap-1 10.0.0.1 displaced")
	y.tend()
	y.tries("it's looked at anew", "10.0.0.1", "10.0.0.9")
	y.says(1, "10.0.0.1")
	y.tend()
	y.tend() // its eye hasn't read it as this device yet
	y.read("it's the same", "ap-1 10.0.0.1")
	if is := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`); is != was {
		t.Errorf("it's %s, and was %s", is, was)
	}
	if q := y.questions(); slices.Contains(q, "moved") {
		t.Errorf("people were told %v", q)
	}
}

// Two with the same hardware have both answered. When the one that's known falls silent after that, the other one still
// isn't it.
func TestIntegrationSilenceDoesntMakeOneOfTwo(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.clock.advance(time.Minute)
	y.tend()
	y.says(1, "10.0.0.9")
	y.exec(`UPDATE gear_tries SET first_answered_at = answered_at WHERE state = 'trying'`)
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	y.clock.advance(30 * time.Minute)
	y.failed()
	y.exec(`UPDATE gear_tries SET answered_at = $1, addresses_at = $1, own_addresses = '{10.0.0.9}' WHERE state = 'trying'`, y.clock.now())
	y.tend()
	y.read("one is silent now", "ap-1 10.0.0.1")
}

// The computer of an eye is replaced. The new eye reads on what the old one has read, and the old one gets no login any
// more.
func TestIntegrationAnotherEyeTakesOver(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	west := y.enrolled("acme", "west")
	y.exec(`UPDATE eye_keys SET approved = true`)
	y.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '10.0.0.251', 24, true, false, now())`)
	set := y.settings("10.0.0.0/24")
	set.EyeIds = []string{"west"}
	call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
	y.tend()
	if d := west.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() == nil {
		t.Errorf("the new eye reads %v", d)
	}
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 0 {
		t.Errorf("the old eye reads %v", d)
	}
}

// A switch goes to another address, and an eye sees its MAC address there. Ingest makes no device of that, no neighbor has
// said anything, and nobody knows the maker of its engine. It's found all the same, and goes on with its history.
func TestIntegrationASwitchIsFoundByItsMAC(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	was := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	// It was behind a router, so no eye has ever seen its MAC address. It has only listed that itself.
	y.exec(`DELETE FROM bindings`)
	y.exec(`UPDATE infrastructure_devices SET device_id = NULL`)
	y.clock.advance(2 * time.Hour)
	y.failed()
	y.shows("10.0.0.9")
	y.exec(`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ('acme', 'lan', '10.0.0.9', $1, $1, $1)`, y.clock.now()) // another eye only knows that somebody answers
	y.tend()
	y.tries("before it has answered an eye")
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.tries("it's there", "10.0.0.9")
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("it's found", "ap-1 10.0.0.9")
	if is := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`); is != was {
		t.Errorf("it's %s, and was %s", is, was)
	}
	if q := y.questions(); !slices.Contains(q, "moved") {
		t.Errorf("people were told %v", q)
	}
	// What the eye still reads under its config from before is at the old address.
	if s := y.one(`SELECT (moved_after > 0) || ' ' || (moved_after < (SELECT max(version) FROM eye_configs WHERE eye_id = 'east')) FROM infrastructure_devices`); s != "true true" {
		t.Errorf("whether the eye's next config is newer than what's refused: %s", s)
	}
}

// A stranger shows the MAC address of a switch at one address after the other, while that one answers where it is. That's
// worth one try for each, one at a time, and never the record. A press for the switch isn't one for the stranger.
func TestIntegrationACopiedMACIsWorthOneTry(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.clock.advance(time.Minute)
	for n := 21; n <= 23; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.shows(ip)
		y.answers(ip, engineNo(n))
	}
	y.answered()
	y.tend()
	if n := len(y.tried()); n != 1 {
		t.Fatalf("%d are tried at once", n)
	}
	if s := y.one(`SELECT string_agg(DISTINCT pressed::text, ' ') FROM gear_tries WHERE state = 'trying'`); s != "false" {
		t.Errorf("somebody has pressed for it: %s", s)
	}
	for range 5 {
		for ip := range y.tried() {
			y.ends(ip, "silent")
		}
		y.clock.advance(25 * time.Hour)
		for n := 21; n <= 23; n++ {
			ip := fmt.Sprintf("10.0.0.%d", n)
			y.shows(ip)
			y.answers(ip, engineNo(n))
		}
		y.answered()
		y.tend()
	}
	if s := y.one(`SELECT count(*) || ' ' || count(DISTINCT ip) FROM gear_tries WHERE ip > '10.0.0.20'`); s != "3 3" {
		t.Errorf("tries, and at how many addresses: %s", s)
	}
	y.read("the real one", "ap-1 10.0.0.1")
	y.again()
	for n := 21; n <= 23; n++ {
		if g := y.gear(fmt.Sprintf("10.0.0.%d", n)); g.GetRecord() != nil || g.GetTicked() || g.GetKey() == "" || !strings.Contains(g.GetWhy(), "MAC address of ap-1") {
			t.Errorf("the list says %v", g)
		}
	}
	// Another one has the passphrase, and different hardware: that's a device of its own.
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear("10.0.0.22").GetKey(), Read: true}}})
	y.tries("somebody has pressed", "10.0.0.22")
	y.says(22, "10.0.0.22", "10.0.0.22")
	y.tend()
	y.read("it's another one", "ap-1 10.0.0.1", "ap-22 10.0.0.22")
}

// A switch has several addresses, and shows one MAC address at all of them. As soon as it says so itself, over a session
// that's signed, they're its own, and nothing is tried there. The MAC address alone doesn't make an address its own.
func TestIntegrationOneMACAtSeveralAddresses(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', '10.0.0.31', 1 FROM infrastructure_devices`)
	for _, ip := range []string{"10.0.0.31", "10.0.0.32"} {
		y.shows(ip)
		y.answers(ip, engineNo(1))
	}
	// This one is from before the switch was known, and the eye has seen it there since.
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', 'b32', 'lan', '10.0.0.32', '00:00:5e:00:10:01', 'dev-1', 1, $1, $1, $1, '15 minutes', '[]')`, y.clock.now())
	y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1'`)
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	y.tries("the one that it doesn't list", "10.0.0.32")
	if g := y.gear("10.0.0.31"); len(g.GetIpAddresses()) > 0 && g.GetRecord().GetName() != "ap-1" {
		t.Errorf("its other address: %v", g)
	}
	if g := y.gear("10.0.0.32"); g.GetRecord() != nil || slices.Contains(g.GetIpAddresses(), "10.0.0.1") {
		t.Errorf("the address that only has its MAC address: %v", g)
	}
	y.says(1, "10.0.0.32", "10.0.0.1", "10.0.0.32")
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', '10.0.0.32', 1 FROM infrastructure_devices`)
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	y.read("it's one switch", "ap-1 10.0.0.1")
	if q := y.questions(); slices.Contains(q, "moved") {
		t.Errorf("people were told %v", q)
	}
}

// Behind a router, no eye sees a MAC address. What answers there with an engine ID that has signed before is put into the
// list, and somebody has to press for it.
func TestIntegrationAKnownEngineIsAWeakMark(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.answers("10.0.0.41", engineNo(1))
	y.answers("10.0.0.42", engineNo(42)) // nobody knows that one
	y.tend()
	y.tries("nobody has pressed")
	g := y.gear("10.0.0.41")
	if g.GetGroup() != apiv1.GearGroup_GEAR_GROUP_MAYBE || g.GetTicked() || g.GetKey() == "" || g.GetLooksLike().GetName() != "ap-1" || !strings.Contains(g.GetWhy(), "engine ID of ap-1") {
		t.Errorf("the list says %v", g)
	}
	if g := y.gear("10.0.0.42"); len(g.GetIpAddresses()) != 0 {
		t.Errorf("a stranger is in the list: %v", g)
	}
	y.again()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: g.GetKey(), Read: true}}})
	y.tries("somebody has", "10.0.0.41")
	if g := y.gear("10.0.0.1"); g.GetWhy() != "" {
		t.Errorf("it answers where it is, and its row says %q", g.GetWhy())
	}

	// It has moved there. Its own row says so while it doesn't answer. Once it's read there, its old address isn't offered,
	// though its own answer from there is less than two days old.
	y.clock.advance(2 * time.Hour)
	y.failed()
	y.state("it doesn't answer", "10.0.0.1", apiv1.GearState_GEAR_STATE_READ, "at 10.0.0.41")
	y.exec(`UPDATE gear_tries SET made_at = $1 WHERE state = 'trying'`, y.clock.now())
	y.says(1, "10.0.0.41", "10.0.0.41")
	y.tend()
	y.read("it's found", "ap-1 10.0.0.41")
	y.exec(`DELETE FROM bindings`)
	if g := y.gear("10.0.0.1"); len(g.GetIpAddresses()) != 0 {
		t.Errorf("its old address is in the list: %v", g)
	}
}

// Four access points change places while nobody looks, and all are looked for. Their MAC addresses belong to devices that are
// read, so ingest makes nothing of them. Each is found at the other's address all the same. The fifth is back at its own.
func TestIntegrationLookedForAtEachOthersAddress(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	for n := 3; n <= 7; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.press(y.list())
	for n := 3; n <= 7; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.says(n, ip, ip)
	}
	y.tend()
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) SELECT org_id, infrastructure_device_id, 'lan', address, 1 FROM infrastructure_devices`)
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac)
		SELECT org_id, infrastructure_device_id, '0/1', 1, 6, true, ('00:00:5e:00:0' || substr(name, 4) || ':01')::macaddr FROM infrastructure_devices`)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at) SELECT org_id, infrastructure_device_id, $1, $1, $1 FROM infrastructure_devices`, y.clock.now())
	y.clock.advance(time.Hour)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1`, y.clock.now())
	at := map[int]string{3: "10.0.0.4", 4: "10.0.0.5", 5: "10.0.0.6", 6: "10.0.0.3", 7: "10.0.0.7"}
	for n, ip := range at {
		y.answers(ip, engineNo(n+20))
		y.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', $1::text::macaddr, 'lan', $2, $3, $3)`, fmt.Sprintf("00:00:5e:00:%02x:01", n), ip, y.clock.now())
	}
	y.tend()
	y.tries("each is found", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7")
	for n, ip := range at {
		y.says(n, ip, ip)
	}
	y.tend()
	y.read("each is itself", "ap-3 10.0.0.4", "ap-4 10.0.0.5", "ap-5 10.0.0.6", "ap-6 10.0.0.3", "ap-7 10.0.0.7")
	if n := len(y.east.config().GetInfrastructureDevices()); n != 5 {
		t.Errorf("the eye reads %d", n)
	}
}

// What an administrator has set by hand is handed over to its network with one press, and keeps its history. Until the
// network's login has worked on it, and if it doesn't, it's read with its own.
func TestIntegrationGearIsHandedOver(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	ids := map[string]string{}
	for n := 3; n <= 5; n++ {
		ip, name := fmt.Sprintf("10.0.0.%d", n), fmt.Sprintf("by hand %d", n)
		ids[ip] = call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, ip), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
		y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs) VALUES ('acme', $1, $2, $2, ARRAY['SN' || $3::text], $4::text::macaddr[])`, ids[ip], y.clock.now(), fmt.Sprint(n), macs(n))
	}
	y.exec(`UPDATE infrastructure_snmp SET port = 1161 WHERE infrastructure_device_id = $1`, ids["10.0.0.5"])
	users := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, d := range y.east.config().GetInfrastructureDevices() {
			got = append(got, fmt.Sprintf("%d %s %t", d.GetIp()[3], d.GetCredentials().GetUser().GetName(), d.GetFirstLook()))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the eye reads %q, want %q", what, got, want)
		}
	}
	y.press(y.list())
	y.tend()
	users("nobody has handed anything over", "3 reader false", "4 reader false", "5 reader false")
	if g := y.gear("10.0.0.5"); g.GetHandOverKey() != "" || !strings.Contains(g.GetHandOverProblem(), "port 1161") {
		t.Errorf("on another port: %v", g)
	}
	y.exec(`UPDATE infrastructure_snmp SET port = 161, version = 'v2c', username = '', auth_protocol = '', priv_protocol = '' WHERE infrastructure_device_id = $1`, ids["10.0.0.5"])
	if g := y.gear("10.0.0.5"); g.GetHandOverKey() != "" || !strings.Contains(g.GetHandOverProblem(), "SNMPv2c") {
		t.Errorf("with a community string: %v", g)
	}
	// Its login becomes one for SNMPv3, and nobody knows yet whether it takes that. Until then, it's still read with the string.
	y.exec(`UPDATE infrastructure_snmp SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128', login_change_id = 'c', old_credentials = credentials, old_version = 'v2c', old_priv_protocol = '' WHERE infrastructure_device_id = $1`, ids["10.0.0.5"])
	if g := y.gear("10.0.0.5"); g.GetHandOverKey() != "" || !strings.Contains(g.GetHandOverProblem(), "SNMPv2c") {
		t.Errorf("on the way from a community string to SNMPv3: %v", g)
	}
	y.exec(`UPDATE infrastructure_snmp SET old_version = 'v3', old_priv_protocol = 'aes128' WHERE infrastructure_device_id = $1`, ids["10.0.0.5"])
	if g := y.gear("10.0.0.5"); g.GetHandOverKey() != "" || !strings.Contains(g.GetHandOverProblem(), "is being changed") {
		t.Errorf("while its login is being changed: %v", g)
	}
	y.exec(`UPDATE infrastructure_snmp SET port = 1161, login_change_id = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL WHERE infrastructure_device_id = $1`, ids["10.0.0.5"])
	req := &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision()}
	for _, ip := range []string{"10.0.0.3", "10.0.0.4"} {
		req.HandOverKeys = append(req.HandOverKeys, y.gear(ip).GetHandOverKey())
	}
	y.again()
	call(t, y.s.ReadGear, req)
	users("the network's login is tried", "3 gear true", "3 reader false", "4 gear true", "4 reader false", "5 reader false")
	y.state("being tried", "10.0.0.3", apiv1.GearState_GEAR_STATE_READ, "it gets the network's login")
	y.says(3, "10.0.0.3")
	y.ends("10.0.0.4", "refused")
	y.tend()
	users("one has taken it", "3 gear false", "4 reader false", "5 reader false")
	y.read("one is the network's", "by hand 3 10.0.0.3")
	if is := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE by_network`); is != ids["10.0.0.3"] {
		t.Errorf("it's %s, and was %s", is, ids["10.0.0.3"])
	}
	y.state("the other one", "10.0.0.4", apiv1.GearState_GEAR_STATE_READ, "refused every login of the network")
	if g := y.gear("10.0.0.3"); g.GetHandOverKey() != "" || g.GetWhy() != "" {
		t.Errorf("the one that's the network's: %v", g)
	}
	for range 3 {
		y.clock.advance(24 * time.Hour)
		y.answers("10.0.0.4", engineNo(4))
		y.tend()
	}
	users("it isn't tried again", "3 gear false", "4 reader false", "5 reader false")
}

// A switch has moved, and signs at its new address while it isn't clear yet whether it has left the old one. Its address stays marked for it.
// Then something has another MAC address and another engine there. That can be the switch or anybody else, so nobody asks it before
// something says that it's gear.
func TestIntegrationWhatIsOpenStaysMarked(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.clock.advance(10 * time.Minute)
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.says(1, "10.0.0.9")
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	y.state("nobody can tell", "10.0.0.9", apiv1.GearState_GEAR_STATE_UNCLEAR, "looks like ap-1")
	if !y.gear("10.0.0.9").GetNeedsPerson() {
		t.Error("only a person can say what it is, and the list doesn't say so")
	}

	y.clock.advance(time.Hour)
	y.there(12, "10.0.0.9", false)
	y.answers("10.0.0.9", engineNo(12))
	y.failed()
	y.tend()
	if d := y.tried()["10.0.0.9"]; string(d.GetEngineId()) != engineNo(1) {
		t.Errorf("anybody can be there, and it's %v", d)
	}
	y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'dev-12', 'WAP', 'WAP', 0.85, 'r', '{}', 1, $1)`, y.clock.now())
	y.tend()
	if d := y.tried()["10.0.0.9"]; d == nil || string(d.GetEngineId()) != engineNo(12) {
		t.Fatalf("with another MAC address, it's %v", d)
	}
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("it's found", "ap-1 10.0.0.9")

	// Nobody has to remember that for good: a week later, somebody else can have the address.
	for _, test := range []struct {
		after time.Duration
		open  bool
	}{{6 * 24 * time.Hour, true}, {8 * 24 * time.Hour, false}} {
		n := &gearNetwork{trusted: y.clock.now().Add(test.after), tries: map[netip.Addr][]gearTry{{}: {{state: "unclear", signed: true, looksLike: &apiv1.Named{}, signedAt: y.clock.now(), ended: ptr(y.clock.now().Add(test.after))}}}}
		if is := n.isOpen(netip.Addr{}, "", []engineAnswer{{}}); is != test.open {
			t.Errorf("after %s, the address is marked: %t", test.after, is)
		}
		// If an eye sees that it's still the same one, that doesn't end.
		n.tries[netip.Addr{}][0].mac = "00:00:5e:00:01:01"
		if !n.isOpen(netip.Addr{}, "00:00:5e:00:01:01", nil) {
			t.Errorf("after %s, it's still there, and it isn't marked", test.after)
		}
	}
	unclear := gearTry{state: "unclear", signed: true, looksLike: &apiv1.Named{}, made: y.clock.now()}
	for what, n := range map[string]*gearNetwork{
		"somebody else has turned the login down there since": {trusted: y.clock.now(), tries: map[netip.Addr][]gearTry{{}: {{state: "refused", made: y.clock.now().Add(time.Hour)}, unclear}}},
		"a person has said to leave it alone":                 {trusted: y.clock.now(), tries: map[netip.Addr][]gearTry{{}: {unclear}}, choices: map[string]gearChoice{"x": {wanted: "leave", at: y.clock.now().Add(time.Hour)}}},
	} {
		if n.isOpen(netip.Addr{}, "", []engineAnswer{{}}) {
			t.Errorf("%s, and the address is still marked", what)
		}
	}

	// Once that's settled, a stranger at that address isn't gear because of it.
	y.exec(`UPDATE infrastructure_devices SET address = '10.0.0.1'`)
	y.clock.advance(time.Hour)
	y.there(13, "10.0.0.9", false)
	y.answers("10.0.0.9", engineNo(13))
	y.tend()
	y.tries("a stranger")
}

// A stack starts at another address, and shows one of its switches at first, with a MAC address that nobody knows. Nothing
// new is made of that. It's asked again a few minutes later.
func TestIntegrationAStackThatStartsIsAskedAgain(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(2 * time.Hour)
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	y.says(9, "10.0.0.9", "10.0.0.9")
	y.exec(`UPDATE gear_tries SET serial_numbers = '{SN3}', started_at = $1 WHERE state = 'trying'`, y.clock.now().Add(-2*time.Minute))
	y.tend()
	y.read("it has only just started", "ap-1 10.0.0.1")
	y.tries("it has only just started")
	y.clock.advance(6 * time.Minute)
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	y.tries("a few minutes later", "10.0.0.9")

	// It says each time that it has just started. After a while, that isn't believed any more.
	for range 4 {
		y.says(9, "10.0.0.9", "10.0.0.9")
		y.exec(`UPDATE gear_tries SET serial_numbers = '{SN3}', started_at = $1 WHERE state = 'trying'`, y.clock.now())
		y.tend()
		y.clock.advance(6 * time.Minute)
		y.answers("10.0.0.9", engineNo(9))
		y.tend()
	}
	if s := y.one(`SELECT count(*) FILTER (WHERE state = 'dropped') || ' ' || count(*) FILTER (WHERE state = 'trying' AND answered_at IS NOT NULL) FROM gear_tries WHERE ip = '10.0.0.9'`); s != "2 1" {
		t.Errorf("dropped, and looked at: %s", s)
	}
}

// Questions about gear used to come as "eye offline". Whoever has that switched on gets the new kind too when they upgrade,
// over the same channel and for the same sites. Whoever hasn't gets nothing.
func TestIntegrationWhoHearsAboutGear(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	down, up := f.migrates(t, d)
	down()
	f.exec(`INSERT INTO notification_channels (org_id, channel_id, name, kind, config) VALUES ('acme', 'c1', 'One', 'email', '{}'), ('acme', 'c2', 'Two', 'email', '{}')`)
	f.exec(`INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites) VALUES ('acme', 'eye_offline', 'c1', false), ('acme', 'new_device', 'c2', true)`)
	f.exec(`INSERT INTO notification_subscription_sites (org_id, trigger, channel_id, site_id) VALUES ('acme', 'eye_offline', 'c1', 'hq')`)
	up()
	var got string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(s.channel_id || ' ' || s.all_sites || ' ' || x.site_id, ', ') FROM notification_subscriptions s JOIN notification_subscription_sites x USING (org_id, trigger, channel_id) WHERE s.trigger = 'network_gear'`).Scan(&got); err != nil || got != "c1 false hq" {
		t.Errorf("who hears about gear: %q, %v", got, err)
	}
}

// A device is to be handed over to its network, and has answered with the network's login. Before anybody has looked at that,
// an administrator enters another login for it by hand. That's newer, so it stays.
func TestIntegrationByHandIsNewerThanAHandOver(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	id := call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "by hand", "10.0.0.3"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	y.there(3, "10.0.0.3", true)
	y.answers("10.0.0.3", engineNo(3))
	press := func() {
		t.Helper()
		y.again()
		list := y.list()
		call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: list.GetNetworkRevision(), HandOverKeys: []string{y.gear("10.0.0.3").GetHandOverKey()}})
	}
	press()
	y.says(3, "10.0.0.3")
	y.clock.advance(time.Minute)
	call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "by hand", "10.0.0.3"), Access: v3("somebody")})
	y.tend()
	is := func(what, want string) {
		t.Helper()
		if s := y.one(`SELECT d.by_network || ' ' || s.username FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)`); s != want {
			t.Errorf("%s: it's %q, want %q", what, s, want)
		}
	}
	is("set by hand since", "false somebody")
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetFirstLook() {
		t.Errorf("the eye reads %v", d)
	}
	// Also if the try goes on all the same, it's from another press.
	y.exec(`UPDATE gear_tries SET state = 'trying', ended_at = NULL, put_away = false`)
	y.exec(`UPDATE infrastructure_devices SET hand_over_at = $1`, y.clock.now())
	y.tend()
	is("by another press", "false somebody")
	y.exec(`UPDATE infrastructure_devices SET hand_over_at = NULL`)
	y.clock.advance(10 * time.Minute)
	press()
	y.says(3, "10.0.0.3")
	y.tend()
	is("by this press", "true gear")
}

// A stack has split into two parts, and neither is at its address. The larger one can't be worked on at the moment. That
// doesn't give the smaller one the history.
func TestIntegrationAPartThatFailsStillCounts(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	y.first()
	y.stackOf(1, 2, 3, 4)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.tend()
	for n, ip := range map[int]string{3: "10.0.0.2", 4: "10.0.0.3"} {
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.tend()
	part := func(ip string, at time.Time, units ...int) {
		serials, ports := unitsOf(units...)
		y.says(9, ip, ip)
		y.exec(`UPDATE gear_tries SET answered_at = $2, first_answered_at = $2, serial_numbers = $3::text::text[], port_macs = $4::text::macaddr[] WHERE ip = $1 AND state = 'trying'`, ip, at, serials, ports)
	}
	part("10.0.0.2", y.clock.now(), 2, 3, 4)
	part("10.0.0.3", y.clock.now().Add(time.Minute), 1)
	breaks(t, d, "infrastructure_devices", "UPDATE", "host(NEW.address) = '10.0.0.2'")
	y.clock.advance(time.Hour)
	y.round()
	y.clock.advance(25 * time.Hour)
	y.tend()
	if s := y.one(`SELECT host(address) || ' ' || (displaced_at IS NOT NULL) FROM infrastructure_devices WHERE name = 'ap-1'`); s != "10.0.0.1 true" {
		t.Errorf("the stack's record is at %s", s)
	}
}

// Five turn a login down, and before the next round, somebody presses to leave something alone. That tries the login on
// nothing new, and people hear that it's paused.
func TestIntegrationAPressSeesToThePauseFirst(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	for n := 3; n <= 7; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.tend()
	for n := 3; n <= 7; n++ {
		y.ends(fmt.Sprintf("10.0.0.%d", n), "refused")
	}
	for n := 8; n <= 9; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear("10.0.0.9").GetKey(), Read: false}}})
	y.tries("five have just turned it down")
	if q := y.questions(); !slices.Contains(q, "paused") {
		t.Errorf("people were asked %v", q)
	}
}

// What nobody can tell stays open, for days perhaps. Until something changes, a round writes nothing about it, and reads what's
// known once, however many there are.
func TestIntegrationWhatIsOpenCostsNothing(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.clock.advance(time.Minute)
	for n := 11; n <= 13; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.tend()
	for n := 11; n <= 13; n++ {
		y.says(1, fmt.Sprintf("10.0.0.%d", n))
	}
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	rows := func() string {
		return y.one(`SELECT string_agg(ip || ' ' || state || ' ' || xmin, ', ' ORDER BY ip) FROM gear_tries WHERE ip > '10.0.0.10'`)
	}
	was := rows()
	if strings.Count(was, "trying") != 3 {
		t.Fatalf("they aren't open: %s", was)
	}
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	if is := rows(); is != was {
		t.Errorf("the rows were written again: %s, and before %s", is, was)
	}
}

// Other hardware answers where a switch was. The settings say that it goes on by itself, and nobody can choose an eye for it
// there: what's there now would get into its history. If it hasn't turned up after an hour, people hear of it, once.
func TestIntegrationWhoIsLookedForSaysSo(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.tend()
	d := call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
	if d.GetDisplacedAt() == nil || !strings.Contains(d.GetMessage(), "Other hardware answers") {
		t.Errorf("the settings say %v", d)
	}
	refused(t, "an eye for it", y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "ap-1", "10.0.0.1")}, connect.CodeFailedPrecondition, "goes on by itself")
	if q := y.questions(); slices.Contains(q, "displaced") {
		t.Errorf("within minutes, people were told %v", q)
	}
	for range 3 {
		y.clock.advance(2 * time.Hour)
		y.tend()
	}
	if q := y.questions(); strings.Count(strings.Join(q, " "), "displaced") != 1 {
		t.Errorf("after hours, people were told %v", q)
	}
	y.again()
	call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "ap-1", "10.0.0.8")})
	y.read("somebody has said where it is, so it's set by hand")
}

// An eye takes the place of another one, for the same network and the same login. What was pressed for still holds. If the
// network gets one more, somebody has to press again, and hears of it if nobody does.
func TestIntegrationAnEyeInThePlaceOfAnother(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.clock.advance(time.Minute)
	y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan'), ('acme', 'north', 'hq', 'North', 'lan')`)
	y.enrolled("acme", "west")
	y.enrolled("acme", "north")
	y.exec(`UPDATE eye_keys SET approved = true`)
	eyes := func(ids ...string) bool {
		t.Helper()
		set := y.settings("10.0.0.0/24")
		set.EyeIds = ids
		return call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set}).GetNetwork().GetReadsByItselfSince() != nil
	}
	if !eyes("west") {
		t.Error("a replacement takes the press back")
	}
	if eyes("west", "north") {
		t.Error("one more eye goes on without a press")
	}
	y.tend()
	if q := y.questions(); slices.Contains(q, "changed") {
		t.Errorf("right away, people were told %v", q)
	}
	for range 3 {
		y.clock.advance(2 * time.Hour)
		y.tend()
	}
	if q := y.questions(); strings.Count(strings.Join(q, " "), "changed") != 1 {
		t.Errorf("after hours, people were told %v", q)
	}
}

// Something that only its maker says is gear answers over SNMPv3. People hear once that a tick is all that's missing. Of what
// doesn't answer, they hear nothing.
func TestIntegrationWhatOnlyNeedsATick(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	for n := 3; n <= 4; n++ {
		y.there(n, fmt.Sprintf("10.0.0.%d", n), false)
	}
	y.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) SELECT 'acme', 'dev-4', 'printer', 0.9, 'r', '{}', 1, now()`)
	y.answers("10.0.0.3", "\x80\x00\x00\x09\x01\x02\x03\x04") // Cisco's number
	for range 3 {
		y.tend()
		y.clock.advance(time.Hour)
	}
	y.tries("nobody has ticked it")
	if q := y.questions(); !slices.Equal(q, []string{"waits"}) {
		t.Errorf("people were asked %v", q)
	}
}

// A device is to be handed over, and it says that it has another address, which is excluded. It stays as it is, the list says
// why, and it isn't tried again and again.
func TestIntegrationAHandOverWithAnExcludedAddress(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "by hand", "10.0.0.3"), Access: v3("reader")})
	y.there(3, "10.0.0.3", true)
	y.answers("10.0.0.3", engineNo(3))
	call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.77", AddressSpaceId: "lan"})
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), HandOverKeys: []string{y.gear("10.0.0.3").GetHandOverKey()}})
	y.says(3, "10.0.0.3", "10.0.0.3", "10.0.0.77")
	y.tend()
	for range 3 {
		y.clock.advance(time.Hour)
		y.answers("10.0.0.3", engineNo(3))
		y.tend()
	}
	if s := y.one(`SELECT count(*)::text FROM gear_tries`); s != "1" {
		t.Errorf("it was tried %s times", s)
	}
	y.state("one of its addresses is excluded", "10.0.0.3", apiv1.GearState_GEAR_STATE_READ, "10.0.0.77 is excluded")
}

// One switch of a stack turns up at another address while the stack is off, with a MAC address of its own: nobody can tell. Then
// the stack is back with only the other one. Now it's clear that they're two, so it's asked again by itself, and read. As long
// as nothing changes, it's only looked at once.
func TestIntegrationUnclearSettlesByItself(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{A,B}', port_macs = '{00:00:5e:00:10:01}'`)
	y.clock.advance(3 * time.Hour)
	y.failed()
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	says := func() {
		y.says(9, "10.0.0.9", "10.0.0.9")
		y.exec(`UPDATE gear_tries SET serial_numbers = '{B}' WHERE ip = '10.0.0.9' AND state = 'trying'`)
	}
	says()
	y.tend()
	y.state("only half of it", "10.0.0.9", apiv1.GearState_GEAR_STATE_UNCLEAR, "ap-1")
	row := func() string {
		return y.one(`SELECT string_agg(state || ' ' || xmin, ', ') FROM gear_tries WHERE ip = '10.0.0.9'`)
	}
	y.tend()
	was := row()
	for range 3 {
		y.clock.advance(time.Hour)
		y.failed()
		y.answers("10.0.0.9", engineNo(9))
		y.tend()
	}
	if is := row(); is != was {
		t.Errorf("nothing has changed, and it's %s, and was %s", is, was)
	}

	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{A}'`)
	y.answered()
	y.tend()
	y.tries("the stack is back with the other one, and there are five minutes between two tries")
	y.clock.advance(betweenTries)
	y.answered()
	y.tend()
	y.tries("the stack is back with the other one", "10.0.0.9")
	says()
	y.tend()
	y.read("they're two", "ap-1 10.0.0.1", "ap-9 10.0.0.9")
}

// What a person has said about something that wasn't clear isn't looked at again.
func TestIntegrationAPersonsWordStays(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.clock.advance(3 * time.Hour)
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{A,B}', port_macs = '{00:00:5e:00:10:01}'`)
	y.failed()
	y.says(9, "10.0.0.9", "10.0.0.9")
	y.exec(`UPDATE gear_tries SET serial_numbers = '{B}' WHERE ip = '10.0.0.9' AND state = 'trying'`)
	y.tend()
	y.clock.advance(time.Minute)
	y.again()
	call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), Choices: []*apiv1.ReadGearRequest_Choice{{Key: y.gear("10.0.0.9").GetKey(), Read: false}}})
	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{A}'`)
	y.answered()
	y.tend()
	y.tries("somebody has said to leave it alone")
}

// A switch signs at its new address, and at the old one, somebody turns down the login: nobody can tell. Later, an eye sees that
// it's a printer. Once that has had the address for a while, the switch goes on by itself.
func TestIntegrationThePrinterTurnsUpLater(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`)
	y.clock.advance(time.Hour)
	turnsDown := func() {
		y.failed()
		y.exec(`UPDATE collection_coverage SET last_error = 'auth: it turns down the login' WHERE target_kind = 'device'`)
	}
	y.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1`, y.clock.now())
	turnsDown()
	y.shows("10.0.0.9")
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.state("somebody is at the old address", "10.0.0.9", apiv1.GearState_GEAR_STATE_UNCLEAR, "turns down the login")

	y.clock.advance(time.Hour)
	y.there(6, "10.0.0.1", false)
	y.clock.advance(time.Minute)
	turnsDown()
	y.tend()
	y.tries("it has only just been seen")
	y.clock.advance(25 * time.Minute)
	y.exec(`UPDATE bindings SET last_observed = $1 WHERE closed_at IS NULL`, y.clock.now())
	turnsDown()
	y.shows("10.0.0.9")
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.tries("it's a printer, and there are five minutes between two tries")
	y.clock.advance(betweenTries)
	turnsDown()
	y.tend()
	y.tries("it's a printer", "10.0.0.9")
	y.says(1, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("it goes on", "ap-1 10.0.0.9")
}

// Versions of configs count up for each eye. A device had another address when East was at a high one, and then West reads it,
// which is at a low one. What West reads counts from its next config on, whoever changes the eye, and however.
func TestIntegrationAnotherEyeCountsForItself(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(y *yard, id string){
		"by hand": func(y *yard, id string) {
			call(y.t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("west", "ap-1", "10.0.0.8")})
		},
		"back in service": func(y *yard, id string) {
			call(y.t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
			call(y.t, y.s.BringInfrastructureDeviceBack, &apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: id, PollerEyeId: "west"})
		},
		"its eye has left the network": func(y *yard, _ string) {
			y.exec(`UPDATE infrastructure_devices SET by_network = true`)
			set := y.settings("10.0.0.0/24")
			set.EyeIds = []string{"west"}
			call(y.t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: y.id, Settings: set})
			y.tend()
		},
		"found by another eye": func(y *yard, _ string) {
			y.exec(`UPDATE infrastructure_devices SET by_network = true, displaced_at = $1`, y.clock.now())
			y.exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', $1, 'west')`, y.id)
			y.tend()
			y.exec(`DELETE FROM engine_answers`)
			y.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', '10.0.0.8', 'west', $1, 3, $2, $2, $2)`, []byte(engineNo(1)), y.clock.now())
			y.exec(`DELETE FROM gear_tries`)
			y.tend()
			y.says(1, "10.0.0.8", "10.0.0.8")
			y.tend()
		},
		"the history of a stack goes on": func(y *yard, id string) {
			y.exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', $1, 'west')`, y.id)
			y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id, by_network) VALUES ('acme', 'part', 'hq', 'lan', 'part', '10.0.0.9', 'west', true)`)
			y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs) VALUES ('acme', 'part', $1, $1, '{SN1,SN2}', '{}')`, y.clock.now())
			y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{SN1,SN2,SN3}', part_since = $2, part_serials = '{SN1,SN2}' WHERE infrastructure_device_id = $1`, id, y.clock.now())
			y.exec(`UPDATE infrastructure_devices SET by_network = true, displaced_at = $2, other_at = $2, split_into = 'part', poller_eye_id = NULL WHERE infrastructure_device_id = $1`, id, y.clock.now())
			y.tend()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
			y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
			west := y.enrolled("acme", "west")
			y.exec(`UPDATE eye_keys SET approved = true`)
			y.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '10.0.0.251', 24, true, false, now())`)
			y.exec(`INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload) VALUES ('acme', 'east', 500, 'x', 'y')`)
			call(t, y.admin.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.77", AddressSpaceId: "lan"}) // any change
			call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "ap-1", "10.0.0.8")})
			if s := y.one(`SELECT (moved_after >= 500)::text FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id); s != "true" {
				t.Fatalf("East isn't at a high version: %s", s)
			}
			change(y, id)
			if s := y.one(`SELECT poller_eye_id || ' ' || (moved_after < 500) FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id); s != "west true" {
				t.Errorf("who reads it, and whether that one's configs count: %s", s)
			}
			if s := y.one(`SELECT (moved_after < $2)::text FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id, int64(west.config().GetVersion())); s != "true" { //nolint:gosec // it's a small one
				t.Error("what West reads under its newest config isn't taken")
			}
		})
	}
}

// A device that somebody has set by hand turns up at another address in the network. Nobody moves that by itself, so a person is
// asked: once, however many rounds go by, and it isn't tried again and again.
func TestIntegrationByHandAndElsewhereIsAskedOnce(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`UPDATE infrastructure_devices SET by_network = false`)
	y.clock.advance(3 * time.Hour)
	y.failed()
	y.shows("10.0.0.9")
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.tries("its MAC address is there", "10.0.0.9")
	y.says(1, "10.0.0.9", "10.0.0.9")
	for range 20 {
		y.tend()
		y.clock.advance(6 * time.Minute)
		y.failed()
		y.shows("10.0.0.9")
		y.answers("10.0.0.9", engineNo(1))
	}
	if s := y.one(`SELECT count(*) || ' ' || max(state) FROM gear_tries WHERE ip = '10.0.0.9'`); s != "1 unclear" {
		t.Errorf("tries, and how the last one has ended: %s", s)
	}
	if q := y.questions(); strings.Count(strings.Join(q, " "), "unclear") != 1 {
		t.Errorf("people were asked %v", q)
	}
	y.state("somebody has to say", "10.0.0.9", apiv1.GearState_GEAR_STATE_UNCLEAR, "set up by hand")
}

// With the switch off, whoever was displaced during a trial isn't looked for any more. So the settings don't say that it goes on
// by itself, and somebody can choose an eye for it.
func TestIntegrationSwitchedOffStrandsNobody(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
	y.tend()
	y.srv.cfg.ReadsGear, y.srv.cfg.Configs.ReadsGear = false, false
	d := call(t, y.s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
	if d.GetDisplacedAt() != nil || !strings.Contains(d.GetMessage(), "Choose an eye") {
		t.Errorf("the settings say %v", d)
	}
	call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "ap-1", "10.0.0.1")})
	if s := y.one(`SELECT poller_eye_id || ' ' || (displaced_at IS NULL) FROM infrastructure_devices`); s != "east true" {
		t.Errorf("then, it's %s", s)
	}
}

// All gear of a network was handed over, and nobody has chosen anything else there. When the network gets one more eye, people
// hear that somebody has to press again.
func TestIntegrationAChangeAfterHandingOver(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.exec(`DELETE FROM gear_choices`)
	y.exec(`UPDATE management_networks SET reads_since = NULL, widened_at = $1`, y.clock.now())
	y.clock.advance(2 * time.Hour)
	y.tend()
	if q := y.questions(); !slices.Contains(q, "changed") {
		t.Errorf("people were asked %v", q)
	}
}

// What a switch only hears over EDP is gear like what it hears over LLDP, so it's tried by itself after the press.
func TestIntegrationWhoSpeaksEDPIsGear(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.there(5, "10.0.0.5", false)
	y.answers("10.0.0.5", engineNo(5))
	y.tend()
	y.tries("nothing says that it's gear")
	y.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current)
		SELECT org_id, infrastructure_device_id, '0/1', 'edp', '00:00:5e:00:05:01', '1', '00:00:5e:00:05:01', 'closet', '{bridge}', '{10.0.0.5}', $1, $1, true FROM infrastructure_devices`, y.clock.now())
	if g := y.gear("10.0.0.5"); len(g.GetMarks()) != 1 || g.GetMarks()[0] != apiv1.GearMark_GEAR_MARK_EDP {
		t.Errorf("it's marked %v", g.GetMarks())
	}
	y.tend()
	y.tries("a switch hears it over EDP", "10.0.0.5")
}
