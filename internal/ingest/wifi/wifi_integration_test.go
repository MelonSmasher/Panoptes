//go:build integration

package wifi

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// world is an organization with two sites. The switch "core" is at the office, with access points on the ports ap and ap2 and nothing
// on port desk, and the switch "far" is at the warehouse, with an access point on port ap. "plain" is there too, and hears no neighbors.
//
// Package ingest has a test with real switch tables: TestIntegrationADormitoryWithoutSignIns.
type world struct {
	*testing.T
	pool *pgxpool.Pool
	now  time.Time
	// read is when the switches were read last, and before is the time before that.
	read, before time.Time
	n            int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldOn(t, dbtest.New(t).App)
}

func newWorldOn(t *testing.T, pool *pgxpool.Pool) *world {
	t.Helper()
	w := &world{T: t, pool: pool, now: time.Now().UTC().Truncate(24 * time.Hour).Add(-60*24*time.Hour + 8*time.Hour)}
	w.read, w.before = w.now, w.now
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Example')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'office', 'Office', 'lan'), ('acme', 'warehouse', 'Warehouse', 'lan')`)
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east'), ('acme', 'west', 'West', 'west')`)
	for i, s := range [][2]string{{"core", "office"}, {"far", "warehouse"}, {"plain", "warehouse"}} {
		w.device(s[0] + "-dev")
		w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', $1, $1, $2::text::inet, $3, 'lan', $1 || '-dev')`,
			s[0], fmt.Sprintf("192.0.2.%d", i+1), s[1])
		w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, forwarding_at) VALUES ('acme', $1, $1, $2, $2)`, s[0], w.now)
		if s[0] != "plain" {
			w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current)
				SELECT 'acme', $1, p, 'lldp', p || '-' || $1, 'eth0', p || '-' || $1, '{wlan_access_point}', $2, $2, true FROM unnest(ARRAY['ap', 'ap2']) p`, s[0], w.now)
		}
	}
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.Helper()
	if _, err := w.pool.Exec(w.Context(), sql, args...); err != nil {
		w.Fatalf("%s: %v", sql, err)
	}
}

// device makes one, with its MAC addresses.
func (w *world) device(id string, macs ...string) {
	w.Helper()
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now)
	for _, mac := range macs {
		w.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
	}
}

// devices makes d1 and so on, each with the address of its number.
func (w *world) devices(from, to int, mac func(int) string) {
	w.Helper()
	for i := from; i <= to; i++ {
		w.device(fmt.Sprintf("d%d", i), mac(i))
	}
}

// mac is one that somebody registered, and phone one that a phone made up.
func mac(n int) string   { return fmt.Sprintf("00:00:5e:00:%02x:%02x", 0x53+n>>8, n&255) }
func phone(n int) string { return fmt.Sprintf("02:00:5e:00:%02x:%02x", 0x53+n>>8, n&255) }

// signs has a device sign in to a Wi-Fi now, as package nps stores it.
func (w *world) signs(mac, name string) {
	w.Helper()
	w.n++
	w.exec(`INSERT INTO signin_wifi AS t (org_id, mac, server_id, name, since, last_at, number, ticks, nas) VALUES ('acme', $1::text::macaddr, 'east', $2, $3, $3, $4, $4, 'ap-lobby')
		ON CONFLICT (org_id, mac) DO UPDATE SET name = excluded.name, last_at = excluded.last_at, number = excluded.number, ticks = excluded.ticks,
			since = CASE WHEN t.name = excluded.name THEN t.since ELSE excluded.since END, told = CASE WHEN t.name = excluded.name THEN t.told END`, mac, name, w.now, w.n)
}

// plugs has it sign in over a cable now.
func (w *world) plugs(mac, kind string) {
	w.Helper()
	w.n++
	w.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		VALUES ('acme', 'east', $1::text::macaddr, $2, 'S-1-5-21-1', '', $3::timestamptz::date, $3, $3, 1, $4, $4, 'EXAMPLE\sam', '', '', 'Ethernet', '', '')`, mac, kind, w.now, w.n)
}

// at has a switch find a device on a port in a VLAN from now on, and nowhere else. As in ingest, history has where it was, and the last
// reading that still had it there.
func (w *world) at(mac, on, port string, vlan int) {
	w.Helper()
	w.exec(`WITH was AS (DELETE FROM locations WHERE mac = $1::text::macaddr RETURNING *)
		INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, CASE WHEN current THEN greatest(last_seen, $2) ELSE last_seen END, $3, 'moved' FROM was`, mac, w.before, w.now)
	w.also(mac, on, port, vlan)
}

// also is the same, and it stays where it was as well.
func (w *world) also(mac, on, port string, vlan int) {
	w.Helper()
	w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1::text::macaddr, $2, $3, $3 || '-dev', $4, $5, $5, true)`, mac, vlan, on, port, w.now)
}

// drifts has a switch find it in another VLAN while it still has the old one, as most do for some minutes, and only there in the reading
// after that. Ingest keeps the old place in locations then, and it's not in the history.
func (w *world) drifts(mac, on, port string, vlan int) {
	w.Helper()
	w.also(mac, on, port, vlan)
	w.later(5 * time.Minute)
	w.exec(`UPDATE locations SET current = false, last_seen = greatest(last_seen, $4) WHERE mac = $1::text::macaddr AND (infrastructure_device_id, vlan) <> ($2, $3)`, mac, on, vlan, w.before)
}

// leaves says that the reading now doesn't have it any more.
func (w *world) leaves(mac string, before time.Duration) {
	w.Helper()
	w.exec(`UPDATE locations SET current = false, last_seen = greatest(last_seen, $2) WHERE mac = $1::text::macaddr`, mac, w.now.Add(-before))
}

// later lets time pass, and has the switches read. Whoever is somewhere is still there.
func (w *world) later(d time.Duration) {
	w.Helper()
	w.now = w.now.Add(d)
	w.read, w.before = w.now, w.read
	w.exec(`UPDATE infrastructure_state SET forwarding_at = $1`, w.now)
}

func (w *world) run() Count {
	w.Helper()
	c, err := Run(w.Context(), w.pool, "acme", w.now)
	if err != nil {
		w.Fatal(err)
	}
	return c
}

func text(w *world, sql string, args ...any) string {
	w.Helper()
	rows, _ := w.pool.Query(w.Context(), sql, args...)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		w.Fatal(err)
	}
	return strings.Join(list, ", ")
}

// learned is what's known of the VLANs, as "site/VLAN name".
func (w *world) learned(when, want string) {
	w.Helper()
	if got := text(w, `SELECT site_id || '/' || vlan || ' ' || name FROM wifi_learned WHERE org_id = 'acme' ORDER BY site_id, vlan, name`); got != want {
		w.Errorf("%s: the names are %q, want %q", when, got, want)
	}
}

// on is the Wi-Fi of a device, with the VLAN where it's on it for sure, and in brackets if it isn't on it any more.
func (w *world) on(when, id, want string) {
	w.Helper()
	if got := text(w, `SELECT CASE WHEN is_now THEN name || coalesce(' ' || switch || '/' || vlan, '') ELSE '(' || name || ')' END FROM device_wifi('acme', $1)`, id); got != want {
		w.Errorf("%s: %s is on %q, want %q", when, id, got, want)
	}
}

func (w *world) version(id string) (n int) {
	w.Helper()
	if err := w.pool.QueryRow(w.Context(), `SELECT version FROM devices WHERE device_id = $1`, id).Scan(&n); err != nil {
		w.Fatal(err)
	}
	return n
}

func TestIntegrationLearnsFromTwoDevices(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 3, mac)
	w.device("guest", mac(9))
	w.device("printer", mac(10))
	w.at(mac(9), "core", "ap", 30)
	w.at(mac(10), "core", "desk", 30)
	w.at(mac(1), "core", "ap", 30)
	w.signs(mac(1), "Staff")
	w.run()
	w.learned("right after the sign-in", "")
	w.later(12 * time.Minute)
	if c := w.run(); c.Seen != 1 {
		t.Errorf("one sign-in has a place, got %+v", c)
	}
	w.learned("one device can have moved", "")
	before := w.version("guest")
	w.at(mac(2), "core", "ap", 30)
	w.signs(mac(2), "Staff")
	w.later(12 * time.Minute)
	if c := w.run(); c.VLANs != 1 {
		t.Errorf("one VLAN has a name, got %+v", c)
	}
	w.learned("two devices", "office/30 Staff")
	if w.version("guest") != before+1 || w.version("printer") != 1 {
		t.Errorf("the guest behind the access point went from version %d to %d, and the printer on a cable to %d", before, w.version("guest"), w.version("printer"))
	}
	if c := w.run(); c != (Count{}) || w.version("guest") != before+1 {
		t.Errorf("nothing has changed since, got %+v", c)
	}
	// The same VLAN is another one elsewhere, and a VLAN can have two.
	w.at(mac(3), "far", "ap", 30)
	w.signs(mac(3), "Lab")
	w.later(12 * time.Minute)
	w.run()
	w.learned("one device at the other site", "office/30 Staff")
	w.later(13 * time.Hour)
	w.signs(mac(3), "Lab")
	w.later(12 * time.Minute)
	w.run()
	w.learned("the same one again, half a day later", "office/30 Staff, warehouse/30 Lab")
	for _, m := range []int{1, 2} {
		w.signs(mac(m), "Guests")
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("two in one VLAN", "office/30 Guests, office/30 Staff, warehouse/30 Lab")
}

func TestIntegrationLearnsNothingWrong(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 6, mac)
	// each has three devices do something, and then a run after 12 minutes.
	each := func(what string, do func(mac string), then ...func(mac string)) {
		t.Helper()
		for _, table := range []string{"wifi_seen", "wifi_learned", "signin_wifi", "signin_days", "locations"} {
			w.exec(`DELETE FROM ` + table)
		}
		w.later(3 * time.Hour) // what was before is long over
		for i := range 3 {
			do(mac(i + 1))
		}
		for _, next := range then {
			w.later(4 * time.Minute)
			for i := range 3 {
				next(mac(i + 1))
			}
		}
		w.later(12 * time.Minute)
		if c := w.run(); c.Seen != 0 {
			t.Errorf("%s: %d sign-ins had a place", what, c.Seen)
		}
		w.learned(what, "")
	}
	nothing := func(string) {}
	each("no switch has them", func(m string) { w.signs(m, "Staff") })
	each("the VLAN isn't known", func(m string) { w.at(m, "core", "ap", 0); w.signs(m, "Staff") })
	each("they're in two VLANs", func(m string) { w.at(m, "core", "ap", 30); w.also(m, "core", "ap", 40); w.signs(m, "Staff") })
	each("they've signed in over a cable since", func(m string) {
		w.signs(m, "Staff")
		w.now = w.now.Add(time.Second)
		w.at(m, "core", "desk", 30)
		w.plugs(m, "person")
	})
	// They leave for a Wi-Fi without sign-ins before any run has seen them where they signed in.
	each("they've left since", func(m string) { w.at(m, "core", "ap", 30); w.signs(m, "Staff") }, nothing, func(m string) { w.at(m, "core", "ap2", 40) })
	// They were on Staff two days ago, and come back from the one without sign-ins. The switch still has them there for a while.
	w.later(48 * time.Hour)
	each("they've come from elsewhere", func(m string) {
		w.signs(m, "Staff")
		w.exec(`UPDATE signin_wifi SET since = since - interval '2 days'`)
		w.at(m, "core", "ap2", 40)
		w.now = w.now.Add(time.Second)
		w.signs(m, "Staff")
	}, nothing, func(m string) { w.at(m, "core", "ap", 30) })
	// They leave right after the sign-in, and a reading still has them in the old VLAN as well.
	each("a reading had them in both VLANs", func(m string) { w.at(m, "core", "ap", 30); w.signs(m, "Staff") }, nothing, func(m string) { w.drifts(m, "core", "ap2", 40) })
	// The same without any reading in between: they turn up half an hour later.
	each("a place that begins long after it", func(m string) { w.signs(m, "Staff") }, nothing, nothing, nothing, nothing, nothing, nothing, nothing, func(m string) { w.at(m, "core", "ap", 60) })

	// Three stay where they signed in, and that's what counts. What they do later says nothing.
	for i := range 3 {
		w.at(mac(i+4), "core", "ap", 30)
		w.signs(mac(i+4), "Staff")
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("those who stayed", "office/30 Staff")
	for i := range 3 {
		w.at(mac(i+4), "core", "desk", 50)
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("moved without a sign-in", "office/30 Staff")
}

// Phones make up their addresses. Many of them on one day can be one phone.
func TestIntegrationMadeUpAddressesAreOneDevice(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 5, phone)
	w.devices(6, 6, mac)
	day := func(from, to int) {
		t.Helper()
		for i := from; i <= to; i++ {
			w.at(phone(i), "core", "ap", 30)
			w.signs(phone(i), "Staff")
		}
		w.later(12 * time.Minute)
		w.run()
	}
	day(1, 3)
	w.learned("three made-up addresses on one day", "")
	w.at(mac(6), "core", "ap", 30)
	w.signs(mac(6), "Staff")
	w.later(12 * time.Minute)
	w.run()
	w.learned("and one that isn't", "office/30 Staff")
	w.exec(`DELETE FROM wifi_seen WHERE mac = $1::text::macaddr`, mac(6))
	w.exec(`DELETE FROM signin_wifi WHERE mac = $1::text::macaddr`, mac(6))
	w.run()
	w.learned("without that one", "")
	w.later(24 * time.Hour)
	day(4, 5)
	w.learned("others on the next day", "office/30 Staff")
}

// A name counts if enough of those who are there say it.
func TestIntegrationAGoodPartHasToSignIn(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 60, mac)
	be := func(from, to int, on, port string, vlan int, name string) {
		t.Helper()
		for i := from; i <= to; i++ {
			w.at(mac(i), on, port, vlan)
			if name != "" {
				w.signs(mac(i), name)
			}
		}
	}
	then := func(when, want string) {
		t.Helper()
		w.later(12 * time.Minute)
		w.run()
		w.learned(when, want)
	}
	be(1, 2, "core", "ap", 40, "Staff")
	be(3, 9, "core", "ap2", 40, "")
	then("two of nine", "")
	be(9, 40, "core", "desk", 40, "")
	then("two of eight, which is a quarter, and many others on cables", "office/40 Staff")
	// Once it's there, it takes more for it to go.
	be(9, 16, "core", "ap2", 40, "")
	then("an eighth", "office/40 Staff")
	be(17, 17, "core", "ap2", 40, "")
	then("less than an eighth", "")
	be(17, 17, "core", "desk", 40, "")
	then("an eighth again", "")

	// Where no access point is known, everybody counts.
	be(1, 2, "plain", "p1", 40, "Staff")
	be(3, 9, "plain", "p2", 40, "")
	then("without an access point, less than a quarter", "")
	be(9, 9, "core", "desk", 40, "")
	then("without an access point, a quarter", "warehouse/40 Staff")

	// One access point announces itself and another one doesn't. Phones are hardly ever on a cable, so they count behind either.
	w.devices(301, 320, phone)
	for i := 301; i <= 320; i++ {
		w.at(phone(i), "core", "desk", 80)
	}
	be(1, 2, "core", "ap", 80, "Staff")
	be(18, 23, "core", "ap", 80, "")
	then("most are behind an access point that nobody knows", "")

	// A small one shares the VLAN of a large one: 2 of 20 is a tenth, and 2 of 21 isn't.
	be(41, 58, "core", "ap", 70, "Staff")
	be(1, 2, "core", "ap", 70, "Visitors")
	then("a tenth of those who sign in", "office/70 Staff, office/70 Visitors")
	be(59, 59, "core", "ap", 70, "Staff")
	then("less than that", "office/70 Staff")
}

// Those who were there before sign-ins had names say nothing, and neither do holidays.
func TestIntegrationOnlyTheSameDaysCount(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 50, mac)
	// It's on Wi-Fi all the time, and never signs in.
	w.device("printer", mac(99))
	w.at(mac(99), "core", "ap2", 30)
	for i := 3; i <= 30; i++ {
		w.at(mac(i), "core", "ap", 30)
	}
	w.later(24 * time.Hour)
	for i := 3; i <= 30; i++ {
		w.leaves(mac(i), 5*time.Minute)
	}
	w.later(3 * 24 * time.Hour)
	for i := 1; i <= 2; i++ {
		w.at(mac(i), "core", "ap", 30)
		w.signs(mac(i), "Staff")
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("28 others were there before", "office/30 Staff")

	// Nobody but the printer is there for five weeks, and nobody signs in either.
	for i := 1; i <= 2; i++ {
		w.leaves(mac(i), 0)
	}
	w.later(35 * 24 * time.Hour)
	w.run()
	w.learned("after the holidays", "office/30 Staff")

	// The sign-in server is off for three weeks. The same devices are there.
	for i := 1; i <= 2; i++ {
		w.at(mac(i), "core", "ap", 30)
	}
	w.later(21 * 24 * time.Hour)
	w.run()
	w.learned("without the sign-in server", "office/30 Staff")

	// It's only for guests with a password now. The name goes at the next run.
	for i := 31; i <= 50; i++ {
		w.at(mac(i), "core", "ap", 30)
	}
	w.run()
	w.learned("a crowd that never signs in", "")
	if got := text(w, `SELECT array_to_string(names, '+') FROM wifi_told`); got != "" {
		t.Errorf("the index was told %q, and there's nothing", got)
	}
}

// Many sign in once and stay for days. So who was there before the first name was written down can't have said one, and nobody can tell.
func TestIntegrationWhoWasThereBeforeSaysNothing(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 90, mac)
	be := func(from, to, vlan int) {
		t.Helper()
		for i := from; i <= to; i++ {
			w.at(mac(i), "core", "ap", vlan)
		}
	}
	then := func(when, want string) {
		t.Helper()
		w.later(12 * time.Minute)
		w.run()
		w.learned(when, want)
	}
	be(1, 17, 30)  // the staff's
	be(18, 40, 40) // the guests', who never sign in
	w.later(8 * time.Hour)
	be(41, 42, 30)
	w.signs(mac(41), "Staff")
	w.signs(mac(42), "Staff")
	be(43, 43, 30)
	// Two of the guests have just been on the other one, and no switch has seen them there. They've been where they are all along.
	w.signs(mac(18), "Staff")
	w.signs(mac(19), "Staff")
	then("two of the three who have come, and 17 who were there before", "office/30 Staff")

	// Of the guests, nobody has come yet. Then two do, and those who went astray are still among the ones from before.
	be(44, 45, 40)
	then("two guests have come", "office/30 Staff")
	be(18, 19, 50)
	w.later(time.Hour)
	be(18, 19, 40)
	w.signs(mac(18), "Staff")
	w.signs(mac(19), "Staff")
	be(46, 50, 40)
	then("two who are back and astray, of nine who have come", "office/30 Staff")

	// The staff's have no newcomers without a sign-in, so the name stays, whoever else is there.
	w.later(12 * 24 * time.Hour)
	then("12 days later", "office/30 Staff")
	// After 14 days, everybody counts: 2 of 20 is less than an eighth.
	w.later(2 * 24 * time.Hour)
	then("after 14 days", "")
	be(51, 52, 30)
	w.signs(mac(51), "Staff")
	w.signs(mac(52), "Staff")
	be(53, 54, 30)
	w.signs(mac(53), "Staff")
	w.signs(mac(54), "Staff")
	then("6 of 24", "office/30 Staff")
}

// Those who were there before sign in again without going anywhere, and whoever comes doesn't. A quarter of everybody is enough, too.
func TestIntegrationWhoSignsInAgainInPlaceCounts(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 20, mac)
	for i := 1; i <= 10; i++ {
		w.at(mac(i), "core", "ap", 30)
	}
	w.later(8 * time.Hour)
	for i := 1; i <= 5; i++ {
		w.signs(mac(i), "Staff")
	}
	for i := 11; i <= 20; i++ {
		w.at(mac(i), "core", "ap", 30)
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("5 of 20, and none of the 10 who have come", "office/30 Staff")
}

// The sign-in server decides who gets into which VLAN, so one Wi-Fi leads to several at a site. Each has its name by those who are in it.
func TestIntegrationOneWiFiInSeveralVLANs(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 12, mac)
	be := func(from, to int, port string, vlan int, signs bool) {
		t.Helper()
		for i := from; i <= to; i++ {
			w.at(mac(i), "core", port, vlan)
			if signs {
				w.signs(mac(i), "Campus")
			}
		}
	}
	be(1, 2, "ap", 20, true)
	be(3, 4, "ap", 30, true)
	w.at(mac(5), "far", "ap", 70)
	w.at(mac(6), "far", "ap", 70)
	w.signs(mac(5), "Campus")
	w.signs(mac(6), "Campus")
	w.later(12 * time.Minute)
	w.run()
	w.learned("employees, students, and the other site", "office/20 Campus, office/30 Campus, warehouse/70 Campus")
	w.on("an employee", "d1", "Campus core/20")
	w.on("a student", "d3", "Campus core/30")
	w.on("at the other site", "d5", "Campus far/70")

	// Students come, and most of them don't sign in again. That's nothing to the employees'.
	be(7, 12, "ap2", 30, false)
	w.later(12 * time.Minute)
	w.run()
	w.learned("many students", "office/20 Campus, office/30 Campus, warehouse/70 Campus")
	be(3, 4, "desk", 1, false)
	for i := 3; i <= 4; i++ {
		w.exec(`DELETE FROM wifi_seen WHERE mac = $1::text::macaddr`, mac(i))
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("no student has signed in any more", "office/20 Campus, warehouse/70 Campus")
	w.on("the employees are still on it", "d1", "Campus core/20")

	// Somebody has another role now, and is in the other VLAN without another sign-in.
	be(3, 4, "ap", 30, true)
	be(7, 12, "desk", 1, false)
	w.later(12 * time.Minute)
	w.run()
	w.learned("students again", "office/20 Campus, office/30 Campus, warehouse/70 Campus")
	be(1, 1, "ap", 30, false)
	w.on("from one VLAN of it to the other", "d1", "Campus core/30")
}

func TestIntegrationForgetsNames(t *testing.T) {
	w := newWorld(t)
	w.devices(0, 3, mac)
	for i := range 4 {
		w.at(mac(i), "core", "ap", 30)
	}
	day := func(name string, devices ...int) {
		t.Helper()
		for _, i := range devices {
			w.signs(mac(i), name)
		}
		w.later(12 * time.Minute)
		w.run()
		w.later(24*time.Hour - 12*time.Minute)
	}
	day("Old", 0, 1)
	for range 13 {
		day("New", 2, 3)
	}
	w.learned("13 days with a new name", "office/30 New, office/30 Old")
	day("New", 2, 3)
	day("New", 2, 3)
	w.learned("15 days with a new name", "office/30 New")
	if got := text(w, `SELECT array_to_string(names, '+') FROM wifi_told`); got != "New" {
		t.Errorf("the index was told %q", got)
	}
	// What follows from a server's reports goes with it.
	w.exec(`DELETE FROM signin_servers WHERE server_id = 'east'`)
	w.run()
	w.learned("without the server", "")
	if got := text(w, `SELECT array_to_string(names, '+') FROM wifi_told`); got != "" {
		t.Errorf("the index was told %q, and there's nothing", got)
	}
}

// staff has VLAN 30 at the office known as Staff's, by two who stay there.
func (w *world) staff() {
	w.Helper()
	w.devices(101, 102, mac)
	for i := 101; i <= 102; i++ {
		w.at(mac(i), "core", "ap", 30)
		w.signs(mac(i), "Staff")
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("the staff's", "office/30 Staff")
}

func TestIntegrationStillOnIt(t *testing.T) {
	w := newWorld(t)
	w.device("laptop", mac(1), mac(2))
	w.device("other", mac(3))
	w.on("without any sign-in", "laptop", "")
	w.signs(mac(1), "Staff")
	w.on("no switch knows it", "laptop", "Staff")
	w.at(mac(1), "core", "ap", 30)
	w.signs(mac(1), "Staff")
	w.later(5 * time.Minute)
	w.on("it can still be the VLAN from before", "laptop", "Staff")
	w.later(7 * time.Minute)
	if c := w.run(); c.Devices != 1 || w.version("laptop") != 2 {
		t.Errorf("the index hears of it: %+v, version %d", c, w.version("laptop"))
	}
	w.on("on the access point, and nobody has learned anything yet", "laptop", "Staff core/30")
	w.staff()
	w.on("in the staff's VLAN", "laptop", "Staff core/30")

	w.later(5 * time.Hour)
	w.at(mac(1), "far", "ap", 30)
	w.on("the same VLAN, but at another site", "laptop", "(Staff)")
	w.at(mac(1), "core", "ap2", 30)
	w.on("back without a sign-in, on another access point", "laptop", "Staff core/30")
	w.at(mac(1), "core", "ap", 40)
	w.on("in another VLAN", "laptop", "(Staff)")
	w.at(mac(1), "core", "desk", 30)
	w.on("in the same VLAN, on a cable", "laptop", "(Staff)")
	w.at(mac(1), "core", "ap", 0)
	w.on("the VLAN isn't known for now", "laptop", "Staff")
	w.exec(`INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ('acme', 'office', 41, 'Staff')`)
	w.at(mac(1), "core", "ap", 41)
	w.on("another VLAN of that Wi-Fi, as somebody says", "laptop", "Staff core/41")

	// A cable has another MAC address.
	w.signs(mac(1), "Staff")
	w.run()
	version := w.version("laptop")
	w.later(time.Minute)
	w.plugs(mac(2), "hint")
	w.on("a computer was refused on a cable", "laptop", "Staff core/41")
	w.plugs(mac(2), "computer")
	w.on("signed in over a cable", "laptop", "(Staff)")
	if w.run(); w.version("laptop") != version+1 {
		t.Errorf("the index hears of the cable: version %d, was %d", w.version("laptop"), version)
	}
	w.later(5 * time.Minute)
	w.on("in a dock, and the access point still has its other card", "laptop", "Staff core/41")
	if w.run(); w.version("laptop") != version+2 {
		t.Errorf("the index hears that it's on both: version %d, was %d", w.version("laptop"), version)
	}
	w.plugs(mac(1), "computer")
	w.later(5 * time.Minute)
	w.on("the same card is on a cable", "laptop", "(Staff)")
	w.signs(mac(1), "Staff")
	w.on("on Wi-Fi again", "laptop", "Staff")
	w.later(time.Hour)
	w.at(mac(2), "core", "desk", 10)
	w.later(time.Minute)
	w.on("on both", "laptop", "Staff core/41")
	w.leaves(mac(1), 0)
	w.on("only the cable is left", "laptop", "(Staff)")
	w.signs(mac(2), "Guests")
	w.on("the newest counts, whichever address", "laptop", "Guests")
	// Of an address that two devices have, nobody knows who it was.
	w.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1::text::macaddr, 'lan', 'other')`, mac(2))
	w.on("a clone", "other", "")
}

// The next Wi-Fi may be one without sign-ins, and then no sign-in says that somebody has left.
func TestIntegrationLeavingForAWiFiWithoutSignIns(t *testing.T) {
	w := newWorld(t)
	w.staff()
	w.devices(1, 6, mac)
	w.devices(201, 220, phone) // on the one without sign-ins, all day
	for i := 201; i <= 220; i++ {
		w.at(phone(i), "core", "ap2", 40)
	}

	// d1 leaves after a reading, and d2 before any.
	w.at(mac(1), "core", "ap", 30)
	for i := 1; i <= 2; i++ {
		w.signs(mac(i), "Staff")
	}
	w.later(4 * time.Minute)
	w.later(5 * time.Minute)
	for i := 1; i <= 2; i++ {
		w.at(mac(i), "core", "ap2", 40)
		w.on("found on the one without sign-ins", fmt.Sprintf("d%d", i), "(Staff)")
	}
	w.later(5 * time.Minute)
	w.run()
	w.learned("after that", "office/30 Staff")
	w.on("a run later", "d2", "(Staff)")

	// d3 was there all morning, is on Staff for a minute, and no switch ever sees it.
	w.at(mac(3), "core", "ap2", 40)
	w.later(3 * time.Hour)
	w.signs(mac(3), "Staff")
	w.later(4 * time.Minute)
	w.on("the switch can still have the old one", "d3", "Staff")
	w.run()
	version := w.version("d3")
	w.later(10 * time.Minute)
	w.on("it's still in the old one", "d3", "(Staff)")
	if w.run(); w.version("d3") != version+1 {
		t.Errorf("the index hears that d3 isn't on it: version %d, was %d", w.version("d3"), version)
	}

	// d4 comes to stay. The switch has it in the old one after the sign-in, too.
	w.signs(mac(4), "Staff")
	w.exec(`UPDATE signin_wifi SET since = since - interval '2 days', last_at = last_at - interval '2 days' WHERE mac = $1::text::macaddr`, mac(4)) // it has been before
	w.at(mac(4), "core", "ap2", 40)
	w.later(time.Hour)
	w.signs(mac(4), "Staff")
	w.later(time.Minute)
	w.on("just arrived", "d4", "Staff")
	w.run()
	if got := text(w, `SELECT vlan::text FROM wifi_seen WHERE mac = $1::text::macaddr`, mac(4)); got != "" {
		t.Errorf("a run while the switch still has the old place takes VLAN %s for the staff's", got)
	}
	w.later(5 * time.Minute)
	w.at(mac(4), "core", "ap", 30)
	w.on("found in the staff's VLAN", "d4", "Staff core/30")
	w.at(mac(4), "core", "ap2", 40)
	w.on("and back", "d4", "(Staff)")

	// d6 looks in on a Wi-Fi that no VLAN is known for, and a reading has it in both. It's back where it was all day.
	w.at(mac(6), "core", "ap2", 40)
	w.later(time.Hour)
	w.signs(mac(6), "Lab")
	w.later(4 * time.Minute)
	w.also(mac(6), "core", "ap", 90)
	w.later(5 * time.Minute)
	w.exec(`UPDATE locations SET current = false, last_seen = $2 WHERE mac = $1::text::macaddr AND vlan = 90`, mac(6), w.before)
	w.later(5 * time.Minute)
	w.on("it has been somewhere else since", "d6", "(Lab)")

	// d5 is in a VLAN of its own that nobody has learned, before any other place is known for that Wi-Fi.
	w.at(mac(5), "far", "ap", 77)
	w.signs(mac(5), "Lab")
	w.later(20 * time.Minute)
	w.on("where nothing is known", "d5", "Lab far/77")
	w.at(mac(5), "far", "ap", 78)
	w.on("gone somewhere else", "d5", "(Lab)")
}

// Whether somebody in a VLAN without a name is on a Wi-Fi depends on whether that Wi-Fi has a VLAN there. So they're indexed again when
// it gets its first one, or loses the last.
func TestIntegrationTheFirstVLANOfAWiFi(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 1, mac)
	w.at(mac(1), "core", "ap", 50)
	w.signs(mac(1), "Staff")
	w.later(20 * time.Minute)
	w.run()
	w.on("no VLAN is known", "d1", "Staff core/50")
	w.later(3 * time.Hour)
	w.run()
	before := w.version("d1")
	w.staff()
	w.on("another one is", "d1", "(Staff)")
	if got := w.version("d1"); got != before+1 {
		t.Errorf("with the first VLAN, it went from version %d to %d", before, got)
	}
	w.later(3 * time.Hour)
	if c := w.run(); c != (Count{}) {
		t.Errorf("nothing has changed since, got %+v", c)
	}
	w.exec(`DELETE FROM wifi_seen WHERE vlan = 30`)
	w.run()
	w.learned("without it", "")
	w.on("none is known again", "d1", "Staff core/50")
	if got := w.version("d1"); got != before+2 {
		t.Errorf("without the last VLAN, it went from version %d to %d", before+1, got)
	}
}

// Three cases in which nothing but time or another card says that it has left.
func TestIntegrationLeftWithoutAWord(t *testing.T) {
	w := newWorld(t)
	w.staff()
	w.device("laptop", mac(1), mac(2))
	w.at(mac(1), "core", "ap", 30)
	w.signs(mac(1), "Staff")
	w.later(20 * time.Minute)
	w.on("there", "laptop", "Staff core/30")

	// The switch isn't read any more, and the laptop is in a dock elsewhere.
	w.now = w.now.Add(20 * time.Hour)
	w.at(mac(2), "far", "desk", 10)
	w.on("in a dock, while its switch is silent", "laptop", "(Staff)")

	// A phone has two addresses since it was merged. The second one is on a Wi-Fi without sign-ins.
	w.later(0)
	w.device("phone", phone(1), phone(2))
	w.at(phone(1), "core", "ap", 30)
	w.signs(phone(1), "Staff")
	w.later(20 * time.Minute)
	w.exec(`UPDATE infrastructure_state SET forwarding_at = forwarding_at - interval '1 hour' WHERE infrastructure_device_id = 'core'`)
	w.now = w.now.Add(30 * time.Minute)
	w.at(phone(2), "far", "ap", 40)
	w.on("its other address is on another one", "phone", "(Staff)")
	w.at(phone(2), "core", "ap2", 30)
	w.on("its other address is on the same one", "phone", "Staff")

	// Visitors have none. Nobody sees it for days.
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'phone'`, w.now)
	w.on("a visitor", "phone", "")
	w.exec(`UPDATE devices SET visitor_since = NULL, status = 'stale' WHERE device_id = 'phone'`)
	w.on("not seen for long", "phone", "(Staff)")
}

// What the index was told is about the device, whichever of its addresses is the newest.
func TestIntegrationBetweenItsOwnAddresses(t *testing.T) {
	w := newWorld(t)
	w.device("phone", phone(1), phone(2))
	turn := func(mac, name string) {
		t.Helper()
		before := w.version("phone")
		w.later(12 * time.Minute)
		w.signs(mac, name)
		if w.run(); w.version("phone") != before+1 {
			t.Errorf("%s on %s: version %d, was %d", mac, name, w.version("phone"), before)
		}
	}
	turn(phone(1), "Staff")
	turn(phone(2), "Guests")
	turn(phone(1), "Staff")
	turn(phone(2), "Guests")
}

// One part that fails doesn't keep the others from their work.
func TestIntegrationOneFailureDoesntStopTheRest(t *testing.T) {
	d := dbtest.New(t)
	w := newWorldOn(t, d.App)
	w.devices(1, 7, mac)
	for i := 1; i <= 7; i++ {
		w.at(mac(i), "core", "ap", 30+10*(i/3))
		w.signs(mac(i), fmt.Sprintf("Wi-Fi %d", i/3))
	}
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION public.fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not this one'; END $$;
		CREATE TRIGGER fails BEFORE INSERT ON wifi_told FOR EACH ROW WHEN (NEW.vlan = 40) EXECUTE FUNCTION public.fails()`); err != nil {
		t.Fatal(err)
	}
	w.later(12 * time.Minute)
	c, err := Run(t.Context(), w.pool, "acme", w.now)
	if err == nil || !strings.Contains(err.Error(), "not this one") || c.Devices != 7 {
		t.Errorf("got %+v, %v", c, err)
	}
	if got := text(w, `SELECT vlan::text FROM wifi_told ORDER BY vlan`); got != "30, 50" {
		t.Errorf("the index was told of the VLANs %q", got)
	}
}

// An access point that's read says its names itself. Then nobody has to sign in, as long as it's clear which VLAN they lead to.
func TestIntegrationAccessPointsSayTheirNames(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 12, mac)
	for _, ap := range []string{"hall", "barn"} {
		w.device(ap+"-dev", map[string]string{"hall": "00:00:5e:00:54:01", "barn": "00:00:5e:00:54:02"}[ap])
		w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', $1, $1, ('192.0.2.' || CASE $1 WHEN 'hall' THEN 11 ELSE 12 END)::inet, 'office', 'lan', $1 || '-dev')`, ap)
		w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, forwarding_at) VALUES ('acme', $1, $1, $2, $2)`, ap, w.now)
		w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1 || '-dev', 'WAP', 0.9, 'x', '[]', 1, $2)`, ap, w.now)
	}
	w.exec(`UPDATE infrastructure_neighbors SET remote_device_id = CASE port WHEN 'ap' THEN 'hall' ELSE 'barn' END WHERE infrastructure_device_id = 'core'`)
	says := func(ap string, names ...string) { // as "name@interface", with a + if there can be others
		t.Helper()
		w.exec(`DELETE FROM infrastructure_wifi WHERE infrastructure_device_id = $1`, ap)
		for _, n := range names {
			name, port, _ := strings.Cut(strings.TrimSuffix(n, "+"), "@")
			w.exec(`INSERT INTO infrastructure_wifi (org_id, infrastructure_device_id, name, port, more, since, read_at) VALUES ('acme', $1, $2, $3, $4, $5, $5)`, ap, name, port, strings.HasSuffix(n, "+"), w.now)
		}
	}
	then := func(when, want string) {
		t.Helper()
		w.later(12 * time.Minute)
		w.run()
		w.learned(when, want)
	}
	w.at("00:00:5e:00:54:01", "core", "ap", 99) // the access point itself, in a VLAN of its own
	says("hall", "Home@wlan0", "Home@wlan1")
	w.at(mac(1), "core", "ap", 30)
	then("one device can be on a cable", "")
	w.at(mac(2), "core", "ap", 30)
	then("two behind one with a single name", "office/30 Home")
	w.at(mac(3), "core", "ap", 31)
	then("they're in two VLANs", "")
	w.at(mac(3), "core", "ap", 30)
	then("back in one", "office/30 Home")
	says("hall", "Home@wlan0+", "Home@wlan1+")
	then("there can be others that it hasn't said", "")
	says("hall", "Home@wlan0", "Home@wlan1")
	then("it has said all of them", "office/30 Home")
	w.at("00:00:5e:00:54:02", "core", "ap", 30)
	then("another access point is behind it, and doesn't announce itself", "")
	w.at("00:00:5e:00:54:02", "core", "desk", 1)
	then("it's gone", "office/30 Home")
	if got := text(w, `SELECT vlan || ' ' || signed || ' ' || taught FROM wifi_learned`); got != "30 false true" {
		t.Errorf("it's known as %q", got)
	}
	says("hall", "Home@wlan0", "Guests@wlan1")
	then("with two names, nobody can tell", "")

	// Its own table has the VLAN of each radio. Whoever only the switch has behind it isn't on one of them.
	w.at(mac(4), "hall", "wlan0", 40)
	w.at(mac(5), "hall", "wlan1", 50)
	w.at(mac(6), "hall", "eth1", 60)
	then("on its radios", "office/40 Home, office/50 Guests")
	says("hall", "Home@wlan0", "Guests@wlan1", "Lab@wlan1")
	then("one radio has two names", "office/40 Home")
	says("hall", "Home@wlan0+", "Guests@wlan1")
	then("a radio can have others", "office/50 Guests")
	// Another access point is connected to a radio, and its devices are there as well. One announces itself, and one is known by its type.
	says("hall", "Home@wlan0", "Guests@wlan1")
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current)
		VALUES ('acme', 'hall', 'wlan0', 'lldp', 'mesh', 'eth0', 'ap-mesh', '{wlan_access_point}', $1, $1, true)`, w.now)
	then("an access point announces itself on a radio", "office/50 Guests")
	w.at("00:00:5e:00:54:02", "hall", "wlan1", 1)
	then("a known one is on the other", "")
	w.exec(`DELETE FROM infrastructure_neighbors WHERE neighbor = 'mesh'`)
	w.at("00:00:5e:00:54:02", "core", "desk", 1)
	then("both are gone", "office/40 Home, office/50 Guests")

	// Another name on the same radio says nothing about who was there before, until somebody is there again.
	w.leaves(mac(4), 0)
	w.later(time.Hour)
	says("hall", "Attic@wlan0")
	then("it has another name now", "")
	w.exec(`UPDATE locations SET current = true WHERE mac = $1::text::macaddr`, mac(4))
	then("somebody is there again", "office/40 Attic")

	// A cable to a switch that nobody reads has several access points on it.
	says("hall")
	says("barn", "Loft@")
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current)
		VALUES ('acme', 'core', 'ap2', 'lldp', 'third', 'eth0', 'ap-third', '{wlan_access_point}', $1, $1, true)`, w.now)
	for i := 7; i <= 9; i++ {
		w.at(mac(i), "core", "ap2", 70)
	}
	then("two access points on one port", "")
	w.exec(`UPDATE infrastructure_neighbors SET current = false WHERE neighbor = 'third'`)
	then("the other one is gone", "office/70 Loft")
	w.at(mac(10), "barn", "eth1", 80)
	then("it tells who's on it now, and nobody is on a radio", "")
	w.exec(`DELETE FROM infrastructure_neighbors WHERE remote_device_id = 'barn'`)
	w.exec(`DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'barn'`)
	then("it's deleted", "")
}

// A Wi-Fi can lead to several VLANs. What an access point has taught about one of them says nothing about who has signed in to it and is in
// another one. Sign-ins do, as before.
func TestIntegrationAccessPointsTakeNoSignInAway(t *testing.T) {
	w := newWorld(t)
	w.device("laptop", mac(1))
	w.device("phone", mac(2))
	w.at(mac(1), "core", "ap", 20)
	w.signs(mac(1), "Staff")
	w.later(20 * time.Minute)
	w.run()
	w.on("no VLAN is known", "laptop", "Staff core/20")
	w.later(3 * time.Hour)
	w.exec(`INSERT INTO infrastructure_wifi (org_id, infrastructure_device_id, name, port, more, since, read_at) VALUES ('acme', 'far', 'Staff', 'wlan0', false, $1, $1)`, w.now)
	w.exec(`UPDATE infrastructure_devices SET site_id = 'office' WHERE infrastructure_device_id = 'far'`)
	w.at(mac(2), "far", "wlan0", 10)
	w.later(12 * time.Minute)
	w.run()
	w.learned("one device on a radio", "office/10 Staff")
	w.on("an access point has another VLAN for it", "laptop", "Staff core/20")
	before := w.version("laptop")
	w.devices(101, 102, mac)
	for i := 101; i <= 102; i++ {
		w.at(mac(i), "core", "ap2", 10)
		w.signs(mac(i), "Staff")
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("sign-ins say the same", "office/10 Staff")
	w.on("by sign-ins", "laptop", "(Staff)")
	if got := w.version("laptop"); got != before+1 {
		t.Errorf("the index hears of it: version %d, was %d", got, before)
	}
}

// Of what an access point has taught, the same goes for somebody who has just left, and whom no switch sees any more.
func TestIntegrationALaptopThatNoSwitchSeesAnyMore(t *testing.T) {
	w := newWorld(t)
	w.device("laptop", mac(1))
	w.device("phone", mac(2))
	w.exec(`INSERT INTO infrastructure_wifi (org_id, infrastructure_device_id, name, port, more, since, read_at) VALUES ('acme', 'far', 'Staff', 'wlan0', false, $1, $1)`, w.now)
	w.exec(`UPDATE infrastructure_devices SET site_id = 'office' WHERE infrastructure_device_id = 'far'`)
	w.at(mac(2), "far", "wlan0", 10)
	w.later(12 * time.Minute)
	w.run()
	w.learned("one device on a radio", "office/10 Staff")
	w.at(mac(1), "core", "ap", 10)
	w.signs(mac(1), "Staff")
	w.later(4 * time.Minute)
	w.leaves(mac(1), 0)
	w.later(20 * time.Minute)
	w.on("only an access point says so", "laptop", "Staff")
	w.exec(`INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ('acme', 'office', 10, 'Staff')`)
	w.on("somebody says so", "laptop", "(Staff)")
}

// Nobody reads an access point any more, though the switch still has it. After 14 days, nobody knows what its Wi-Fi is called.
func TestIntegrationAnAccessPointThatIsntReadAnyMore(t *testing.T) {
	w := newWorld(t)
	w.device("phone", mac(1))
	w.device("tablet", mac(2))
	reads := func(ap string) {
		t.Helper()
		w.exec(`INSERT INTO infrastructure_wifi AS i (org_id, infrastructure_device_id, name, port, more, since, read_at) VALUES ('acme', $1, 'Home', 'wlan0', false, $2, $2)
			ON CONFLICT (org_id, infrastructure_device_id, name, port) DO UPDATE SET read_at = excluded.read_at`, ap, w.now)
	}
	reads("far")
	reads("plain")
	w.at(mac(1), "far", "wlan0", 10)
	w.at(mac(2), "plain", "wlan0", 20)
	w.later(12 * time.Minute)
	w.run()
	w.learned("both say it", "warehouse/10 Home, warehouse/20 Home")
	phone, tablet := w.version("phone"), w.version("tablet")
	w.later(13 * 24 * time.Hour)
	reads("plain")
	w.run()
	w.learned("one is silent for 13 days", "warehouse/10 Home, warehouse/20 Home")
	if got := w.version("phone"); got != phone {
		t.Errorf("nothing has changed: version %d, was %d", got, phone)
	}
	w.later(24 * time.Hour)
	w.run()
	w.learned("for more than 14", "warehouse/20 Home")
	if got := text(w, `SELECT infrastructure_device_id FROM infrastructure_wifi`); got != "plain" {
		t.Errorf("there are names of %q", got)
	}
	if got := w.version("phone"); got != phone+1 {
		t.Errorf("the index hears of it: version %d, was %d", got, phone)
	}
	w.run()
	if p, t2 := w.version("phone"), w.version("tablet"); p != phone+1 || t2 != tablet {
		t.Errorf("only once, and only who's connected there: versions %d and %d, were %d and %d", p, t2, phone, tablet)
	}
}

// What a site has goes with it, also while the run is on.
func TestIntegrationASiteGoes(t *testing.T) {
	w := newWorld(t)
	w.devices(1, 2, mac)
	for i := 1; i <= 2; i++ {
		w.at(mac(i), "far", "ap", 30)
		w.signs(mac(i), "Lab")
	}
	w.later(12 * time.Minute)
	w.run()
	w.learned("before", "warehouse/30 Lab")
	w.exec(`DELETE FROM locations`)
	w.exec(`DELETE FROM infrastructure_devices WHERE site_id = 'warehouse'`)
	w.exec(`DELETE FROM sites WHERE site_id = 'warehouse'`)
	w.run()
	w.learned("after", "")
	ctx, cancel := context.WithCancel(w.Context())
	cancel()
	if _, err := Run(ctx, w.pool, "acme", w.now); err == nil {
		t.Error("a run that's told to stop says that it worked")
	}
}
