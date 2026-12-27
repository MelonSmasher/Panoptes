//go:build integration

package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

// signIns is a world with a sign-in server, and an access point that an eye has seen.
type signIns struct {
	*world
	t      *testing.T
	i      *Ingest
	clock  *setClock
	number int64
	// log is what the role has to say about sign-ins.
	log *bytes.Buffer
}

// setClock is read by whatever runs beside the test.
type setClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *setClock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = at
}

func (c *setClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

const (
	apAddress  = "192.0.2.61"
	samsSID    = "S-1-5-21-1-2-3-4"
	allDevices = `SELECT m.mac AS a, d.status AS b, coalesce(n.name, '-') AS c FROM device_macs m JOIN devices d USING (org_id, device_id)
		LEFT JOIN device_names n ON n.org_id = d.org_id AND n.device_id = d.device_id AND n.source = 'sign_in' WHERE m.mac <> '` + macA + `' ORDER BY 1`
	loudEvents = `SELECT type AS a FROM events e WHERE NOT baseline AND EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = e.device_id AND m.mac <> '` + macA + `') ORDER BY occurred_at`
)

func newSignIns(t *testing.T) *signIns {
	t.Helper()
	return newSignInsOn(t, dbtest.NewBeside(t, dbtest.IfAsked))
}

func newSignInsOn(t *testing.T, d *dbtest.DB) *signIns {
	t.Helper()
	s := &signIns{world: newWorldOn(t, d), t: t, number: 100, clock: &setClock{}, log: &bytes.Buffer{}}
	s.clock.set(s.at(0))
	s.i = s.ingest(t, Config{Now: s.clock.now})
	s.i.log = slog.New(slog.NewTextHandler(s.log, nil))
	s.exec(t, `INSERT INTO signin_servers (org_id, server_id, name, key_hash, created_at) VALUES ('acme', 'nps', 'Radius', $1, $2)`, nps.Hash("nps"), s.at(-60))
	s.one(t, s.i, s.sweep(s.at(-30), macA+" "+apAddress))
	return s
}

// record is a person who's let in to a Wi-Fi.
func (s *signIns) record(minute float64, mac string) nps.Record {
	s.number++
	return nps.Record{Event: 6272, Number: s.number, At: s.at(minute), MAC: mac, Port: "Wi-Fi", SID: samsSID, Account: `EXAMPLE\sam`, Policy: "Staff",
		NAS: "ap-lobby", NASAddress: apAddress, CalledStationID: "02-00-5E-00-53-10:Staff", Authentication: "PEAP", Provider: "Windows"}
}

// report has the server send some records, and then both roles do what they do now and then.
func (s *signIns) report(minute float64, records ...nps.Record) {
	s.t.Helper()
	s.send(minute, records...)
	s.passes(minute)
}

func (s *signIns) send(minute float64, records ...nps.Record) {
	s.t.Helper()
	p := nps.Post{Oldest: s.at(minute - 600)}
	for _, r := range records {
		raw, err := json.Marshal(r)
		if err != nil {
			s.t.Fatal(err)
		}
		p.Records = append(p.Records, raw)
	}
	s.clock.set(s.at(minute))
	if a, err := nps.NewImporter(s.pool).Import(s.t.Context(), nps.Hash("nps"), p, s.clock.now()); err != nil || a.Accepted != len(records) {
		s.t.Fatal(a, err)
	}
}

func (s *signIns) passes(minute float64) {
	s.t.Helper()
	s.clock.set(s.at(minute))
	if err := s.i.takeSignIns(s.t.Context(), "acme", s.clock.now()); err != nil {
		s.t.Fatal(err)
	}
	if err := nps.Maintain(s.t.Context(), s.pool, s.clock.now()); err != nil {
		s.t.Fatal(err)
	}
}

// Who's let into the network is a device, unless it could be a visitor, or somebody could have made it up.
func TestIntegrationADeviceThatSignsIn(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	visitorsIn := func(space, vlans string) func(*signIns) {
		return func(s *signIns) {
			s.exec(s.t, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, marked_at) VALUES ('acme', 'guests', $1, '203.0.113.0/24', $2::text::integer[], $3)`, space, vlans, s.at(-50))
			if err := s.i.reviewVisitors(s.t.Context(), "acme", s.at(-1)); err != nil {
				s.t.Fatal(err)
			}
			s.want(s.t, "the review is over", `SELECT visitor_network_id AS a FROM visitor_networks WHERE reviewed_at IS NULL`)
		}
	}
	visitors := func(vlans string) func(*signIns) { return visitorsIn("lan", vlans) }
	wifiAt := func(site string, vlan int) func(*signIns) {
		return func(s *signIns) {
			s.exec(s.t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'branch', 'Branch', 'lan') ON CONFLICT DO NOTHING`)
			s.exec(s.t, `INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ('acme', $1, $2, 'Staff')`, site, vlan)
		}
	}
	wifi := func(vlan int) func(*signIns) { return wifiAt("hq", vlan) }
	for name, tt := range map[string]struct {
		before []func(*signIns)
		change func(*nps.Record)
		want   string // the device, or "" for none
	}{
		"a person":                 {nil, func(*nps.Record) {}, pc + " active -"},
		"a computer":               {nil, func(r *nps.Record) { r.Account, r.SID = `EXAMPLE\PC-042$`, "S-1-5-21-1-2-3-77" }, pc + " active PC-042"},
		"somebody who was refused": {nil, func(r *nps.Record) { r.Event, r.Reason, r.Name = 6273, 48, "sam" }, ""},
		"a computer that was refused": {nil, func(r *nps.Record) {
			r.Event, r.Reason, r.Host, r.Account, r.SID = 6273, 48, "host/PC-042.example.net", "", ""
		}, ""},
		"with an address that it has made up":         {nil, func(r *nps.Record) { r.MAC = "0a:00:5e:00:53:41" }, ""},
		"nobody knows where":                          {nil, func(r *nps.Record) { r.NASAddress = "192.0.2.99" }, ""},
		"there's something for visitors":              {[]func(*signIns){visitors("{40}")}, func(*nps.Record) {}, ""},
		"there is, and this Wi-Fi is another":         {[]func(*signIns){visitors("{40}"), wifi(30)}, func(*nps.Record) {}, pc + " active -"},
		"there is, and it's this one":                 {[]func(*signIns){visitors("{40}"), wifi(40)}, func(*nps.Record) {}, ""},
		"there is, and it may be this one":            {[]func(*signIns){visitors("{40}"), wifi(30), wifi(40)}, func(*nps.Record) {}, ""},
		"visitors have an address space of their own": {[]func(*signIns){visitorsIn("lab", "{40}"), wifi(40)}, func(*nps.Record) {}, ""},
		"they do, and nobody knows this Wi-Fi":        {[]func(*signIns){visitorsIn("lab", "{40}")}, func(*nps.Record) {}, ""},
		"they do, and this Wi-Fi is another":          {[]func(*signIns){visitorsIn("lab", "{40}"), wifi(30)}, func(*nps.Record) {}, pc + " active -"},
		"it's for visitors at another site":           {[]func(*signIns){visitors("{40}"), wifiAt("hq", 30), wifiAt("branch", 40)}, func(*nps.Record) {}, ""},
		"it's only entered at another site":           {[]func(*signIns){visitors("{40}"), wifiAt("branch", 30)}, func(*nps.Record) {}, ""},
		"nobody knows the visitors' VLAN":             {[]func(*signIns){visitors("{}"), wifi(30)}, func(*nps.Record) {}, ""},
		"there is, and this one is on a cable":        {[]func(*signIns){visitors("{40}")}, func(r *nps.Record) { r.Port, r.CalledStationID = "Ethernet", "" }, pc + " active -"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSignIns(t)
			for _, f := range tt.before {
				f(s)
			}
			r := s.record(1, pc)
			tt.change(&r)
			s.report(2, r)
			var want []string
			if tt.want != "" {
				want = []string{tt.want}
			}
			s.want(t, "the devices", allDevices, want...)
			s.want(t, "what people hear of", loudEvents)
			if tt.want != "" {
				s.want(t, "its sign-in has found it", `SELECT mac AS a, nas AS b FROM signin_days`, pc+" ap-lobby")
				s.want(t, "nothing waits", `SELECT mac AS a FROM signin_waiting`)
				s.want(t, "where it was", `SELECT site_id AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+pc+`'`, "hq")
				s.want(t, "it has no address", `SELECT ip AS a FROM bindings WHERE mac = '`+pc+`'`)
			}
		})
	}
}

// It stays for as long as it signs in, and it's news once somebody else sees it.
func TestIntegrationADeviceThatGoesOnSigningIn(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	s := newSignIns(t)
	last := `SELECT to_char(d.last_seen AT TIME ZONE 'UTC', 'HH24:MI') AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '` + pc + `'`
	clock := func(minute float64) string { return s.at(minute).Format("15:04") }
	s.report(2, s.record(1, pc))
	s.want(t, "last seen", last, clock(1))
	itself := s.record(59, pc)
	itself.Account, itself.SID = `EXAMPLE\PC-042$`, "S-1-5-21-1-2-3-77"
	s.report(60, itself)
	s.passes(62) // the server has filed it by then
	s.want(t, "last seen, after another one", last, clock(59))
	s.want(t, "what it's called since the computer has signed in itself", allDevices, pc+" active PC-042")
	s.want(t, "what people hear of", loudEvents)

	s.one(t, s.i, s.sweep(s.at(90), macA+" "+apAddress, pc+" 192.0.2.62"))
	s.want(t, "what people hear of once an eye sees it", loudEvents, "device.new")
	s.report(120, s.record(119, pc))
	s.passes(122)
	s.want(t, "last seen goes by the eye now", last, clock(90))
	s.want(t, "what people hear of", loudEvents, "device.new")
}

// Whoever may sign in could make up addresses. So an account can only bring a few devices a day, and what it has no room for takes nobody
// else's.
func TestIntegrationManyDevicesOfOneAccount(t *testing.T) {
	t.Parallel()
	s := newSignIns(t)
	s.onOneDay(13)
	var list []nps.Record
	for n := range newForAccount + 5 {
		list = append(list, s.record(1, fmt.Sprintf("00:00:5e:00:53:%02x", 0x60+n)))
	}
	other := s.record(1, "00:00:5e:00:53:50")
	other.Account, other.SID = `EXAMPLE\kim`, "S-1-5-21-1-2-3-5"
	s.report(2, append(list, other)...)
	count := `SELECT count(*)::text AS a FROM device_macs WHERE mac <> '` + macA + `'`
	s.want(t, "devices", count, fmt.Sprint(newForAccount+1))
	s.passes(10)
	s.want(t, "and no more later that day", count, fmt.Sprint(newForAccount+1))
	s.want(t, "the others wait", `SELECT count(*)::text AS a FROM signin_waiting`, "5")
	s.exec(t, `UPDATE signin_newcomers SET day = day - 1`)
	s.passes(11)
	s.want(t, "the next day", count, fmt.Sprint(newForAccount+6))

	s.exec(t, `INSERT INTO signin_newcomers (org_id, day, mac, server_id, identity_key)
		SELECT 'acme', $1::date, ('02:00:00:00:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0'))::macaddr, 'nps', 'S-' || n FROM generate_series(1, $2::int) n`, s.clock.now(), newForServer)
	late := s.record(12, "00:00:5e:00:53:51")
	late.Account, late.SID = `EXAMPLE\lee`, "S-1-5-21-1-2-3-6"
	s.report(13, late)
	s.want(t, "the server has no room", count, fmt.Sprint(newForAccount+6))
}

// They're worked in some at a time, and all of them in one go.
func TestIntegrationManyDevicesThatSignIn(t *testing.T) {
	t.Parallel()
	s := newSignIns(t)
	const many = 2*signInsAtOnce + 5
	var list []nps.Record
	for n := range many {
		r := s.record(1, fmt.Sprintf("00:00:5e:01:%02x:%02x", n/256, n%256))
		r.Account, r.SID = fmt.Sprintf(`EXAMPLE\user%d`, n), fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+n)
		list = append(list, r)
	}
	s.report(2, list...)
	s.want(t, "devices", `SELECT count(*)::text AS a FROM device_macs WHERE mac <> '`+macA+`'`, fmt.Sprint(many))
	s.want(t, "what people hear of", loudEvents)

	for n := range list {
		s.number++
		list[n].Number, list[n].At = s.number, s.at(59)
	}
	s.send(60, list...)
	s.clock.set(s.at(60))
	if err := s.i.takeSignIns(t.Context(), "acme", s.clock.now()); err != nil {
		t.Fatal(err)
	}
	s.want(t, "last seen", `SELECT count(*)::text AS a, to_char(d.last_seen AT TIME ZONE 'UTC', 'HH24:MI') AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac <> '`+macA+`' GROUP BY 2`,
		fmt.Sprint(many)+" "+s.at(59).Format("15:04"))
	if s.log.Len() > 0 {
		t.Errorf("not all of them were worked in together: %s", s.log)
	}
}

// A computer signs in by itself when it starts, and then its user does. The device is called what the computer said.
func TestIntegrationAComputerAndThenItsUser(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	s := newSignIns(t)
	itself := s.record(1, pc)
	itself.Account, itself.SID = `EXAMPLE\PC-042$`, "S-1-5-21-1-2-3-77"
	s.report(3, itself, s.record(2, pc))
	s.want(t, "the devices", allDevices, pc+" active PC-042")
}

// One that nobody can work in takes no others along, and the log says which one it was and nothing about it.
func TestIntegrationOneSignInThatFails(t *testing.T) {
	t.Parallel()
	const bad = "00:00:5e:00:53:41"
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	s := newSignInsOn(t, d)
	if _, err := d.Owner(t).Exec(t.Context(), `ALTER TABLE device_macs ADD CONSTRAINT not_this_one CHECK (mac <> '`+bad+`') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	s.report(2, s.record(1, "00:00:5e:00:53:42")) // known by the time that the other one fails
	s.passes(3)
	failing, other := s.record(9, bad), s.record(9, "00:00:5e:00:53:43")
	other.SID = "S-1-5-21-1-2-3-5"
	s.send(10, failing, other, s.record(9, "00:00:5e:00:53:42"))
	s.clock.set(s.at(10))
	if err := nps.Maintain(t.Context(), s.pool, s.clock.now()); err != nil {
		t.Fatal(err)
	}
	err := s.i.takeSignIns(t.Context(), "acme", s.clock.now())
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("sign-in %d of the server nps", failing.Number)) {
		t.Errorf("the error is %v", err)
	}
	if err != nil && (strings.Contains(err.Error(), bad) || strings.Contains(err.Error(), "sam") || strings.Contains(err.Error(), samsSID)) {
		t.Errorf("the error says what's in the record: %v", err)
	}
	s.want(t, "the others", `SELECT m.mac AS a, to_char(d.last_seen AT TIME ZONE 'UTC', 'HH24:MI') AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac <> '`+macA+`' ORDER BY 1`,
		"00:00:5e:00:53:42 "+s.at(9).Format("15:04"), "00:00:5e:00:53:43 "+s.at(9).Format("15:04"))
}

// If none can be worked in, it isn't about one of them. Then nobody tries them all, or everything else would wait for that.
func TestIntegrationAllSignInsFail(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	s := newSignInsOn(t, d)
	if _, err := d.Owner(t).Exec(t.Context(), `ALTER TABLE device_macs ADD CONSTRAINT none_of_them CHECK (mac < '00:00:5e:00:53:40') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	var list []nps.Record
	for n := range 3 * failuresInARow {
		r := s.record(1, fmt.Sprintf("00:00:5e:00:53:%02x", 0x41+n))
		r.SID = fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+n)
		list = append(list, r)
	}
	s.send(2, list...)
	s.clock.set(s.at(2))
	err := s.i.takeSignIns(t.Context(), "acme", s.clock.now())
	if err == nil || strings.Count(err.Error(), "working in sign-in") != failuresInARow {
		t.Errorf("the error is %v, and it should have %d sign-ins", err, failuresInARow)
	}
}

// Somebody marks a network as one for visitors after devices have signed in there. Once an eye sees one in it, that's a visitor.
func TestIntegrationANetworkMarkedAfterASignIn(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	s := newSignIns(t)
	hear := s.people()
	s.report(2, s.record(1, pc))
	s.exec(t, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, marked_at) VALUES ('acme', 'guests', 'lan', '192.0.2.192/26', '{40}', $1)`, s.at(10))
	if err := s.i.reviewVisitors(t.Context(), "acme", s.at(11)); err != nil {
		t.Fatal(err)
	}
	s.one(t, s.i, s.sweep(s.at(30), macA+" "+apAddress, pc+" 192.0.2.200"))
	s.want(t, "a visitor", `SELECT (visitor_since IS NOT NULL)::text AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+pc+`'`, "true")
	hear("what people hear of")
}

// Somebody deletes the device. What the server says of the time before that brings nobody back, and a new sign-in does.
func TestIntegrationADeletedDeviceThatSignsIn(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	s := newSignIns(t)
	s.report(2, s.record(1, pc))
	s.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	s.exec(t, `INSERT INTO deletion_settings (org_id, by_age, by_hand, set_at) VALUES ('acme', true, true, now())`)
	id := s.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, pc)[0]
	if err := pgx.BeginFunc(t.Context(), s.pool, func(tx pgx.Tx) error {
		why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "u1"})
		if why != "" {
			t.Errorf("it isn't deleted: %s", why)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.want(t, "nothing is left of it", `SELECT mac AS a FROM signin_newcomers UNION ALL SELECT mac FROM signin_let_in`)
	const now = 12 * 60 // the world began twelve hours ago
	s.report(now, s.record(60, pc))
	s.want(t, "after a late record", allDevices)
	s.report(now+10, s.record(now+9, pc))
	s.want(t, "after a new one", allDevices, pc+" active -")
}
