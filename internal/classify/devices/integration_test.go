//go:build integration

package devices

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// world is a database with the organization acme, its address space lan, the user u1 and a switch.
type world struct {
	t    testing.TB
	ctx  context.Context
	pool *pgxpool.Pool
	e    *Engine
	now  time.Time

	ownerURL string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	d := dbtest.New(t)
	w := &world{t: t, ctx: t.Context(), pool: d.App, ownerURL: d.OwnerURL, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	w.e = NewEngine(w.pool, slog.New(slog.DiscardHandler))
	w.e.now = func() time.Time { return w.now }
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'office', 'Office', 'lan')`)
	w.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.pool.Exec(w.ctx, sql, args...); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
}

func (w *world) tx(fn func(tx pgx.Tx) error) {
	w.t.Helper()
	if err := pgx.BeginFunc(w.ctx, w.pool, fn); err != nil {
		w.t.Fatal(err)
	}
}

func macOf(n int) identity.MAC { return identity.MAC{0x02, 0x00, 0x5e, 0, 0, byte(n)} }

// device adds a device with the address 192.0.2.<n> and a MAC that ends in n.
func (w *world) device(id string, n int, vendor string) {
	w.t.Helper()
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now)
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, $2, $3)`, macOf(n).String(), id, vendor)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', $1, 'lan', $2::text::inet, $3::text::macaddr, $1, 1, $4, $4, $4, '1 minute')`, id, fmt.Sprintf("192.0.2.%d", n), macOf(n).String(), w.now)
}

func (w *world) says(n int, kind, name string, s Said) {
	w.t.Helper()
	w.now = w.now.Add(time.Second)
	w.tx(func(tx pgx.Tx) error {
		return Note(w.ctx, tx, "acme", []Announcement{{Space: "lan", MAC: macOf(n), Kind: kind, Name: name, Said: s, At: w.now}})
	})
}

func (w *world) service(id string, n int, s *enrichv1.Service) {
	w.t.Helper()
	b, err := proto.Marshal(s)
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', $1::text::inet, 'tcp', $2, 1, $3, $4, 'w1', $5, $5, $5)
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET service = EXCLUDED.service`, fmt.Sprintf("192.0.2.%d", n), s.GetPort(), id, b, w.now)
}

// work empties the queue.
func (w *world) work() {
	w.t.Helper()
	for {
		n, err := w.e.Step(w.ctx, 100)
		if err != nil {
			w.t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	if n := w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		w.t.Fatalf("%d devices are left in the queue", n)
	}
}

func (w *world) count(sql string, args ...any) (n int) {
	w.t.Helper()
	if err := w.pool.QueryRow(w.ctx, sql, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// is returns what counts for a device: its type, and whether a user chose it.
func (w *world) is(id string) string {
	w.t.Helper()
	w.work()
	var typ string
	var chosen bool
	err := w.pool.QueryRow(w.ctx, `SELECT type, chosen FROM device_types_now WHERE org_id = 'acme' AND device_id = $1`, id).Scan(&typ, &chosen)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "unknown"
	case err != nil:
		w.t.Fatal(err)
	case chosen:
		return typ + ", chosen"
	}
	return typ
}

func (w *world) want(id, want string) {
	w.t.Helper()
	if got := w.is(id); got != want {
		w.t.Errorf("%s is %s, want %s", id, got, want)
	}
}

// told returns the device.classified events about a device, in order.
func (w *world) told(id string) string {
	w.t.Helper()
	rows, _ := w.pool.Query(w.ctx, `SELECT event FROM events WHERE type = 'device.classified' AND device_id = $1 ORDER BY occurred_at, event_id`, id)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		var b []byte
		if err := row.Scan(&b); err != nil {
			return "", err
		}
		var ev eventsv1.Event
		err := proto.Unmarshal(b, &ev)
		return ev.GetDeviceClassified().GetOldType() + ">" + ev.GetDeviceClassified().GetNewType(), err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return strings.Join(list, " ")
}

func (w *world) choose(id, typ string) {
	w.t.Helper()
	w.now = w.now.Add(time.Second)
	w.tx(func(tx pgx.Tx) error { return Choose(w.ctx, tx, "acme", identity.DeviceID(id), typ, "u1", w.now) })
}

func (w *world) merge(old, into string) {
	w.t.Helper()
	w.tx(func(tx pgx.Tx) error {
		for _, sql := range []string{
			`UPDATE devices SET status = 'merged', merged_into = $2 WHERE org_id = 'acme' AND device_id = $1`,
			`UPDATE device_macs SET device_id = $2 WHERE org_id = 'acme' AND device_id = $1`,
			`UPDATE bindings SET device_id = $2 WHERE org_id = 'acme' AND device_id = $1`,
			`UPDATE device_aliases SET new_device_id = $2 WHERE org_id = 'acme' AND new_device_id = $1`,
			`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, now())`,
		} {
			if _, err := tx.Exec(w.ctx, sql, old, into); err != nil {
				return err
			}
		}
		return nil
	})
}

var printer = Said{Service: "_ipp._tcp", Label: "Office", Text: map[string]string{"rp": "ipp/print", "other": "x"}}

func TestIntegrationEvidenceDecides(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.want("a", "unknown")
	version := w.count(`SELECT version FROM devices WHERE device_id = 'a'`)

	w.says(10, "mdns", "office", printer)
	w.want("a", "printer")
	if got := w.count(`SELECT version FROM devices WHERE device_id = 'a'`); got != version+1 {
		t.Errorf("version %d after %d", got, version)
	}
	if n := w.count(`SELECT count(*) FROM device_types WHERE rule = 'airprint' AND reasons -> 0 -> 'because' ->> 0 LIKE '%_ipp._tcp%'`); n != 1 {
		t.Error("the reason isn't stored")
	}
	if n := w.count(`SELECT count(*) FROM device_announcements WHERE said -> 'text' ? 'other'`); n != 0 {
		t.Error("it kept something that no rule asks for")
	}

	// The same again changes nothing.
	w.says(10, "mdns", "office", printer)
	if n := w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		t.Error("the same announcement put it in the queue")
	}

	// A worker finds out better.
	w.now = w.now.Add(quiet)
	w.service("a", 10, &enrichv1.Service{Port: 80, Protocol: "http", Http: &enrichv1.Http{Title: proto.String("USB Print Server")}})
	w.want("a", "print server")
	w.now = w.now.Add(quiet)
	w.exec(`DELETE FROM active_services`)
	w.want("a", "printer")
	if got := w.told("a"); got != ">printer printer>print server print server>printer" {
		t.Errorf("events %s", got)
	}
}

// The queue is for those who change what the rules look at, and the functions behind triggers are for
// nobody.
func TestIntegrationWhoMayQueue(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	rows, _ := w.pool.Query(w.ctx, `SELECT r.rolname::text || ' ' || p.proname FROM pg_proc p CROSS JOIN pg_roles r
		WHERE p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'classify%'
			AND r.rolname IN ('panoptes_app', 'panoptes_vulndata', 'panoptes_enrollment', 'panoptes_nats_auth') AND has_function_privilege(r.oid, p.oid, 'EXECUTE') ORDER BY 1`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"panoptes_app classify_again", "panoptes_vulndata classify_again"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestIntegrationSwitch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("sw", 1, "")
	w.device("ap", 2, "")
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
		VALUES ('acme', 'i1', 'core-1', '192.0.2.1', 'office', 'lan', 'sw')`)
	w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, description, answered_at, forwarding_at) VALUES ('acme', 'i1', 'Example Smart Switch', $1, $1)`, w.now)
	w.want("sw", "switch")

	// Somebody on another port says that it's the access point's address, and that it's a telephone.
	neighbor := `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, capabilities, first_seen, last_seen, current)
		VALUES ('acme', 'i1', $1, 'lldp', 'x', '1', $2::text::macaddr, $3, $4, $4, true)`
	w.exec(neighbor, "port 9", macOf(2).String(), []string{"telephone"}, w.now)
	w.want("ap", "unknown")
	w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', 'port 2', $2, $2, true)`, macOf(2).String(), w.now)
	w.want("ap", "unknown")
	w.exec(neighbor, "port 2", macOf(2).String(), []string{"bridge", "wlan_access_point"}, w.now)
	w.want("ap", "WAP")
}

// The index has what a device is connected through, so it needs to hear when that turns out to be an access point.
func TestIntegrationWhoIsConnectedThroughIt(t *testing.T) {
	t.Parallel()
	w := newOffice(t)
	w.device("ap", 2, "")
	w.device("laptop", 3, "")
	w.device("elsewhere", 4, "")
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'i2', 'ap-1', '192.0.2.2', 'office', 'lan', 'ap')`)
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current, remote_device_id)
		VALUES ('acme', 'i1', 'port 2', 'lldp', 'x', '1', $1, $1, true, 'i2')`, w.now)
	for n, port := range map[int]string{3: "port 2", 4: "port 3"} {
		w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', $2, $3, $3, true)`,
			macOf(n).String(), port, w.now)
	}
	w.work()
	version := func(id string) int { return w.count(`SELECT version FROM devices WHERE device_id = $1`, id) }
	for _, typ := range []string{"WAP", ""} {
		laptop, elsewhere := version("laptop"), version("elsewhere")
		w.choose("ap", typ)
		w.work()
		if version("laptop") == laptop {
			t.Errorf("chosen %q: the laptop isn't indexed again", typ)
		}
		if version("elsewhere") != elsewhere {
			t.Errorf("chosen %q: a device on another port is", typ)
		}
	}
}

// neighbor has the switch i1 hear a device on a port.
func (w *world) neighbor(port string, n int, capability string) {
	w.t.Helper()
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, capabilities, first_seen, last_seen, current)
		VALUES ('acme', 'i1', $1, 'lldp', $1, '1', $2::text::macaddr, ARRAY[$3], $4, $4, true)
		ON CONFLICT (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port) DO UPDATE SET mac = EXCLUDED.mac, capabilities = EXCLUDED.capabilities,
			last_seen = EXCLUDED.last_seen, current = true`, port, macOf(n).String(), capability, w.now)
	w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', $2, $3, $3, true) ON CONFLICT (org_id, mac, vlan) DO UPDATE SET port = EXCLUDED.port`, macOf(n).String(), port, w.now)
}

func newOffice(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.device("sw", 1, "")
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
		VALUES ('acme', 'i1', 'core-1', '192.0.2.1', 'office', 'lan', 'sw')`)
	return w
}

// seen lets days go by, and has a device seen after them.
func (w *world) seen(id string, days int) {
	w.t.Helper()
	w.now = w.now.Add(time.Duration(days) * 24 * time.Hour)
	w.exec(`UPDATE devices SET last_seen = $2 WHERE device_id = $1`, id, w.now)
}

func (w *world) queued(ids ...string) {
	w.t.Helper()
	rows, _ := w.pool.Query(w.ctx, `SELECT device_id FROM classify_queue ORDER BY 1`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		w.t.Fatal(err)
	}
	if !slices.Equal(got, ids) {
		w.t.Errorf("%v are in the queue, want %v", got, ids)
	}
}

// A neighbor that's gone counts for another 30 days in which the device is seen, and then no more.
func TestIntegrationGoneNeighbors(t *testing.T) {
	t.Parallel()
	const unplug = `UPDATE infrastructure_neighbors SET current = false`
	const tidy = `DELETE FROM infrastructure_neighbors WHERE NOT current` // ingest does that after 30 days
	t.Run("while the device is still seen", func(t *testing.T) {
		t.Parallel()
		w := newOffice(t)
		w.device("a", 10, "")
		w.neighbor("port 1", 10, "telephone")
		w.want("a", "VoIP phone")
		w.exec(unplug)
		w.queued("a")
		w.want("a", "VoIP phone")
		w.seen("a", 29)
		w.says(10, "netbios", "", Said{Hostname: "one"})
		w.want("a", "VoIP phone")
		w.seen("a", 2)
		w.says(10, "netbios", "", Said{Hostname: "two"})
		w.want("a", "unknown")
	})
	t.Run("until it's deleted", func(t *testing.T) {
		t.Parallel()
		w := newOffice(t)
		w.device("a", 10, "")
		w.neighbor("port 1", 10, "telephone")
		w.exec(unplug)
		w.want("a", "VoIP phone")
		w.seen("a", 30)
		w.exec(tidy)
		w.queued("a")
		w.want("a", "unknown")
	})
	t.Run("and the device is gone as well", func(t *testing.T) {
		t.Parallel()
		w := newOffice(t)
		w.device("a", 10, "")
		w.neighbor("port 1", 10, "telephone")
		w.exec(unplug)
		w.want("a", "VoIP phone")
		w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'a'`)
		w.now = w.now.Add(40 * 24 * time.Hour)
		w.exec(tidy)
		w.queued()
		w.want("a", "VoIP phone")
		w.seen("a", 1)
		w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'a'`)
		w.queued("a")
		w.want("a", "unknown")
	})
	t.Run("and it's another device's now", func(t *testing.T) {
		t.Parallel()
		w := newOffice(t)
		w.device("a", 10, "")
		w.device("b", 11, "")
		w.neighbor("port 1", 11, "wlan_access_point")
		w.neighbor("port 2", 10, "telephone")
		w.want("a", "VoIP phone")
		w.want("b", "WAP")
		w.exec(`UPDATE infrastructure_neighbors SET mac = $1::text::macaddr WHERE port = 'port 2'`, macOf(11).String())
		w.queued("a", "b")
		w.want("a", "unknown")
		w.exec(`UPDATE infrastructure_neighbors SET mac = NULL WHERE port = 'port 1'`)
		w.queued("b")
	})
	t.Run("and nothing new", func(t *testing.T) {
		t.Parallel()
		w := newOffice(t)
		w.device("a", 10, "")
		w.neighbor("port 1", 10, "telephone")
		w.want("a", "VoIP phone")
		w.exec(`UPDATE infrastructure_neighbors SET last_seen = last_seen + interval '1 hour', description = description`)
		w.queued()
	})
}

// What a device has said gets too old when it has said something else for 30 days, also when that's
// always the same.
func TestIntegrationOldAnnouncements(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.says(10, "mdns", "office", printer)
	w.says(10, "dhcp", "", Said{Class: "MSFT 5.0"})
	w.want("a", "printer")
	for day := range 32 {
		w.now = w.now.Add(24 * time.Hour)
		w.says(10, "dhcp", "", Said{Class: "MSFT 5.0"})
		if day < 28 {
			w.queued()
		}
	}
	w.queued("a")
	w.want("a", "general purpose")

	// It's the same printer again, and nothing that it says is new.
	w.now = w.now.Add(24 * time.Hour)
	w.says(10, "mdns", "office", printer)
	w.queued("a")
	w.want("a", "printer")
	w.says(10, "mdns", "office", printer)
	w.queued()
}

// It's the same if a device has several addresses: what counts is the newest that any of them said.
func TestIntegrationOldAnnouncementsOfTwoMACs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, 'a', '')`, macOf(11).String())
	w.says(10, "mdns", "office", printer)
	w.says(11, "dhcp", "", Said{Class: "MSFT 5.0"})
	w.want("a", "printer")
	w.now = w.now.Add(31 * 24 * time.Hour)
	w.says(11, "dhcp", "", Said{Class: "MSFT 5.0"}) // which makes what the other one said too old
	w.queued("a")
	w.want("a", "general purpose")
	w.now = w.now.Add(24 * time.Hour)
	w.says(10, "mdns", "office", printer)
	w.queued("a")
	w.want("a", "printer")

	// In one address space, the MAC is somebody else's. What it says there is none of this one's business.
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lab', 'Lab')`)
	w.device("b", 12, "")
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor, address_space_id) VALUES ('acme', $1::text::macaddr, 'b', '', 'lab')`, macOf(11).String())
	w.work()
	w.now = w.now.Add(40 * 24 * time.Hour)
	w.tx(func(tx pgx.Tx) error {
		return Note(w.ctx, tx, "acme", []Announcement{{Space: "lab", MAC: macOf(11), Kind: "dhcp", Said: Said{Class: "PS5"}, At: w.now}})
	})
	w.queued("b")
	w.want("a", "printer")
	w.want("b", "game console")
}

// A device can say something else every hour. Its type follows, and people hear of it once a day.
func TestIntegrationToldOnceADay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	start := w.now
	for hour := range 3 * 24 {
		w.now = start.Add(time.Duration(hour) * time.Hour)
		class, want := "PS5", "game console"
		if hour%2 == 1 {
			class, want = "Hewlett-Packard JetDirect", "printer"
		}
		w.says(10, "dhcp", "", Said{Class: class})
		w.want("a", want)
	}
	rows, _ := w.pool.Query(w.ctx, `SELECT occurred_at FROM events WHERE type = 'device.classified' ORDER BY 1`)
	times, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		t.Fatal(err)
	}
	if len(times) < 2 || len(times) > 3 {
		t.Errorf("%d events in 3 days", len(times))
	}
	for i := 1; i < len(times); i++ {
		if d := times[i].Sub(times[i-1]); d < quiet {
			t.Errorf("two events within %s", d)
		}
	}

	// What it settles for is told too, without anything new.
	told := w.told("a")
	w.now = w.now.Add(time.Second)
	w.says(10, "dhcp", "", Said{Class: "yealink"})
	w.want("a", "VoIP phone")
	if w.told("a") != told {
		t.Error("they heard of it at once")
	}
	w.now = w.now.Add(quiet)
	w.want("a", "VoIP phone")
	if got := w.told("a"); !strings.HasPrefix(got, told+" ") || !strings.HasSuffix(got, ">VoIP phone") {
		t.Errorf("a day later they've heard %s, and before that %s", got, told)
	}
	w.now = w.now.Add(quiet)
	if got := w.told("a"); w.is("a") != "VoIP phone" || w.told("a") != got {
		t.Errorf("they were told twice: %s", w.told("a"))
	}

	// If it's back to what they know, there's nothing to tell.
	w.says(10, "dhcp", "", Said{Class: "PS5"})
	w.want("a", "game console")
	told = w.told("a")
	w.says(10, "dhcp", "", Said{Class: "yealink"})
	w.want("a", "VoIP phone")
	w.says(10, "dhcp", "", Said{Class: "PS5"})
	w.want("a", "game console")
	w.now = w.now.Add(2 * quiet)
	if w.want("a", "game console"); w.told("a") != told {
		t.Errorf("they heard %s, and then %s", told, w.told("a"))
	}
	// A device that's part of another one by then isn't looked at for ever.
	w.says(10, "dhcp", "", Said{Class: "yealink"})
	w.want("a", "VoIP phone")
	w.says(10, "dhcp", "", Said{Class: "PS5"})
	w.want("a", "game console")
	w.device("b", 11, "")
	w.merge("a", "b")
	w.now = w.now.Add(2 * quiet)
	w.work()
	if n := w.count(`SELECT count(*) FROM device_types WHERE tell_at IS NOT NULL AND device_id = 'a'`); n != 0 {
		t.Error("somebody still wants to tell about a device that's gone")
	}
}

// A device can change its type and be told about later, and then there are new rules on that very day.
// It's still news.
func TestIntegrationNewsAmongNewRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.says(10, "dhcp", "", Said{Class: "PS5"})
	w.want("a", "game console")
	w.says(10, "dhcp", "", Said{Class: "yealink"})
	w.want("a", "VoIP phone")
	w.now = w.now.Add(quiet)
	w.exec(`UPDATE device_types SET rules_version = 0`)
	if err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("a", "VoIP phone")
	if got := w.told("a"); got != ">game console game console>VoIP phone" {
		t.Errorf("events %s", got)
	}
	if n := w.count(`SELECT count(*) FROM events WHERE type = 'device.classified' AND baseline`); n != 0 {
		t.Error("it's only in the digest")
	}
}

// The same if the time comes while the devices that the new rules are for are being looked at.
func TestIntegrationNewsAmongNewRulesJustThen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.says(10, "dhcp", "", Said{Class: "PS5"})
	w.want("a", "game console")
	w.says(10, "dhcp", "", Said{Class: "yealink"})
	w.want("a", "VoIP phone")
	w.exec(`UPDATE device_types SET rules_version = 0`)
	if err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	early, calls := w.now, 0
	w.e.now = func() time.Time {
		if calls++; calls == 1 {
			return early // when it looks for what's to be told
		}
		return early.Add(quiet)
	}
	if _, err := w.e.Step(w.ctx, 10); err != nil {
		t.Fatal(err)
	}
	if got := w.told("a"); got != ">game console game console>VoIP phone" {
		t.Errorf("events %s", got)
	}
	if n := w.count(`SELECT count(*) FROM events WHERE type = 'device.classified' AND baseline`); n != 0 {
		t.Error("it's only in the digest")
	}
}

// Two network cards of a device can say different things. Its type doesn't depend on which one has
// spoken last, since nobody looks again because of that.
func TestIntegrationTwoMACsThatDisagree(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, 'a', '')`, macOf(11).String())
	says := func(n int) { w.says(n, "dhcp", "", Said{Class: map[int]string{10: "PS5", 11: "yealink"}[n]}) }
	says(10)
	says(11)
	first := w.is("a")
	for _, n := range []int{10, 11, 10} {
		w.now = w.now.Add(48 * time.Hour)
		says(n)
		w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'a', false) ON CONFLICT DO NOTHING`)
		w.want("a", first)
	}
}

// Devices with something new go first, but the others have their turn as well.
func TestIntegrationNewOnesFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i := range 60 {
		w.device(fmt.Sprintf("d%02d", i), 10+i, "")
	}
	w.exec(`DELETE FROM classify_queue`)
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) SELECT 'acme', 'd' || to_char(i, 'FM00'), true FROM generate_series(0, 29) i`)
	left := func(baseline bool) int {
		return w.count(`SELECT count(*) FROM classify_queue WHERE baseline = $1`, baseline)
	}
	w.says(10+45, "mdns", "office", printer)
	w.says(10+29, "mdns", "office", printer) // it's one of the others too
	if n, err := w.e.Step(w.ctx, 5); err != nil || n != 5 || left(false) != 0 || left(true) != 26 {
		t.Errorf("%d done, %d with something new and %d others left, %v", n, left(false), left(true), err)
	}
	for i := 30; i < 60; i++ {
		w.says(10+i, "mdns", "home", printer)
	}
	if n, err := w.e.Step(w.ctx, 20); err != nil || n != 20 || left(false) != 12 || left(true) != 24 {
		t.Errorf("%d done, %d with something new and %d others left, %v", n, left(false), left(true), err)
	}
	w.work()
}

func TestIntegrationChoice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.device("b", 11, "")
	w.says(10, "mdns", "office", printer)
	w.want("a", "printer")
	w.choose("a", "specialized")
	w.want("a", "specialized, chosen")
	w.says(10, "dhcp", "", Said{Class: "PS5"})
	w.want("a", "specialized, chosen")
	if got := w.told("a"); got != ">printer printer>specialized" {
		t.Errorf("events %s", got)
	}

	// It survives being merged into another device.
	w.merge("a", "b")
	w.want("b", "specialized, chosen")
	w.choose("b", "webcam")
	w.want("b", "webcam, chosen")
	w.choose("b", "")
	if got := w.is("b"); strings.Contains(got, "chosen") {
		t.Errorf("b is %s after the choice was taken back", got)
	}
	if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error { return Choose(w.ctx, tx, "acme", "b", "toaster", "u1", w.now) }); err == nil {
		t.Error("it can be a toaster")
	}
}

func TestIntegrationMergeWithTwoChoices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i, id := range []string{"a", "b", "c"} {
		w.device(id, 10+i, "")
	}
	w.choose("c", "router")
	w.choose("a", "printer")
	w.choose("b", "webcam")
	w.merge("a", "b")
	w.want("b", "webcam, chosen")
	w.merge("b", "c")
	w.want("c", "router, chosen")
}

func TestIntegrationNewRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.says(10, "mdns", "office", printer)
	w.want("a", "printer")
	w.exec(`UPDATE device_types SET rules_version = 0, type = 'webcam', told = 'webcam'`)
	if err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("a", "printer")
	if n := w.count(`SELECT count(*) FROM events WHERE type = 'device.classified'`); n != 1 {
		t.Errorf("%d events on one day", n)
	}
	w.now = w.now.Add(quiet)
	w.want("a", "printer")
	if n := w.count(`SELECT count(*) FROM events WHERE type = 'device.classified' AND baseline`); n != 1 {
		t.Errorf("%d events in the digest", n)
	}
	if err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	if n := w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		t.Error("it's looked at again though nothing is new")
	}
}

func TestIntegrationAnnouncementsAreBounded(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	for i := range 3 {
		var all []Announcement
		for k := range 100 {
			w.now = w.now.Add(time.Second)
			all = append(all, Announcement{Space: "lan", MAC: macOf(10), Kind: "mdns", Name: fmt.Sprintf("%d-%d%s", i, k, strings.Repeat("x\x00é", 1000)),
				Said: Said{Service: strings.Repeat("\xff\x00", 5000)}, At: w.now})
		}
		w.tx(func(tx pgx.Tx) error { return Note(w.ctx, tx, "acme", all) })
	}
	if n := w.count(`SELECT count(*) FROM device_announcements`); n != maxSaid {
		t.Errorf("%d announcements", n)
	}
	w.want("a", "unknown")
}

// What QNAP's storage announces has its serial number in it, and what its owner calls it. Only what a rule asks for is kept.
func TestIntegrationOneTextIsTakenApart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("a", 10, "")
	w.tx(func(tx pgx.Tx) error {
		return Note(w.ctx, tx, "acme", []Announcement{{Space: "lan", MAC: macOf(10), Kind: "mdns", Name: "files._qdiscover._tcp.local", At: w.now, Said: Said{Service: "_qdiscover._tcp", Label: "files", Text: map[string]string{
			"accesstype": "http,accessPort=8080,model=TS-X99,displayModel=TS-999A,fwVer=9.8.7,fwBuildNum=20200105,serialNum=0A0A0A0A0A,myCloudNASName=Example",
		}}}})
	})
	if n := w.count(`SELECT count(*) FROM device_announcements WHERE said->'text' = '{"model": "TS-X99", "displaymodel": "TS-999A", "fwver": "9.8.7", "fwbuildnum": "20200105"}'`); n != 1 {
		t.Error("something else is kept than what the rules ask for")
	}
	w.want("a", "storage-misc")
	if n := w.count(`SELECT count(*) FROM device_facts WHERE fact = 'firmware' AND value = '9.8.7-20200105'`); n != 1 {
		t.Error("its version isn't known")
	}
}

// Whatever other devices do, in any order, and with several engines at work, a device's type is what
// it is when it's alone.
func TestIntegrationPropertyOthersDontMatter(t *testing.T) {
	t.Parallel()
	first, rounds := uint64(0), uint64(5)
	for name, v := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			*v = n
		}
	}
	w := newOffice(t)
	said := []struct {
		kind string
		Said
	}{
		{"mdns", printer}, {"mdns", Said{Service: "_axis-video._tcp"}}, {"mdns", Said{Service: "_googlecast._tcp"}}, {"dhcp", Said{Class: "PS5"}},
		{"dhcp", Said{Class: "MSFT 5.0", Hostname: "DESKTOP-1"}}, {"upnp", Said{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}, {"netbios", Said{Hostname: "nas"}},
	}
	titles := []string{"pfSense", "TrueNAS", "Example IP Phone", "nothing"}
	plugs := []func(port string, n int){
		func(port string, n int) { w.neighbor(port, n, "telephone") }, func(port string, n int) { w.neighbor(port, n, "wlan_access_point") },
		func(port string, _ int) {
			w.exec(`UPDATE infrastructure_neighbors SET current = false WHERE port = $1`, port)
		},
		func(port string, _ int) { w.exec(`DELETE FROM infrastructure_neighbors WHERE port = $1`, port) },
	}
	things := len(said) + len(titles) + len(plugs)
	for seed := first; seed < first+rounds; seed++ {
		r := rand.New(rand.NewPCG(seed, 1))
		id := func(k string) string { return fmt.Sprintf("s%d%s", seed, k) }
		w.exec(`DELETE FROM active_services`)
		w.exec(`DELETE FROM bindings`)
		w.exec(`DELETE FROM device_macs`)
		w.exec(`DELETE FROM device_announcements`)
		w.exec(`DELETE FROM infrastructure_neighbors`)
		w.exec(`DELETE FROM locations`)
		// a and b hear and say the same. b has company.
		for i, k := range []string{"a", "b", "x", "y"} {
			w.device(id(k), 10+i, "")
			w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, $2, '')`, macOf(30+i).String(), id(k))
		}
		act := func(k string, n, what, name, mac int) {
			if what < len(said) {
				s := said[what]
				w.says(n+20*mac, s.kind, fmt.Sprintf("n%d", name), s.Said)
				return
			}
			if what >= len(said)+len(titles) {
				plugs[what-len(said)-len(titles)](fmt.Sprintf("port %d", n), n)
				return
			}
			w.service(id(k), n, &enrichv1.Service{Port: uint32(80 + name), Protocol: "http", Http: &enrichv1.Http{Title: &titles[what-len(said)]}})
		}
		names := 1 + r.IntN(3) // with one, the same is said again and again
		for range 1 + r.IntN(16) {
			if r.IntN(2) == 0 { // Days go by. It's never 30 of them, since not everybody speaks in the same second.
				w.now = w.now.Add(time.Duration(4*(1+r.IntN(5))) * 24 * time.Hour)
				w.exec(`UPDATE devices SET last_seen = $1`, w.now)
				w.exec(`DELETE FROM infrastructure_neighbors WHERE NOT current AND last_seen < $1`, w.now.Add(-recent)) // as ingest does
			}
			what, name, mac := r.IntN(things), r.IntN(names), r.IntN(2)
			act("a", 10, what, name, mac)
			act("b", 11, what, name, mac)
			for _, other := range []int{12, 13} {
				if r.IntN(2) == 0 {
					act([]string{"x", "y"}[other-12], other, r.IntN(things), r.IntN(names), r.IntN(2))
				}
			}
			if r.IntN(4) == 0 { // the neighbor on x's port says that it's y now
				w.exec(`UPDATE infrastructure_neighbors SET mac = $1::text::macaddr WHERE port = 'port 12'`, macOf(13).String())
			}
			if r.IntN(3) == 0 {
				errs := make(chan error, 2)
				for range 2 {
					go func() { _, err := w.e.Step(w.ctx, 3); errs <- err }()
				}
				for range 2 {
					if err := <-errs; err != nil {
						t.Fatalf("seed %d: %v", seed, err)
					}
				}
			}
		}
		w.now = w.now.Add(cooldown)
		if a, b := w.is(id("a")), w.is(id("b")); a != b {
			t.Fatalf("seed %d: %s alone, and %s in company", seed, a, b)
		}
		// What's stored is what the evidence says now.
		w.now = w.now.Add(cooldown)
		w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) SELECT 'acme', unnest($1::text[]), true ON CONFLICT DO NOTHING`, []string{id("a"), id("x"), id("y")})
		types := func() []string {
			rows, _ := w.pool.Query(w.ctx, `SELECT device_id || ' ' || type || ' ' || confidence FROM device_types ORDER BY 1`)
			list, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			return list
		}
		before := types()
		w.work()
		if after := types(); !slices.Equal(before, after) {
			t.Fatalf("seed %d: something was missed: %v became %v", seed, before, after)
		}
	}
}

// polled adds a device that's polled and has answered for all of its tables, with nothing in them.
func (w *world) polled(id string, n int, description, oid string) {
	w.t.Helper()
	w.device(id, n, "")
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
		VALUES ('acme', 'i-' || $1::text, $1, $2::text::inet, 'office', 'lan', $1)`, id, fmt.Sprintf("192.0.2.%d", n))
	w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, description, object_id, answered_at, system_at, interfaces_at, addresses_at, neighbors_at, forwarding_at)
		VALUES ('acme', 'i-' || $1::text, $2, $3, $4, $4, $4, $4, $4, $4)`, id, description, oid, w.now)
}

func (w *world) interfaces(id string, ifType int, status string, names ...string) {
	w.t.Helper()
	w.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, oper_status)
		SELECT 'acme', 'i-' || $1::text, n, i, $2, true, $3 FROM unnest($4::text[]) WITH ORDINALITY AS x (n, i)
		ON CONFLICT (org_id, infrastructure_device_id, name) DO UPDATE SET oper_status = EXCLUDED.oper_status`, id, ifType, status, names)
}

// address gives a polled device an address, and lets it know a neighbor there.
func (w *world) address(id, ip string, bits *int, neighbor string) {
	w.t.Helper()
	w.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'i-' || $1::text, 'lan', $2::text::inet, 1, $3)`, id, ip, bits)
	if neighbor != "" {
		w.exec(`INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval)
			VALUES ('acme', $1::text || $2::text, 'i-' || $1::text, 'lan', $2::text::inet, '02:00:5e:00:01:01', $3, '5 minutes')`, id, neighbor, w.now)
	}
}

// Whoever answers when it's asked for a table isn't a switch because of that. What's in the tables counts,
// also once that changes.
func TestIntegrationWhatPolledDevicesAre(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	later := func(id string) {
		w.now = w.now.Add(time.Hour)
		w.exec(`UPDATE infrastructure_state SET answered_at = $2 WHERE infrastructure_device_id = 'i-' || $1::text`, id, w.now)
	}
	const linux = "1.3.6.1.4.1.8072.3.2.10"
	d24 := 24

	// It forwards once it has learned where somebody else is, but not by listing itself.
	w.polled("quiet", 1, "Example", "")
	w.want("quiet", "unknown")
	learned := `INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'i-quiet', $1::text::macaddr, 1, 'p1', $2)`
	w.exec(learned, macOf(1).String(), w.now)
	later("quiet")
	w.want("quiet", "unknown")
	w.exec(learned, macOf(99).String(), w.now)
	later("quiet")
	w.want("quiet", "switch")

	// An access point has an address in two networks, and says nothing about itself that the rules know. All of
	// its interfaces are Ethernet, it says.
	w.polled("ap", 2, "Example 1.2.3", "")
	w.address("ap", "192.0.2.2", &d24, "192.0.2.1")
	w.address("ap", "198.51.100.2", &d24, "203.0.113.9") // it has heard of somebody elsewhere
	w.interfaces("ap", 6, "up", "eth0", "ra0")
	w.interfaces("ap", 6, "down", "rai0", "apcli0")
	later("ap")
	w.want("ap", "unknown")
	w.interfaces("ap", 6, "up", "rai0")
	later("ap")
	w.want("ap", "WAP")
	w.polled("ap-by-type", 3, "Example 1.2.3", "")
	w.interfaces("ap-by-type", 71, "up", "Radio 1", "Radio 2")
	later("ap-by-type")
	w.want("ap-by-type", "WAP")

	// A gateway knows who's in its networks. Its radios are off, or else it's more than a router.
	w.polled("gateway", 4, "Example 4.19", linux)
	w.address("gateway", "192.0.2.4", &d24, "192.0.2.1")
	w.address("gateway", "198.51.100.4", nil, "198.51.100.77")
	w.interfaces("gateway", 6, "down", "ra0", "rai0")
	later("gateway")
	w.want("gateway", "router")
	w.interfaces("gateway", 6, "up", "ra0", "rai0")
	later("gateway")
	w.want("gateway", "broadband router")

	// A switch that doesn't tell what it has learned, and a computer.
	w.polled("ports", 5, "Linux floor-2 4.14.9 mips", linux)
	w.interfaces("ports", 6, "up", "0/1", "0/2", "0/3")
	later("ports")
	w.want("ports", "general purpose")
	w.interfaces("ports", 6, "down", "0/4")
	later("ports")
	w.want("ports", "switch")
	w.polled("laptop", 6, "Linux laptop 6.1.0", linux)
	w.interfaces("laptop", 6, "up", "eth0", "wlan0")
	later("laptop")
	w.want("laptop", "general purpose")
}

func TestIntegrationCooldownRollback(t *testing.T) {
	t.Parallel()
	base := dbtest.New(t)
	owner := base.Owner(t)
	ctx := t.Context()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme');
		INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', id, 1, 'mac', 'active', now(), false, now(), now(), now() FROM unnest(ARRAY['quiet','queued']) id;
		INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at, wait_at, wait_baseline)
		SELECT org_id, device_id, '', 0, '', '[]', 1, now(), now() + interval '5 minutes', device_id = 'queued' FROM devices;
		DELETE FROM classify_queue;
		INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'queued', false)`); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../db/migrations/20280313000000_classify_cooldown.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, down, _ := strings.Cut(string(raw), "-- +goose Down")
	if _, err := owner.Exec(ctx, down); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM classify_queue WHERE NOT baseline`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("after rollback got %d non-baseline jobs, want 2: %v", n, err)
	}
}

// What a printer, a battery backup or a storage box answers when it's read says what it is, also after nobody reads it any
// more. What a person says still counts more.
func TestIntegrationWhatItAnswersAs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("ups", 10, "")
	w.want("ups", "unknown")
	answers := func(id string, kind int) {
		t.Helper()
		w.exec(`INSERT INTO single_kinds (org_id, device_id, kind, since) VALUES ('acme', $1, $2, $3) ON CONFLICT (org_id, device_id) DO UPDATE SET kind = EXCLUDED.kind`, id, kind, w.now)
	}
	answers("ups", 2)
	w.want("ups", "power-device")
	if n := w.count(`SELECT count(*) FROM device_types WHERE device_id = 'ups' AND rule = 'read-as-ups' AND confidence >= 0.9`); n != 1 {
		t.Error("it isn't sure, or not because of that")
	}
	w.choose("ups", "specialized")
	w.want("ups", "specialized, chosen")

	w.device("label", 11, "")
	answers("label", 1)
	w.want("label", "printer")

	// Every computer can say how full its disks are. So something surer about it counts more, and a printer with a disk
	// stays a printer.
	w.device("nas", 12, "")
	answers("nas", 3)
	w.want("nas", "storage-misc")
	w.device("disky", 13, "")
	w.says(13, "mdns", "office", printer)
	answers("disky", 3)
	w.want("disky", "printer")

	// It's a part of another one now.
	w.device("whole", 14, "")
	w.merge("label", "whole")
	w.want("whole", "printer")
}

// network_type is always stored on every classification (even without user-given names or facts),
// and Renew enqueues any active/stale row whose network_type is still NULL even at the current rules_version.
func TestIntegrationNetworkTypeAlwaysStoredAndRenewed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("plain", 10, "")
	w.says(10, "mdns", "office", printer)
	w.want("plain", "printer")

	var netType *string
	if err := w.pool.QueryRow(t.Context(), `SELECT network_type FROM device_types WHERE org_id = 'acme' AND device_id = 'plain'`).Scan(&netType); err != nil {
		t.Fatalf("reading network_type: %v", err)
	}
	if netType == nil || *netType != "printer" {
		t.Fatalf("plain device network_type = %v, want %q", netType, "printer")
	}

	// Simulate a pre-upgrade row at the current rules_version whose network_type is still NULL.
	w.exec(`UPDATE device_types SET network_type = NULL, rules_version = $1 WHERE org_id = 'acme' AND device_id = 'plain'`, classify.Version)
	w.exec(`DELETE FROM classify_queue`)
	if err := w.e.Renew(t.Context()); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	w.queued("plain")
}

// Whoever answers DHCP in a network can become an eye's gateway. So that alone makes a device a router for people, and nothing that a
// login goes to. What else the network says about it counts as before.
func TestIntegrationAGatewayAloneIsNoGear(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'office', 'East', 'lan')`)
	const ap = `INSERT INTO device_announcements (org_id, mac, address_space_id, kind, name, said, heard_at) VALUES ('acme', $1::text::macaddr, 'lan', 'dhcp', '', '{"hostname": "U7-Example"}', $2)`
	w.device("only-gateway", 1, "")
	w.device("access-point", 2, "")
	w.exec(ap, macOf(2).String(), w.now)
	w.device("printer", 3, "")
	w.says(3, "mdns", "office", printer)
	w.device("no-gateway", 4, "")
	w.exec(ap, macOf(4).String(), w.now)
	for n, id := range []string{"only-gateway", "access-point", "printer"} {
		w.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', 'east', 'eth0', $1::text::inet, $2::text::macaddr, $3, $4)`,
			fmt.Sprintf("192.0.2.%d", n+1), macOf(n+1).String(), w.now, id)
	}
	for id, want := range map[string][2]string{
		"only-gateway": {"router", "unknown"}, "access-point": {"WAP", "WAP"}, "printer": {"printer", "printer"}, "no-gateway": {"WAP", "WAP"},
	} {
		w.want(id, want[0])
		var stored, now string
		w.tx(func(tx pgx.Tx) (err error) {
			if err := tx.QueryRow(w.ctx, `SELECT network_type FROM device_types WHERE org_id = 'acme' AND device_id = $1`, id).Scan(&stored); err != nil {
				return err
			}
			now, err = NetworkType(w.ctx, tx, "acme", identity.DeviceID(id), w.now)
			return err
		})
		if stored = cmp.Or(stored, "unknown"); stored != want[1] || cmp.Or(now, "unknown") != want[1] {
			t.Errorf("for a login, %s is stored as %s, and is %s now, want %s", id, stored, cmp.Or(now, "unknown"), want[1])
		}
	}
}
