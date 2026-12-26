//go:build integration

package devices

import (
	"strings"
	"testing"
	"time"
)

// A telephone that goes by its IP address is found by the MAC address of its port. The computer that's plugged into it is on the same port of
// the switch, and has nothing of what the telephone says.
func TestIntegrationTelephoneOverLLDPMED(t *testing.T) {
	t.Parallel()
	w := newOffice(t)
	for id, n := range map[string]int{"phone": 2, "computer": 3, "victim": 4} {
		w.device(id, n, "")
	}
	at := func(n int, port string) {
		w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', $2, $3, $3, true)`, macOf(n).String(), port, w.now)
	}
	says := func(port, address string, n int, med string, current bool, ago time.Duration) {
		w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, port_mac, med, first_seen, last_seen, current)
			VALUES ('acme', 'i1', $1, 'lldp', $2, $3, $3::text::macaddr, $4, $5, $5, $6)`, port, address, macOf(n).String(), med, w.now.Add(-ago), current)
	}
	facts := func(id string) string {
		var out string
		if err := w.pool.QueryRow(w.ctx, `SELECT coalesce(string_agg(fact || '=' || value || ' (' || clue || ')', ' ' ORDER BY fact), '-') FROM device_facts_now WHERE device_id = $1`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const med = `{"class": 3, "maker": "Example Phones", "model": "EX 411", "firmware": "1.0", "software": "5.9.7", "serial": "X-77"}`
	at(3, "port 2")
	at(4, "port 3")
	says("port 2", "192.0.2.77", 2, med, true, 0)
	// Somebody on another port says that it's the victim.
	says("port 9", "192.0.2.78", 4, med, true, 0)
	w.want("phone", "unknown")
	if got := facts("phone"); got != "-" {
		t.Errorf("before the switch has it on the port, it's %s", got)
	}
	at(2, "port 2") // and that alone has it looked at again
	w.want("phone", "VoIP phone")
	if got := facts("phone"); got != "firmware=5.9.7 (neighbor) maker=Example Phones (neighbor) model=EX 411 (neighbor) serial=X-77 (neighbor)" {
		t.Errorf("the telephone is %s", got)
	}
	for _, id := range []string{"computer", "victim"} {
		if got := facts(id); got != "-" {
			t.Errorf("the %s is %s", id, got)
		}
	}

	// It had another address and older software before. Only the newest counts.
	w.now = w.now.Add(time.Hour)
	says("port 2", "192.0.2.70", 2, `{"model": "EX 411", "software": "4.0.0", "serial": "X-77"}`, false, 2*time.Hour)
	w.exec(`UPDATE infrastructure_neighbors SET med = med || '{"software": "5.9.8"}' WHERE neighbor = '192.0.2.77'`)
	w.work()
	if got := facts("phone"); got != "firmware=5.9.8 (neighbor) maker=Example Phones (neighbor) model=EX 411 (neighbor) serial=X-77 (neighbor)" {
		t.Errorf("after an update, it's %s", got)
	}
	// The same once more is no reason to look again.
	w.exec(`UPDATE infrastructure_neighbors SET last_seen = last_seen + interval '1 minute' WHERE current`)
	w.queued()

	// It's plugged in elsewhere, and the switch hasn't said yet who announces themselves there.
	const want = "firmware=5.9.8 (neighbor) maker=Example Phones (neighbor) model=EX 411 (neighbor) serial=X-77 (neighbor)"
	w.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, $2, 'moved' FROM locations WHERE mac = $1::text::macaddr`, macOf(2).String(), w.now)
	w.exec(`UPDATE locations SET port = 'port 7', since = $2, last_seen = $2 WHERE mac = $1::text::macaddr`, macOf(2).String(), w.now)
	w.want("phone", "VoIP phone")
	if got := facts("phone"); got != want {
		t.Errorf("after a move, it's %s", got)
	}
	// Nobody says that it's over. An hour later it's looked at again by itself, and a day later it's nothing any more.
	w.now = w.now.Add(movedAgain)
	w.work()
	if got := facts("phone"); got != want {
		t.Errorf("an hour after the move, it's %s", got)
	}
	w.now = w.now.Add(24 * time.Hour)
	w.work()
	if got := facts("phone"); got != "-" {
		t.Errorf("a day after the move, it's %s", got)
	}
	// Then the switch hears it there.
	says("port 7", "192.0.2.77", 2, med, true, 0)
	w.work()
	if got := facts("phone"); !strings.HasPrefix(got, "firmware=5.9.7") {
		t.Errorf("at the new port, it's %s", got)
	}
	// No switch has it any more.
	w.exec(`DELETE FROM locations WHERE mac = $1::text::macaddr`, macOf(2).String())
	w.exec(`UPDATE devices SET last_seen = $1`, w.now)
	w.work()
	if got := facts("phone"); got != "-" {
		t.Errorf("nowhere, it's %s", got)
	}
}

// Of two addresses that a neighbor announces, its own counts before its port's, and an address in another address space is somebody else's.
func TestIntegrationWhoseWordsOverLLDPMED(t *testing.T) {
	t.Parallel()
	w := newOffice(t)
	w.device("chassis", 5, "")
	w.device("behind", 6, "")
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lab', 'Lab') ON CONFLICT DO NOTHING`)
	for _, n := range []int{5, 6} {
		w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', 'port 5', $2, $2, true)`, macOf(n).String(), w.now)
	}
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, port_mac, med, first_seen, last_seen, current)
		VALUES ('acme', 'i1', 'port 5', 'lldp', 'x', 'y', $1::text::macaddr, $2::text::macaddr, '{"model": "EX 5"}', $3, $3, true)`, macOf(5).String(), macOf(6).String(), w.now)
	w.now = w.now.Add(time.Hour) // it isn't looked at any number of times at once
	w.work()
	model := func(id string) int {
		return w.count(`SELECT count(*) FROM device_facts WHERE device_id = $1 AND fact = 'model' AND value = 'EX 5'`, id)
	}
	if model("chassis") != 1 || model("behind") != 0 {
		t.Errorf("the model is said of %d and %d", model("chassis"), model("behind"))
	}
	// Without the first on the port, it can only be the second.
	w.exec(`DELETE FROM locations WHERE mac = $1::text::macaddr`, macOf(5).String())
	w.now = w.now.Add(time.Hour)
	w.work()
	if model("chassis") != 0 || model("behind") != 1 {
		t.Errorf("then it's said of %d and %d", model("chassis"), model("behind"))
	}
	w.exec(`UPDATE device_macs SET address_space_id = 'lab', vendor = 'x' WHERE device_id = 'behind'`)
	w.now = w.now.Add(time.Hour)
	w.work()
	if model("behind") != 0 {
		t.Error("it's said of a device in another address space")
	}
	w.exec(`UPDATE device_macs SET address_space_id = 'lan' WHERE device_id = 'behind'`)
	w.exec(`UPDATE infrastructure_neighbors SET remote_device_id = 'i1'`)
	w.now = w.now.Add(time.Hour)
	w.work()
	if model("behind") != 0 {
		t.Error("it's said of a device that's polled")
	}
}

// What a device says in its description counts even if two words over LLDP-MED contradict each other, and so does when it said it.
func TestIntegrationWhenItToldItsSwitch(t *testing.T) {
	t.Parallel()
	w := newOffice(t)
	w.device("host", 5, "")
	w.neighbor("port 5", 5, "station_only")
	at := func(what string, want *time.Time) {
		t.Helper()
		got, err := ToldSwitchAt(w.ctx, w.pool, "acme", "host", w.now)
		if err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (want == nil) || got != nil && !got.Equal(*want) {
			t.Errorf("%s: it last said something at %v, want %v", what, got, want)
		}
	}
	at("without any description", nil)

	said := w.now.Add(-2 * time.Hour)
	w.exec(`UPDATE infrastructure_neighbors SET description = 'Linux host01 6.98.7 #1 SMP x86_64', first_seen = $1, last_seen = $1`, said)
	at("with one", &said)
	if got := w.facts("host"); got != "os linux (neighbor)" {
		t.Errorf("it's %s", got)
	}

	w.now = w.now.Add(time.Hour)
	w.exec(`UPDATE infrastructure_neighbors SET med = '{"serial": "its own"}'`)
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, med, first_seen, last_seen, current)
		VALUES ('acme', 'i1', 'port 5', 'lldp', 'another', '1', $1::text::macaddr, '{"serial": "somebody else''s"}', $2, $2, true)`, macOf(5).String(), w.now)
	if got := w.facts("host"); got != "os linux (neighbor)" {
		t.Errorf("with two serial numbers, it's %s", got)
	}
	at("with two serial numbers", &said)
}

// Somebody who plugs in where a device was, or beside it, and says that they are that device, gives it no serial number.
func TestIntegrationNobodyElsesWordsOverLLDPMED(t *testing.T) {
	t.Parallel()
	w := newOffice(t)
	w.device("moved", 7, "")
	w.device("phone", 8, "")
	says := func(port, chassis string, mac any, n int, med string) {
		w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, port_mac, med, first_seen, last_seen, current)
			VALUES ('acme', 'i1', $1, 'lldp', $2, $3, $4::text::macaddr, $3::text::macaddr, $5, $6, $6, true)`, port, chassis, macOf(n).String(), mac, med, w.now)
	}
	serial := func(id string) string {
		var out string
		if err := w.pool.QueryRow(w.ctx, `SELECT coalesce(max(value), '-') FROM device_facts WHERE device_id = $1 AND fact = 'serial'`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for n, port := range map[int]string{7: "port 7", 8: "port 8"} {
		w.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
			VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', $2, $3, $3, true)`, macOf(n).String(), port, w.now)
	}
	w.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		VALUES ('acme', $1::text::macaddr, 1, 'i1', 'sw', 'port 3', $2::timestamptz - interval '1 day', $2, $2, 'moved')`, macOf(7).String(), w.now)
	w.now = w.now.Add(5 * time.Minute)
	says("port 3", "0.0.0.1", nil, 7, `{"serial": "somebody else's"}`)
	w.work()
	if got := serial("moved"); got != "-" {
		t.Errorf("who came after it left gives it the serial number %s", got)
	}

	says("port 8", "192.0.2.8", nil, 8, `{"serial": "its own"}`)
	w.work()
	if got := serial("phone"); got != "its own" {
		t.Errorf("alone there, it has the serial number %s", got)
	}
	for name, mac := range map[string]any{"by the port": nil, "by the chassis": macOf(8).String()} {
		w.now = w.now.Add(time.Hour)
		w.exec(`DELETE FROM infrastructure_neighbors WHERE neighbor = '0.0.0.1'`)
		says("port 8", "0.0.0.1", mac, 8, `{"serial": "somebody else's"}`)
		w.work()
		if got := serial("phone"); got != "-" {
			t.Errorf("with another one there %s, it has the serial number %s", name, got)
		}
	}
	// Two who say the same can be one: with another address, or over two protocols.
	w.now = w.now.Add(time.Hour)
	w.exec(`UPDATE infrastructure_neighbors SET med = '{"serial": "its own"}' WHERE neighbor = '0.0.0.1'`)
	w.work()
	if got := serial("phone"); got != "its own" {
		t.Errorf("if both say the same, it has the serial number %s", got)
	}

	// Nor does it help to say it from sixty neighbors, a little later.
	w.now = w.now.Add(time.Hour)
	w.exec(`DELETE FROM infrastructure_neighbors WHERE neighbor = '0.0.0.1'`)
	w.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, port_mac, med, first_seen, last_seen, current)
		SELECT 'acme', 'i1', 'port 8', 'lldp', '0.0.1.' || n, $1, $1::text::macaddr, '{"serial": "somebody else''s"}', $2, $2, true FROM generate_series(1, 60) n`, macOf(8).String(), w.now)
	w.work()
	if got := serial("phone"); got != "-" {
		t.Errorf("with sixty others there, it has the serial number %s", got)
	}
}
