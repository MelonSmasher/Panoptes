//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// aboutHosts are the events about where a host is, without the switches' own addresses: how many there are of each
// type, and whether they're quiet.
const aboutHosts = `SELECT type AS a, CASE WHEN baseline THEN 'quiet' ELSE 'loud' END AS b, count(*) AS c FROM events e
	WHERE type IN ('device.moved', 'device.new_on_port') AND EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = e.device_id AND m.mac::text LIKE '00:00:5e:%')
	GROUP BY 1, 2 ORDER BY 1, 2`

// row is three switches in a row, and none of them has been read yet: access-1, then core-1, then attic-1.
func row() *lan {
	n := newLAN()
	n.add("access-1", 1)
	n.add("core-1", 2)
	n.add("attic-1", 3)
	n.connect("access-1", 8, "core-1", 7)
	n.connect("core-1", 8, "attic-1", 7)
	n.boxes["attic-1"].ports = 48
	return n
}

// reads has a switch added and read, or read again.
func (n *lan) reads(t *testing.T, w *world, i *Ingest, minute float64, names ...string) {
	t.Helper()
	for _, name := range names {
		if len(w.query(t, `SELECT 1 AS a FROM infrastructure_devices WHERE infrastructure_device_id = '`+name+`'`)) == 0 {
			n.registerAt(t, w, w.at(minute-1), name)
		}
	}
	w.one(t, i, n.read(t, w, w.at(minute), names...)...)
}

// Somebody adds one switch after the other. Everybody is found once at the port where they're plugged in, when the switch
// there is read for the first time. Nobody has done anything, so nothing else is told.
func TestIntegrationSwitchesAreReadOneAfterTheOther(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), row()
	const hosts, onAccess, onCore = 300, 6, 14
	for h := range hosts {
		box, port := "attic-1", h%40+9
		if h < onAccess {
			box, port = "access-1", h+1
		} else if h < onAccess+onCore {
			box, port = "core-1", h%6+1
		}
		n.plug(fmt.Sprintf("00:00:5e:10:%02x:%02x", h/256, h%256), box, port, 30)
	}
	i := w.ingest(t, Config{})
	found := func(what string, exact int) {
		t.Helper()
		w.want(t, "the news about places "+what, aboutHosts, fmt.Sprintf("device.new_on_port quiet %d", exact))
	}
	n.reads(t, w, i, 0, "access-1")
	found("with the first switch", onAccess)
	n.reads(t, w, i, 12, "access-1")
	n.reads(t, w, i, 13, "core-1")
	found("with its neighbor", onAccess+onCore)
	n.reads(t, w, i, 25, "access-1", "core-1")
	n.reads(t, w, i, 26, "attic-1")
	found("with all of them", hosts)
	n.reads(t, w, i, 40, "access-1", "core-1", "attic-1")
	found("after another cycle", hosts)
	w.want(t, "how many hosts are where", `SELECT infrastructure_device_id AS a, count(*) AS b, count(*) FILTER (WHERE port IN ('0/7', '0/8')) AS c FROM locations GROUP BY 1 ORDER BY 1`,
		"access-1 6 0", "attic-1 280 0", "core-1 14 0")
	w.want(t, "what else is news", `SELECT type AS a, count(*) AS b FROM events WHERE NOT baseline GROUP BY 1 ORDER BY 1`)
}

// Whoever really goes from one port to another is told once, whether or not somebody could see where in between.
func TestIntegrationMovesPastAnUnreadSwitch(t *testing.T) {
	t.Parallel()
	const told = `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE type IN ('device.moved', 'device.new_on_port') AND m.mac = '` + pc + `' AND NOT (type = 'device.new_on_port' AND occurred_at < $1::timestamptz) ORDER BY 1, 2`
	start := func(t *testing.T) (*world, *lan, *Ingest) {
		w, n := newWorld(t), row()
		n.plug(pc, "access-1", 1, 30)
		n.plug(pc2, "attic-1", 2, 30)
		i := w.ingest(t, Config{})
		n.reads(t, w, i, 0, "access-1", "core-1")
		n.reads(t, w, i, 15, "access-1", "core-1")
		return w, n, i
	}
	want := func(t *testing.T, w *world, what string, want ...string) {
		t.Helper()
		got := w.query(t, told, w.at(10))
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	t.Run("a switch is added later", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.plug(pc, "attic-1", 3, 30)
		n.reads(t, w, i, 30, "access-1", "core-1")
		w.want(t, "where it is for now", `SELECT infrastructure_device_id AS a, port AS b FROM locations WHERE mac = '`+pc+`'`, "core-1 0/8")
		want(t, w, "while it's somewhere behind a port")
		n.reads(t, w, i, 60, "attic-1")
		want(t, w, "once the switch there is read", "device.moved false", "device.new_on_port true")
		ev := w.lastEvent(t, "device.moved")
		if m := ev.GetDeviceMoved(); m.GetFrom().GetPort() != "0/1" || m.GetTo().GetPort() != "0/3" || ev.GetOccurredAt().AsTime().After(w.at(35)) {
			t.Errorf("the event says %v", ev)
		}
		n.reads(t, w, i, 75, "access-1", "core-1", "attic-1")
		want(t, w, "a cycle later", "device.moved false", "device.new_on_port true")
	})
	t.Run("a switch is added at the same time", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.plug(pc, "attic-1", 3, 30)
		n.reads(t, w, i, 30, "access-1", "core-1", "attic-1")
		want(t, w, "it moved", "device.moved false", "device.new_on_port true")
		w.want(t, "somebody who was there all along", `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '`+pc2+`' ORDER BY 1`,
			"device.new true", "device.new_on_port true")
	})
	t.Run("it comes back", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.plug(pc, "attic-1", 3, 30)
		n.reads(t, w, i, 30, "access-1", "core-1")
		n.plug(pc, "access-1", 1, 30)
		n.reads(t, w, i, 45, "access-1", "core-1")
		want(t, w, "it's where it was")
		n.plug(pc, "attic-1", 3, 30)
		n.reads(t, w, i, 60, "access-1", "core-1")
		n.plug(pc, "access-1", 2, 30)
		n.reads(t, w, i, 75, "access-1", "core-1")
		want(t, w, "it's on another port of the same switch", "device.moved false", "device.new_on_port false")
	})
	t.Run("somebody from behind a port is plugged in", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.plug(pc2, "access-1", 4, 30)
		n.reads(t, w, i, 30, "access-1", "core-1")
		w.want(t, "who's told", `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '`+pc2+`' ORDER BY 1`, "device.new true", "device.new_on_port false")
	})
	t.Run("a new device somewhere behind a port", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.plug(pc3, "attic-1", 4, 30)
		n.reads(t, w, i, 30, "access-1", "core-1")
		w.want(t, "who's told", `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '`+pc3+`' ORDER BY 1`, "device.new false")
	})
	t.Run("somebody was quiet when the switch was first read", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		all := n.read(t, w, w.at(30), "attic-1")
		n.registerAt(t, w, w.at(29), "attic-1")
		for _, e := range all {
			if rows := e.GetSnapshot().GetSnmpFdb(); rows != nil {
				rows.Entries = withoutMAC(rows.GetEntries(), pc2)
			}
		}
		w.one(t, i, all...)
		n.reads(t, w, i, 45, "access-1", "core-1", "attic-1")
		w.want(t, "where it is", `SELECT infrastructure_device_id AS a, port AS b FROM locations WHERE mac = '`+pc2+`'`, "attic-1 0/2")
		w.want(t, "who's told", `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '`+pc2+`' ORDER BY 1`, "device.new true", "device.new_on_port true")
	})
}

func withoutMAC(rows []*envelopev1.FdbRow, mac string) (out []*envelopev1.FdbRow) {
	for _, r := range rows {
		if string(r.GetMac()) != string(hw(mac)) {
			out = append(out, r)
		}
	}
	return out
}

// A server can forward as well, for the machines on it, and says so. It's on its port itself, and only those are
// somewhere behind it.
func TestIntegrationServerThatForwards(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), row()
	n.boxes["server"] = &box{name: "server", number: 9, says: isSwitch}
	server := n.boxes["server"].mac(0)
	n.connect("access-1", 3, "server", 1)
	n.plug(server, "server", 0, 30)
	n.plug(pc, "server", 2, 30)
	i := w.ingest(t, Config{})
	n.reads(t, w, i, 0, "access-1", "core-1")
	news := func(mac string) string {
		return `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '` + mac + `' ORDER BY occurred_at, 1`
	}
	w.want(t, "about the server", news(server), "device.new true", "device.new_on_port true")
	w.want(t, "about a machine on it", news(pc), "device.new true")
	n.cables[len(n.cables)-1] = cable{"access-1", 5, "server", 1}
	n.reads(t, w, i, 20, "access-1", "core-1")
	w.want(t, "about the server in another port", news(server), "device.new true", "device.new_on_port true", "device.moved false", "device.new_on_port false")
	w.want(t, "about a machine on it then", news(pc), "device.new true")
}

// ports are the events about ports that lead on.
const aboutPorts = `SELECT CASE WHEN baseline THEN 'quiet' ELSE 'loud' END AS a FROM events WHERE type = 'switch.on_port'`

// onADesk is a switch that's been read for a while, with a computer on port 3 since then.
func onADesk(t *testing.T) (*world, *lan, *Ingest) {
	w, n := newWorld(t), newLAN()
	n.add("access-1", 1)
	n.add("core-1", 2)
	n.connect("access-1", 8, "core-1", 7)
	n.plug(pc, "access-1", 3, 30)
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "core-1")
	w.exec(t, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) SELECT 'acme', device_id, 'general purpose', 0.9, 'x', '[]', 1, now() FROM device_macs WHERE mac = $1::text::macaddr`, pc)
	n.reads(t, w, i, 60, "access-1", "core-1")
	return w, n, i
}

func macNo(h int) string { return fmt.Sprintf("00:00:5e:10:00:%02x", h) }

// Somebody plugs in a switch where a computer was. That's news of its own, once, whatever is found out first.
func TestIntegrationASwitchOnADesk(t *testing.T) {
	t.Parallel()
	arrives := func(n *lan, says []byte, many int) {
		n.boxes["desk"] = &box{name: "desk", number: 9, says: says}
		n.connect("access-1", 3, "desk", 1)
		n.plug(pc, "desk", 2, 30)
		for h := range many {
			n.plug(macNo(h), "desk", 3, 30)
		}
	}
	for name, c := range map[string]struct {
		says    []byte
		many    int
		first   envelopev1.Method // what's read of it before the rest
		byCrowd bool
	}{
		"one that says so":                 {isSwitch, 2, 0, false},
		"its hosts are found first":        {isSwitch, 2, fdb, false},
		"many hosts are found first":       {isSwitch, 9, fdb, true},
		"it says so before its hosts":      {isSwitch, 9, lldp, false},
		"many hosts and nobody says why":   {nil, 9, 0, true},
		"it announces itself, not as what": {saysNothing, 9, 0, true},
		"few hosts, and nobody says why":   {nil, 3, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			arrives(n, c.says, c.many)
			minute := 200.0
			if c.first != 0 {
				for range 2 {
					w.one(t, i, only(n.read(t, w, w.at(minute), "access-1", "core-1"), c.first)...)
					minute += 10
				}
			}
			for range 3 {
				n.reads(t, w, i, minute, "access-1", "core-1")
				minute += 10
			}
			if name == "few hosts, and nobody says why" {
				w.want(t, "the news about the port", aboutPorts)
				return
			}
			w.want(t, "the news about the port", aboutPorts, "loud")
			ev := w.lastEvent(t, "switch.on_port")
			if at := ev.GetSwitchOnPort(); at.GetLocation().GetPort() != "0/3" || at.GetWasType() != "general purpose" || at.GetByCrowd() != c.byCrowd || ev.GetDeviceId() != at.GetLocation().GetSwitchDeviceId() {
				t.Errorf("the event says %v", ev)
			}
			// It's taken away, and comes back another day.
			n.cables = n.cables[:1]
			n.plug(pc, "access-1", 3, 30)
			for h := range c.many {
				delete(n.hosts, macNo(h))
			}
			n.boxes["access-1"].down = []int{3}
			n.reads(t, w, i, 300, "access-1", "core-1")
			n.boxes["access-1"].down = nil
			n.reads(t, w, i, 370, "access-1", "core-1")
			w.want(t, "the port without it", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "false")
			w.want(t, "the news about the port then", aboutPorts, "loud")
			arrives(n, c.says, c.many)
			n.reads(t, w, i, 400, "access-1", "core-1")
			n.reads(t, w, i, 410, "access-1", "core-1")
			w.want(t, "the news about the port once it's back", aboutPorts, "loud", "loud")
		})
	}
	t.Run("a computer that has been plugged in for over a week", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		// A host that stays online keeps its original last_seen while current is true.
		w.exec(t, `UPDATE locations SET since = since - interval '10 days', last_seen = last_seen - interval '10 days' WHERE mac = '`+pc+`'`)
		arrives(n, isSwitch, 2)
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "the news about the port", aboutPorts, "loud")
		if got := w.lastEvent(t, "switch.on_port").GetSwitchOnPort().GetWasType(); got != "general purpose" {
			t.Errorf("was_type = %q, want general purpose", got)
		}
	})
	for role, want := range map[string][]string{"uplink": nil, "edge": nil} {
		t.Run("a person says that it's "+role, func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			w.exec(t, `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', 'access-1', '0/3', $1)`, role)
			n.reads(t, w, i, 70, "access-1", "core-1")
			arrives(n, isSwitch, 9)
			n.reads(t, w, i, 200, "access-1", "core-1")
			n.reads(t, w, i, 210, "access-1", "core-1")
			w.want(t, "the news about the port", aboutPorts, want...)
		})
	}
}

// Many devices on a port are behind something. It takes two readings, unless it's the first look at the switch. Who's plugged
// in there meanwhile and stays is told once when it's over.
func TestIntegrationCrowdOnAPort(t *testing.T) {
	t.Parallel()
	const port = `SELECT role AS a, leads_on AS b, crowd AS c FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`
	start := func(t *testing.T, mac func(int) string, many int) (*world, *lan, *Ingest) {
		w, n := newWorld(t), newLAN()
		n.add("access-1", 1)
		n.add("core-1", 2)
		n.connect("access-1", 8, "core-1", 7)
		for h := range many {
			n.plug(mac(h), "access-1", 3, 30)
		}
		i := w.ingest(t, Config{})
		n.reads(t, w, i, 0, "access-1", "core-1")
		return w, n, i
	}
	t.Run("at the first look", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 8)
		w.want(t, "the port", port, "edge true yes")
		w.want(t, "the news about places", aboutHosts)
		n.plug(macNo(20), "access-1", 3, 30) // one more
		n.plug(macNo(0), "access-1", 5, 30)  // and one that somebody plugs in next to it
		n.reads(t, w, i, 20, "access-1", "core-1")
		w.want(t, "the news after somebody was plugged in", aboutHosts, "device.new_on_port loud 1")
		w.want(t, "the news about ports", aboutPorts)
	})
	t.Run("for one reading", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 1)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 3, 30)
		}
		n.reads(t, w, i, 20, "access-1", "core-1")
		w.want(t, "the port after one", port, "edge false maybe")
		w.want(t, "nobody is told yet", aboutHosts, "device.new_on_port quiet 1")
		for h := range 9 {
			n.hosts[macNo(h)].quiet = h > 2
		}
		n.reads(t, w, i, 30, "access-1", "core-1")
		w.want(t, "the port after another", port, "edge false ")
		w.want(t, "who's told then", aboutHosts, "device.new_on_port loud 8", "device.new_on_port quiet 1")
	})
	t.Run("power cut, computers back within 40 minutes", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 10)
		for h := range 10 {
			n.hosts[macNo(h)].quiet = true
		}
		n.boxes["access-1"].down = []int{3}
		n.reads(t, w, i, 20, "access-1", "core-1")
		w.want(t, "while the link is down", port, "edge true yes")
		n.boxes["access-1"].down = nil
		n.hosts[macNo(0)].quiet = false
		n.reads(t, w, i, 30, "access-1", "core-1")
		for h := 1; h < 6; h++ {
			n.hosts[macNo(h)].quiet = false
		}
		n.reads(t, w, i, 45, "access-1", "core-1")
		for h := 6; h < 10; h++ {
			n.hosts[macNo(h)].quiet = false
		}
		n.reads(t, w, i, 65, "access-1", "core-1") // all 10 back within 40 minutes of the link's return
		for h := 2; h < 10; h++ {
			n.hosts[macNo(h)].quiet = true
		}
		n.reads(t, w, i, 120, "access-1", "core-1")
		w.want(t, "still a crowd", port, "edge true yes")
		w.want(t, "nobody is told of", aboutHosts)
		w.want(t, "no second port alert", aboutPorts)
	})
	t.Run("switch taken away, one laptop for 10 minutes and gone", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 8)
		for h := range 8 {
			n.hosts[macNo(h)].quiet = true
		}
		n.boxes["access-1"].down = []int{3}
		n.reads(t, w, i, 20, "access-1", "core-1")
		w.want(t, "still a crowd while down", port, "edge true yes")
		n.boxes["access-1"].down = nil
		n.plug(macNo(30), "access-1", 3, 30)
		n.reads(t, w, i, 30, "access-1", "core-1")
		n.reads(t, w, i, 40, "access-1", "core-1")
		n.hosts[macNo(30)].quiet = true
		n.reads(t, w, i, 60, "access-1", "core-1")
		w.want(t, "still unsure before the hour", port, "edge true yes")
		w.want(t, "not told before the hour", aboutHosts)
		n.reads(t, w, i, 95, "access-1", "core-1")
		w.want(t, "the crowd ends after an hour", port, "edge false ")
		w.want(t, "the laptop that visited is told of", aboutHosts, "device.new_on_port loud 1")
	})
	t.Run("whoever stays", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 8)
		n.plug(macNo(20), "access-1", 3, 30)
		n.reads(t, w, i, 20, "access-1", "core-1")
		// A switch that says nothing about links still ends a crowd after a day with few devices.
		w.exec(t, `DELETE FROM port_states WHERE infrastructure_device_id = 'access-1' AND port = '0/3'`)
		for h := range 8 {
			n.hosts[macNo(h)].quiet = true
		}
		for _, minute := range []float64{40, 300, 500, 700} {
			w.one(t, i, only(n.read(t, w, w.at(minute), "access-1", "core-1"), fdb)...)
			w.want(t, "the port meanwhile", port, "edge true yes")
		}
		w.want(t, "the news meanwhile", aboutHosts)
		// The story takes place within twelve hours, so everything before moves back a day.
		for _, q := range []string{`UPDATE forwarding_polls SET polled_at = polled_at - interval '1 day' WHERE polled_at < $1`,
			`UPDATE forwarding_runs SET first_at = first_at - interval '1 day', last_at = CASE WHEN last_at < $1 THEN last_at - interval '1 day' ELSE last_at END WHERE first_at < $1`} {
			w.exec(t, q, w.at(35))
		}
		w.exec(t, `UPDATE infrastructure_interfaces SET crowd_at = crowd_at - interval '1 day', crowd_sure_at = crowd_sure_at - interval '1 day' WHERE crowd_at IS NOT NULL`)
		w.exec(t, `UPDATE infrastructure_state SET baseline_until = baseline_until - interval '1 day'`)
		// And somebody has read it each hour in between.
		w.exec(t, `INSERT INTO forwarding_polls SELECT (jsonb_populate_record(NULL::forwarding_polls, to_jsonb(p) || jsonb_build_object('polled_at', at))).* FROM (SELECT * FROM forwarding_polls WHERE infrastructure_device_id = 'access-1' LIMIT 1) p,
			generate_series($1::timestamptz - interval '1 day' + interval '1 hour', $1, '1 hour') at ON CONFLICT DO NOTHING`, w.at(35))
		w.one(t, i, only(n.read(t, w, w.at(710), "access-1", "core-1"), fdb)...)
		w.want(t, "the port after a day", port, "edge false ")
		w.want(t, "who's told", aboutHosts, "device.new_on_port loud 1")
		w.one(t, i, only(n.read(t, w, w.at(715), "access-1", "core-1"), fdb)...)
		w.want(t, "who's told after that", aboutHosts, "device.new_on_port loud 1")
	})
	t.Run("over a quiet weekend", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 10)
		// Friday night: fewer than four stay on, with no loss of link.
		for h := 1; h < 10; h++ {
			n.hosts[macNo(h)].quiet = true
		}
		for _, minute := range []float64{40, 300, 500, 700} {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		for _, q := range []string{`UPDATE forwarding_polls SET polled_at = polled_at - interval '1 day' WHERE polled_at < $1`,
			`UPDATE forwarding_runs SET first_at = first_at - interval '1 day', last_at = CASE WHEN last_at < $1 THEN last_at - interval '1 day' ELSE last_at END WHERE first_at < $1`} {
			w.exec(t, q, w.at(35))
		}
		w.exec(t, `UPDATE infrastructure_interfaces SET crowd_at = crowd_at - interval '1 day', crowd_sure_at = crowd_sure_at - interval '1 day' WHERE crowd_at IS NOT NULL`)
		w.exec(t, `UPDATE infrastructure_state SET baseline_until = baseline_until - interval '1 day'`)
		w.exec(t, `INSERT INTO forwarding_polls SELECT (jsonb_populate_record(NULL::forwarding_polls, to_jsonb(p) || jsonb_build_object('polled_at', at))).* FROM (SELECT * FROM forwarding_polls WHERE infrastructure_device_id = 'access-1' LIMIT 1) p,
			generate_series($1::timestamptz - interval '1 day' + interval '1 hour', $1, '1 hour') at ON CONFLICT DO NOTHING`, w.at(35))
		n.reads(t, w, i, 710, "access-1", "core-1")
		w.want(t, "still a crowd after the weekend", port, "edge true yes")
		// Monday morning: hosts return one after the other.
		for h := 1; h < 10; h++ {
			n.hosts[macNo(h)].quiet = false
			n.reads(t, w, i, 710+float64(h*5), "access-1", "core-1")
		}
		w.want(t, "still a crowd on Monday", port, "edge true yes")
		w.want(t, "nobody is told of", aboutHosts)
		w.want(t, "no repeat switch alert", aboutPorts)
		w.want(t, "nobody became exact", `SELECT count(*) FILTER (WHERE exact) AS a FROM locations WHERE infrastructure_device_id = 'access-1' AND port = '0/3'`, "0")
	})
	t.Run("over a quiet weekend, long after a power cut", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 10)
		n.boxes["access-1"].down = []int{3}
		n.reads(t, w, i, 20, "access-1", "core-1")
		n.boxes["access-1"].down = nil
		n.reads(t, w, i, 30, "access-1", "core-1")
		w.want(t, "it's clear that it's the same", `SELECT crowd_sure_at > crowd_at AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "true")
		// Three days later, nothing of that is kept but what's known of the port.
		w.exec(t, `UPDATE infrastructure_interfaces SET crowd_at = crowd_at - interval '3 days', crowd_sure_at = crowd_sure_at - interval '3 days', leads_seen_at = leads_seen_at - interval '3 days' WHERE crowd_at IS NOT NULL`)
		w.exec(t, `UPDATE port_states SET link_after = link_after - interval '3 days', link_by = link_by - interval '3 days'`)
		w.exec(t, `UPDATE infrastructure_state SET baseline_until = baseline_until - interval '3 days'`)
		w.exec(t, `UPDATE forwarding_polls SET polled_at = polled_at - interval '3 days'`)
		w.exec(t, `UPDATE forwarding_runs SET first_at = first_at - interval '3 days', last_at = last_at - interval '3 days'`)
		for h := 1; h < 10; h++ {
			n.hosts[macNo(h)].quiet = true
		}
		for minute := 100.0; minute <= 220; minute += 40 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		w.want(t, "still a crowd on Sunday", port, "edge true yes")
		for h := 1; h < 10; h++ {
			n.hosts[macNo(h)].quiet = false
			n.reads(t, w, i, 220+float64(h*5), "access-1", "core-1")
		}
		w.want(t, "nobody is told of on Monday", aboutHosts)
		w.want(t, "no news about the port", aboutPorts)
	})
	t.Run("while a member of the stack restarts", func(t *testing.T) {
		t.Parallel()
		const last = `SELECT role AS a, leads_on AS b, crowd AS c FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/12'`
		w, n := newWorld(t), newLAN()
		n.add("access-1", 1).ports = 12
		for h := range 10 {
			n.plug(macNo(h), "access-1", 12, 30)
		}
		i := w.ingest(t, Config{})
		n.reads(t, w, i, 0, "access-1")
		w.want(t, "the port", last, "edge true yes")
		for h := range 10 {
			n.hosts[macNo(h)].quiet = true
		}
		n.boxes["access-1"].ports = 8
		n.reads(t, w, i, 20, "access-1")
		w.want(t, "while it's away", last)
		n.boxes["access-1"].ports = 12
		for h := 7; h < 10; h++ {
			n.plug(macNo(20+h), "access-1", 12, 30)
		}
		n.reads(t, w, i, 30, "access-1")
		n.reads(t, w, i, 40, "access-1")
		w.want(t, "once it's back", last, "edge true yes")
		w.want(t, "nobody is told of", aboutHosts)
		w.want(t, "no news about the port", aboutPorts)
		w.want(t, "nothing is kept apart any more", `SELECT count(*) AS a FROM port_states WHERE led IS NOT NULL`, "0")
	})
	t.Run("the first time that anybody looks at old readings", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 1)
		n.reads(t, w, i, 60, "access-1", "core-1")
		// Only the first reading after the upgrade has eight. Earlier readings cannot confirm it.
		for h := 1; h < 8; h++ {
			n.plug(macNo(h), "access-1", 3, 30)
		}
		// As before there was any of this.
		w.exec(t, `UPDATE infrastructure_interfaces SET leads_on = NULL, by_crowd = false, crowd = '', crowd_at = NULL, crowd_sure_at = NULL, leads_told = false, leads_unread = false, leads_seen_at = NULL`)
		w.exec(t, `UPDATE infrastructure_state SET baseline_until = $1`, w.at(5))
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "the port", port, "edge true yes")
		n.hosts[macNo(0)].quiet = true
		n.reads(t, w, i, 205, "access-1", "core-1")
		w.want(t, "still a crowd with seven", port, "edge true yes")
		n.hosts[macNo(0)].quiet = false
		n.reads(t, w, i, 210, "access-1", "core-1")
		n.reads(t, w, i, 215, "access-1", "core-1")
		w.want(t, "the port, after one with seven", port, "edge true yes")
		w.want(t, "that's no news", aboutPorts)
	})
	t.Run("in whatever order", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, macNo, 1)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 3, 30)
		}
		first, second := n.read(t, w, w.at(20), "access-1", "core-1"), n.read(t, w, w.at(30), "access-1", "core-1")
		for h := range 9 {
			n.hosts[macNo(h)].quiet = h > 2
		}
		third := n.read(t, w, w.at(40), "access-1", "core-1")
		for _, envs := range [][]*envelopev1.Envelope{third, second, first} {
			w.one(t, i, envs...)
		}
		w.want(t, "the port", port, "edge true yes")
		w.want(t, "the news about ports", aboutPorts, "loud")
	})
	for name, prefix := range map[string]string{"a hypervisor's guests": "00:50:56:10:00", "QEMU's": "52:54:00:10:00", "containers": "02:42:ac:11:00", "phones": "de:ad:be:10:00"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, _ := start(t, func(h int) string { return fmt.Sprintf("%s:%02x", prefix, h) }, 12)
			w.want(t, "the port", port, "edge false ")
		})
	}
	for name, c := range map[string]struct {
		says []byte
		want string
	}{"a phone": {isPhone, "edge false yes"}, "an access point": {isAP, "edge false yes"}, "something that doesn't say what it is": {saysNothing, "edge true yes"}} {
		t.Run("behind "+name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			n.add("access-1", 1)
			n.boxes["other"] = &box{name: "other", number: 9, says: c.says}
			n.connect("access-1", 3, "other", 1)
			for h := range 9 {
				n.plug(macNo(h), "other", 2, 30)
			}
			n.reads(t, w, w.ingest(t, Config{}), 0, "access-1")
			w.want(t, "the port", port, c.want)
		})
	}
}

// Whether somebody was plugged in somewhere is decided when they get there. What becomes of the port later changes nothing.
func TestIntegrationWhereTheyWereStaysTrue(t *testing.T) {
	t.Parallel()
	const moves = `SELECT baseline AS a FROM events e JOIN device_macs m USING (device_id) WHERE type = 'device.moved' AND m.mac = '` + pc + `'`
	start := func(t *testing.T) (*world, *lan, *Ingest) {
		w, n := newWorld(t), row()
		n.plug(pc, "access-1", 1, 30)
		i := w.ingest(t, Config{})
		n.reads(t, w, i, 0, "access-1", "core-1")
		n.reads(t, w, i, 15, "access-1", "core-1")
		n.plug(pc, "attic-1", 3, 30) // behind core-1's port 8
		n.reads(t, w, i, 30, "access-1", "core-1")
		w.want(t, "while it's behind a port", moves)
		return w, n, i
	}
	t.Run("a crowd where it was", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 1, 30)
		}
		n.reads(t, w, i, 40, "access-1", "core-1")
		n.reads(t, w, i, 50, "access-1", "core-1")
		n.plug(pc, "core-1", 2, 30)
		n.reads(t, w, i, 60, "access-1", "core-1")
		w.want(t, "the move", moves, "false")
		if from := w.lastEvent(t, "device.moved").GetDeviceMoved().GetFrom(); from.GetPort() != "0/1" {
			t.Errorf("it came from %v", from)
		}
	})
	t.Run("the switch in between falls silent", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.cables = n.cables[:1]
		n.plug(pc, "core-1", 8, 30) // where that was, so core-1 sees no difference
		for minute := 40.0; minute <= 130; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		w.want(t, "the port leads on to nothing any more", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'core-1' AND name = '0/8'`, "false")
		w.want(t, "that alone doesn't say that it's plugged in there", moves)
		n.plug(pc, "access-1", 1, 30)
		n.reads(t, w, i, 140, "access-1", "core-1")
		w.want(t, "it's back where it was, and nobody has seen it in another port", moves)
	})
	t.Run("the switch in between is taken away for a while", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.cables = n.cables[:1]
		n.hosts[pc].quiet = true
		n.reads(t, w, i, 40, "access-1", "core-1")
		n.reads(t, w, i, 110, "access-1", "core-1")
		n.plug(pc, "core-1", 8, 30)
		n.reads(t, w, i, 120, "access-1", "core-1")
		w.want(t, "somebody plugs it in there", moves, "false")
		n.plug(pc, "access-1", 1, 30)
		n.reads(t, w, i, 130, "access-1", "core-1")
		w.want(t, "it's back where it was", moves, "false", "false")
	})
}

// A switch's forwarding table can be there before anybody knows who its neighbors are. Whoever moved there is told once that's
// known.
func TestIntegrationMovesBeforeTheNeighborsAreKnown(t *testing.T) {
	t.Parallel()
	const news = `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '` + pc + `' AND type = 'device.moved'`
	start := func(t *testing.T) (*world, *lan, *Ingest) {
		w, n := newWorld(t), row()
		n.plug(pc, "access-1", 1, 30)
		i := w.ingest(t, Config{})
		n.reads(t, w, i, 0, "access-1", "core-1")
		n.reads(t, w, i, 15, "access-1", "core-1")
		n.plug(pc, "attic-1", 3, 30)
		n.reads(t, w, i, 30, "access-1", "core-1")
		n.registerAt(t, w, w.at(39), "attic-1")
		return w, n, i
	}
	t.Run("the neighbors are late", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		cycle := n.read(t, w, w.at(40), "attic-1")
		neighbors := only(cycle, lldp)
		w.one(t, i, slices.DeleteFunc(cycle, func(e *envelopev1.Envelope) bool { return slices.Contains(neighbors, e) })...)
		w.want(t, "the news without the neighbors", news)
		w.one(t, i, neighbors...)
		w.want(t, "the news with them", news, "device.moved false")
		n.reads(t, w, i, 55, "access-1", "core-1", "attic-1")
		w.want(t, "the news a cycle later", news, "device.moved false")
	})
	// Without its addresses, it gets its place in the inventory with the second look.
	t.Run("nor its own addresses", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		w.one(t, i, only(n.read(t, w, w.at(40), "attic-1"), envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces, lldp, fdb)...)
		w.want(t, "the news without any of it", news)
		n.reads(t, w, i, 55, "access-1", "core-1", "attic-1")
		w.want(t, "the news a cycle later", news, "device.moved false")
		w.want(t, "where it is", `SELECT port AS a, exact AS b FROM locations WHERE mac = '`+pc+`'`, "0/3 true")
	})
}
