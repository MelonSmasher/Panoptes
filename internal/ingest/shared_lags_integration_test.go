//go:build integration

package ingest

import "testing"

// twoOnALAG are two switches whose LAGs of ports 3 and 4 are one, and that's known. What the network says about LAGs isn't read again
// after that, so only their neighbors and forwarding tables may be.
func twoOnALAG(t *testing.T) (*world, *lan, *Ingest) {
	w, n := newWorld(t), newLAN()
	for i, name := range []string{"access-1", "access-2"} {
		b := n.add(name, i+1)
		b.lag, b.quiet = []int{3, 4}, true
		n.plug(macNo(100+i), name, 1, 30) // or it wouldn't be a switch
	}
	n.connect("access-1", 8, "access-2", 8)
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "access-2")
	w.exec(t, `UPDATE infrastructure_interfaces SET mlag_id = 7 WHERE name = 'lag1'`)
	w.exec(t, `UPDATE infrastructure_state SET mlag_peers = CASE infrastructure_device_id WHEN 'access-1' THEN '[{"name": "access-2", "ip": "192.0.2.2"}]' ELSE '[{"name": "access-1", "ip": "192.0.2.1"}]' END::jsonb`)
	n.tables(t, w, i, 60, "access-1", "access-2")
	w.want(t, "each knows the other one's end", `SELECT infrastructure_device_id AS a, twin_device AS b, twin_port AS c FROM infrastructure_interfaces WHERE twin_port IS NOT NULL ORDER BY 1`,
		"access-1 access-2 lag1", "access-2 access-1 lag1")
	return w, n, i
}

// tables has the neighbors and the forwarding tables of some switches read, and nothing else.
func (n *lan) tables(t *testing.T, w *world, i *Ingest, minute float64, names ...string) {
	t.Helper()
	for _, name := range names {
		w.one(t, i, only(n.read(t, w, w.at(minute), name), lldp, fdb)...)
	}
}

// If two switches share a LAG, whatever is on it is on both ends, whichever of them knows of it.
func TestIntegrationSharedLAG(t *testing.T) {
	t.Parallel()
	const lags = `SELECT DISTINCT leads_on AS a, by_crowd AS b FROM infrastructure_interfaces WHERE name = 'lag1'`
	const loud = `SELECT count(*) AS a FROM events WHERE type = 'device.new_on_port' AND NOT baseline`
	t.Run("a crowd that neither has whole", func(t *testing.T) {
		t.Parallel()
		w, n, i := twoOnALAG(t)
		for h := range 10 {
			n.plug(macNo(h), []string{"access-1", "access-2"}[h%2], 3, 30)
		}
		for minute := 200.0; minute <= 220; minute += 10 {
			n.tables(t, w, i, minute, "access-1", "access-2")
		}
		w.want(t, "both ends", lags, "true true")
		w.want(t, "it's told once", aboutPorts, "loud")
		w.want(t, "both halves are behind the switch", `SELECT count(*) AS a FROM locations WHERE port = 'lag1' AND NOT exact AND current`, "10")
		told := w.query(t, loud)
		n.plug(macNo(20), "access-2", 3, 30)
		n.tables(t, w, i, 230, "access-1", "access-2")
		w.want(t, "nobody hears of one more", loud, told...)
	})
	t.Run("some came one reading before, at either end", func(t *testing.T) {
		t.Parallel()
		w, n, i := twoOnALAG(t)
		n.tables(t, w, i, 190, "access-1", "access-2")
		n.tables(t, w, i, 195, "access-1", "access-2")
		for h := range 5 {
			n.plug(macNo(h), "access-1", 3, 30)
			n.plug(macNo(10+h), "access-2", 3, 30)
		}
		n.hosts[macNo(10)].quiet, n.hosts[macNo(11)].quiet, n.hosts[macNo(12)].quiet = true, true, true
		n.tables(t, w, i, 200, "access-1")
		n.tables(t, w, i, 201, "access-2") // that's seven
		for h := range 4 {
			n.plug(macNo(20+h), "access-1", 3, 30)
		}
		n.tables(t, w, i, 205, "access-1") // and the other one can't be read
		n.tables(t, w, i, 210, "access-1")
		w.want(t, "both ends", lags, "true true")
		w.want(t, "all of them are behind the switch", `SELECT count(*) AS a FROM locations WHERE port = 'lag1' AND exact AND current`, "0")
	})
	t.Run("many for one reading, at the end where nobody is said to be", func(t *testing.T) {
		t.Parallel()
		w, n, i := twoOnALAG(t)
		for h := range 9 {
			n.plug(macNo(h), "access-2", 3, 30)
		}
		n.tables(t, w, i, 200, "access-1", "access-2")
		w.want(t, "while it's open", loud, "0")
		for h := range 6 {
			n.hosts[macNo(h)].quiet = true
		}
		n.tables(t, w, i, 210, "access-1", "access-2")
		w.want(t, "all of them have been plugged in", loud, "9")
		n.tables(t, w, i, 220, "access-1", "access-2")
		w.want(t, "that's told once", loud, "9")
		w.want(t, "the news about the port", aboutPorts)
	})
	t.Run("an access point that only one of them hears", func(t *testing.T) {
		t.Parallel()
		w, n, i := twoOnALAG(t)
		n.boxes["ap"] = &box{name: "ap", number: 9, says: isAP}
		n.connect("access-2", 3, "ap", 1)
		n.tables(t, w, i, 100, "access-1", "access-2")
		for h := range 9 {
			n.plug(macNo(h), "access-1", 3, 30)
		}
		for minute := 200.0; minute <= 220; minute += 10 {
			n.tables(t, w, i, minute, "access-1", "access-2")
		}
		w.want(t, "both ends", lags, "false false")
		w.want(t, "each is told of", loud, "9")
		w.want(t, "the news about the port", aboutPorts)
	})
	t.Run("a switch that only one of them hears", func(t *testing.T) {
		t.Parallel()
		w, n, i := twoOnALAG(t)
		desk := &box{name: "desk", number: 9, says: isSwitch}
		n.boxes["desk"] = desk
		n.connect("access-2", 3, "desk", 1)
		n.plug(desk.mac(0), "access-1", 3, 30)
		n.plug(pc, "access-1", 3, 30)
		n.tables(t, w, i, 200, "access-2", "access-1")
		n.tables(t, w, i, 210, "access-2", "access-1")
		w.want(t, "both ends", lags, "true false")
		w.want(t, "it's told once", aboutPorts, "loud")
		w.want(t, "both pages see who said so", `SELECT how_many AS a, name AS b FROM announced_on_port('acme', 'access-1', 'lag1', NULL)
			UNION ALL SELECT how_many, name FROM announced_on_port('acme', 'access-2', 'lag1', NULL)`, "1 desk", "1 desk")
		w.want(t, "it's plugged in, and whoever is behind it isn't", `SELECT mac AS a, exact AS b FROM locations WHERE port = 'lag1' ORDER BY 1`, pc+" false", desk.mac(0)+" true")
	})
}

// A LAG has a link for as long as one of its members does. So whatever is at the other end is still there, until all of them were
// without one.
func TestIntegrationCrowdOnALAG(t *testing.T) {
	t.Parallel()
	const port = `SELECT leads_on AS a, crowd AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = 'lag1'`
	w, n := newWorld(t), newLAN()
	n.add("access-1", 1).lag = []int{3, 4}
	for h := range 10 {
		n.plug(macNo(h), "access-1", 3, 30)
	}
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1")
	w.want(t, "at the first look", port, "true yes")
	pull := func(minute float64, ports ...int) {
		n.boxes["access-1"].down = ports
		n.reads(t, w, i, minute, "access-1")
		n.boxes["access-1"].down = nil
		n.reads(t, w, i, minute+10, "access-1")
	}
	for h := 1; h < 10; h++ {
		n.hosts[macNo(h)].quiet = true
	}
	pull(20, 3)
	pull(35, 4)
	n.reads(t, w, i, 110, "access-1")
	w.want(t, "the cables were pulled in turn", port, "true yes")
	pull(120, 3, 4)
	w.want(t, "both were, a moment ago", port, "true yes")
	n.plug(macNo(20), "access-1", 4, 30)
	n.reads(t, w, i, 150, "access-1")
	n.reads(t, w, i, 200, "access-1")
	w.want(t, "an hour later", port, "false ")
	w.want(t, "who has been plugged in", `SELECT m.mac AS a FROM events e JOIN device_macs m USING (device_id) WHERE type = 'device.new_on_port' AND NOT baseline AND m.mac = '`+macNo(20)+`'`, macNo(20))
}

// Some access points only say that they're a bridge, and with a MAC that they use for nothing else. They're known by the address
// where they're managed, if that's on the port. Whoever only says so isn't one for long.
func TestIntegrationKnownByItsAddress(t *testing.T) {
	t.Parallel()
	const ap, apAt = "00:00:5e:00:53:a1", "192.0.2.77"
	start := func(t *testing.T, at string) (*world, *lan, *Ingest) {
		w, n, i := onADesk(t)
		n.plug(ap, at, 5, 30)
		w.deliver(t, i, w.sweep(w.at(65), ap+" "+apAt))
		n.reads(t, w, i, 70, "access-1", "core-1")
		isA(t, w, ap, "WAP")
		n.boxes["other"] = &box{name: "other", number: 9, says: isSwitch, announces: apAt}
		n.connect("access-1", 5, "other", 1)
		return w, n, i
	}
	t.Run("it's there", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, "access-1")
		for minute := 200.0; minute <= 320; minute += 40 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		w.want(t, "an access point is no switch", aboutPorts)
	})
	t.Run("somebody only says so", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t, "core-1")
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "at first", aboutPorts)
		for minute := 230.0; minute <= 320; minute += 30 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		w.want(t, "after an hour", aboutPorts, "loud")
		if at := w.lastEvent(t, "switch.on_port").GetSwitchOnPort().GetLocation().GetPort(); at != "0/5" {
			t.Errorf("that was on %s", at)
		}
	})
}
