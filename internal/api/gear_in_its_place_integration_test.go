//go:build integration

package api

import (
	"strings"
	"testing"
	"time"
)

// An access point has moved, and something else has its address by now. Nobody has seen how that came about, so for an hour or two the inventory takes that
// for the access point, whatever MAC address it has. What's known of the access point is no reason to send a login to it: only what it shows itself is.
func TestIntegrationSomebodyElseInItsPlace(t *testing.T) {
	t.Parallel()
	const cisco, itsOwn, computer = "00:00:0c:00:00:02", "00:00:0c:00:00:01", "00:03:93:00:00:02"
	const byCisco, byNobody, ofItsAddress = "\x80\x00\x00\x09\x04another one", "\x80\x00\x1f\x88\x04a computer", "\x80\x00\x00\x09\x01\x0a\x00\x00\x01"
	for _, x := range []struct {
		name, mac, engine string
		named, paused     bool
		before            string // what the access point has said or answered there, before it was somebody else
		goes              bool
	}{
		{name: "a computer", mac: computer, engine: byNobody},
		{name: "a computer that says it's an engine of that maker", mac: computer, engine: byCisco},
		{name: "a MAC address of the same maker, and any engine", mac: cisco, engine: byNobody},
		{name: "a MAC address of the same maker, and an engine that only says its address", mac: cisco, engine: ofItsAddress},
		{name: "the same maker in both", mac: cisco, engine: byCisco, goes: true},
		{name: "a neighbor names it", mac: computer, engine: byNobody, named: true, goes: true},
		{name: "a neighbor names it, and the login is paused", mac: computer, engine: byNobody, named: true, paused: true},
		{name: "the access point has announced itself there before", mac: computer, engine: byNobody, before: itsOwn},
		{name: "somebody has announced itself there before, and didn't say its MAC address", mac: cisco, engine: byNobody, before: "nobody"},
		{name: "the same maker, and only the access point has answered there before", mac: cisco, engine: byCisco, before: "answered"},
		{name: "somebody has signed there before, with no MAC address to be seen, and the login is paused", mac: computer, engine: byNobody, named: true, paused: true, before: "signed"},
		{name: "somebody has pressed for the address before", mac: computer, engine: byNobody, before: "pressed"},
		{name: "its MAC is known only in a different address space", mac: itsOwn, engine: byNobody, before: "lab"},
		{name: "its previous maker is known only in a different address space", mac: cisco, engine: byCisco, before: "lab"},
		{name: "a local owner supersedes its global MAC", mac: itsOwn, engine: byNobody, before: "local"},
		{name: "a local owner supersedes its global maker", mac: cisco, engine: byCisco, before: "local"},
		{name: "a released switch retains its old binding", mac: computer, engine: byNobody, before: "released"},
		{name: "a broken claim without an address owner", mac: computer, engine: byNobody, before: "broken"},
		{name: "one of its own MAC addresses", mac: itsOwn, engine: byNobody, goes: true},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			y.clock.advance(time.Hour)
			y.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'dev-1'`)
			y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1', address = '10.0.0.9'`)
			y.exec(`UPDATE infrastructure_addresses SET ip = '10.0.0.9'`)
			y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'dev-1')`, itsOwn)
			if x.before == "lab" {
				y.exec(`UPDATE device_macs SET address_space_id = 'lab' WHERE org_id = 'acme' AND device_id = 'dev-1'`)
			}
			y.exec(`UPDATE bindings SET mac = $1::text::macaddr, last_observed = $2 WHERE device_id = 'dev-1' AND closed_at IS NULL`, x.mac, y.clock.now())
			y.exec(`INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', '10.0.0.1', $2, $1::text::macaddr)`, x.mac, y.clock.now().Add(-10*time.Minute))
			switch x.before {
			case "local":
				y.there(2, "10.0.0.2", false)
				y.exec(`INSERT INTO device_macs (org_id, address_space_id, mac, device_id) VALUES ('acme', 'lan', $1::text::macaddr, 'dev-2')`, itsOwn)
			case "released":
				y.exec(`UPDATE devices SET kind = 'mac' WHERE device_id = 'dev-1'`)
			case "broken":
				y.exec(`UPDATE devices SET kind = 'provisional', claim_broken = true WHERE device_id = 'dev-1'`)
				y.exec(`UPDATE bindings SET mac = NULL WHERE device_id = 'dev-1'`)
			}
			if x.before == itsOwn || x.before == "nobody" {
				y.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, sender, capabilities, addresses, first_seen, last_seen)
					VALUES ('acme', 'east', 'eth0', 'lldp', 'before', '1', nullif($1, 'nobody')::macaddr, nullif($1, 'nobody')::macaddr, '{bridge}', '{10.0.0.1}', $2, $2)`, x.before, y.clock.now().Add(-20*time.Minute))
			}
			y.exec(`DELETE FROM gear_choices`)
			y.exec(`UPDATE infrastructure_snmp SET engine_id = 'its own', login_copy = credentials`) // it has signed with that login
			if x.named {
				y.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, sender, capabilities, addresses, first_seen, last_seen)
					VALUES ('acme', 'east', 'eth0', 'lldp', 'it', '1', $1::text::macaddr, $1::text::macaddr, '{bridge}', '{10.0.0.1}', $2, $2)`, x.mac, y.clock.now())
			}
			if x.paused {
				y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, y.id, y.login, y.clock.now(), y.clock.now().Add(time.Hour))
			}
			y.answers("10.0.0.1", x.engine)
			switch x.before {
			case "signed": // and nobody saw a MAC address then
				y.exec(`UPDATE gear_tries SET mac = NULL, answered_at = made_at, state = 'done'`)
			case "pressed":
				y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', $1, '10.0.0.1', '10.0.0.1', 'read', $2, 'somebody')`, y.id, y.clock.now().Add(-20*time.Minute))
			}
			if x.before == "answered" {
				y.exec(`UPDATE engine_answers SET answered_at = $1, first_at = $1 WHERE ip = '10.0.0.1'`, y.clock.now().Add(-20*time.Minute))
			}
			y.tend()
			if x.goes {
				y.tries("it's gear by what it shows itself", "10.0.0.1")
			} else {
				y.tries("nothing says that it's gear")
			}
			if t.Failed() {
				t.Logf("the list says %v", y.gear("10.0.0.1"))
			}
		})
	}
}

// Nobody has found the access point since something else was at its address, and what answers there has another MAC address than any that's known. It can
// be the access point, but nothing says so, and nobody reads it there. So nothing goes on by itself, and the list says that somebody has to look.
func TestIntegrationWhereItWasLost(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.first()
	y.clock.advance(time.Hour)
	y.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'dev-1'`)
	y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1', displaced_at = $1, last_poller_eye_id = poller_eye_id, poller_eye_id = NULL`, y.clock.now().Add(-30*time.Minute))
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:0c:00:00:01', 'dev-1')`)
	y.exec(`UPDATE bindings SET mac = '00:03:93:00:00:02', last_observed = $1 WHERE device_id = 'dev-1' AND closed_at IS NULL`, y.clock.now())
	y.exec(`DELETE FROM gear_choices`)
	y.answers("10.0.0.1", "\x80\x00\x00\x09\x01\x0a\x00\x00\x01") // an engine ID that's made from its address
	y.tend()
	y.tries("nothing says that it's gear")
	if g := y.gear("10.0.0.1"); !g.GetNeedsPerson() || !strings.Contains(g.GetWhy(), "where ap-1 was read, with another MAC address") || g.GetKey() == "" {
		t.Errorf("the list says %v", g)
	}
}

// A switch has left, and three hours later a computer gets its address, whose network card is of a company that makes switches too. Everybody knows that it's
// another device. A neighbor has still announced the switch there, days ago and without a MAC address. That doesn't speak for the computer.
func TestIntegrationAnnouncedBeforeSomebodyElseCame(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		name  string
		since time.Duration // the announcement, seen from when the computer came
		goes  bool
	}{{"before it came", -3 * time.Hour, false}, {"since then", 5 * time.Minute, true}} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			y.exec(`UPDATE infrastructure_devices SET address = '10.0.0.9'`)
			y.exec(`UPDATE infrastructure_addresses SET ip = '10.0.0.9'`)
			y.clock.advance(4 * time.Hour)
			came := y.clock.now()
			y.there(7, "10.0.0.1", false)
			y.exec(`UPDATE bindings SET mac = '00:00:0c:00:00:07' WHERE device_id = 'dev-7'`)
			y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:0c:00:00:07', 'dev-7')`)
			y.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, capabilities, addresses, first_seen, last_seen) VALUES ('acme', 'east', 'eth0', 'lldp', 'it', '1', '{bridge}', '{10.0.0.1}', $1, $1)`, came.Add(x.since))
			y.clock.advance(10 * time.Minute)
			y.answers("10.0.0.1", "\x80\x00\x1f\x88\x04a computer")
			y.tend()
			if x.goes {
				y.tries("it can be what has announced itself", "10.0.0.1")
			} else {
				y.tries("that was somebody else")
			}
		})
	}
}
