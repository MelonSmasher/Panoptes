//go:build integration

package ingest

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// newsOf is what people hear of an address by its places.
func newsOf(mac string) string {
	return `SELECT type AS a, CASE WHEN baseline THEN 'quiet' ELSE 'loud' END AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '` + mac + `' AND type IN ('device.moved', 'device.new_on_port') ORDER BY 1, 2`
}

func isA(t *testing.T, w *world, mac, typ string) {
	t.Helper()
	w.exec(t, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) SELECT 'acme', device_id, $2, 0.9, 'x', '[]', 1, now() FROM device_macs WHERE mac = $1::text::macaddr
		ON CONFLICT DO NOTHING`, mac, typ)
}

// Whoever is behind another switch isn't told of by themselves, so nobody at a port may be able to get there without a word:
// whatever is announced on it, and in whatever order, there's one event.
func TestIntegrationNobodySilencesAPort(t *testing.T) {
	t.Parallel()
	desk := func(n *lan, b *box) {
		b.name = "desk"
		n.boxes["desk"] = b
		n.connect("access-1", 3, "desk", 1)
		n.plug(macNo(0), "desk", 2, 30)
		n.plug(macNo(1), "desk", 3, 30)
	}
	aPrinter := func(t *testing.T, w *world, n *lan, i *Ingest) {
		n.plug(printer, "core-1", 1, 30)
		n.reads(t, w, i, 70, "access-1", "core-1")
		isA(t, w, printer, "printer")
	}
	for name, c := range map[string]struct {
		before   func(t *testing.T, w *world, n *lan, i *Ingest)
		do       func(n *lan)
		computer bool
		port     string
	}{
		"a computer that announces itself is swapped for a switch": {before: func(t *testing.T, w *world, n *lan, i *Ingest) {
			n.boxes["pc"] = &box{name: "pc", number: 8, says: saysNothing, answers: pc}
			n.connect("access-1", 3, "pc", 1)
			n.reads(t, w, i, 70, "access-1", "core-1")
			w.want(t, "a computer's own announcement is no news", aboutPorts)
			n.cables = n.cables[:1]
			delete(n.hosts, pc)
		}, do: func(n *lan) { desk(n, &box{number: 9, says: isSwitch}) }},
		"somebody says that they're a printer that's known": {
			before: aPrinter, do: func(n *lan) { desk(n, &box{number: 9, says: isSwitch, answers: printer}) },
		},
		"somebody also sends with its address": {before: func(t *testing.T, w *world, n *lan, i *Ingest) {
			aPrinter(t, w, n, i)
			n.plug(printer, "access-1", 3, 30)
			n.reads(t, w, i, 100, "access-1", "core-1")
		}, do: func(n *lan) {
			desk(n, &box{number: 9, says: isSwitch, answers: printer})
			n.plug(printer, "desk", 4, 30)
		}, computer: true},
		"two ports become a LAG, with a switch on it": {do: func(n *lan) {
			n.boxes["access-1"].lag = []int{3, 4}
			desk(n, &box{number: 9, says: isSwitch})
		}, port: "lag 1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			if c.before != nil {
				c.before(t, w, n, i)
			}
			c.do(n)
			for minute := 200.0; minute < 240; minute += 10 {
				n.reads(t, w, i, minute, "access-1", "core-1")
			}
			w.want(t, "the news about the port", aboutPorts, "loud")
			said := w.lastEvent(t, "switch.on_port").GetSwitchOnPort()
			if port := said.GetLocation().GetPort(); c.port == "" && port != "0/3" || c.port != "" && port == "0/3" || said.GetComputer() != c.computer || said.GetLeadsToDeviceId() != "" {
				t.Errorf("the event says %v", said)
			}
		})
	}
}

// Anybody can say that they're a switch that's read. Only that switch can say whether it's true, so it's asked: it names the port,
// or there's an alert.
func TestIntegrationWhoSaysThatTheyreASwitch(t *testing.T) {
	t.Parallel()
	const port = `SELECT role AS a, leads_told AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`
	// attic is a switch that's read, and was on no port of access-1.
	attic := func(t *testing.T, says []byte) (*world, *lan, *Ingest) {
		w, n, i := onADesk(t)
		n.add("attic-1", 3).says = says
		n.boxes["attic-1"].quiet = true
		n.plug(macNo(50), "attic-1", 4, 30) // or it wouldn't be a switch
		n.registerAt(t, w, w.at(60), "attic-1")
		n.reads(t, w, i, 65, "attic-1")
		n.reads(t, w, i, 80, "attic-1", "access-1", "core-1")
		return w, n, i
	}
	patch := func(n *lan) {
		n.boxes["attic-1"].quiet = false
		n.connect("access-1", 3, "attic-1", 7)
	}
	said := func(t *testing.T, w *world, unasked bool) {
		t.Helper()
		w.want(t, "the news about the port", aboutPorts, "loud")
		ev := w.lastEvent(t, "switch.on_port").GetSwitchOnPort()
		if ev.GetLeadsToDeviceId() == "" || ev.GetUnasked() != unasked || ev.GetLocation().GetPort() != "0/3" {
			t.Errorf("the event says %v", ev)
		}
	}
	t.Run("it's patched for real", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		patch(n)
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "until it's asked", port, "uplink false")
		for minute := 210.0; minute <= 330; minute += 20 {
			n.reads(t, w, i, minute, "attic-1", "access-1", "core-1")
			w.want(t, "there's nothing to tell", aboutPorts)
		}
		w.want(t, "it's confirmed", port, "uplink true")
	})
	t.Run("it's patched for real, and can't show neighbors", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, nil)
		patch(n)
		for minute := 200.0; minute <= 330; minute += 20 {
			n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
		}
		w.want(t, "there's nothing to tell", aboutPorts)
		w.want(t, "it's confirmed", port, "uplink true")
	})
	t.Run("it's patched for real, behind something that passes no announcements on", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		n.boxes["phone"] = &box{name: "phone", number: 12, says: isPhone} // so it has neighbors to show
		n.connect("attic-1", 5, "phone", 1)
		n.boxes["hub"] = &box{name: "hub", number: 11}
		n.boxes["attic-1"].quiet = false
		n.connect("access-1", 3, "hub", 1)
		n.connect("hub", 2, "attic-1", 7)
		for minute := 200.0; minute <= 330; minute += 20 {
			n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
		}
		w.want(t, "there's nothing to tell", aboutPorts)
		w.want(t, "it's confirmed", port, "uplink true")
	})
	// A switch put between two others announces itself to both. Each port can have a watcher of its own.
	wantPorts := func(t *testing.T, w *world, want ...string) {
		t.Helper()
		rows, err := w.seen.Query(t.Context(), `SELECT d.infrastructure_device_id, e.event FROM events e JOIN infrastructure_devices d USING (org_id, device_id)
			WHERE e.type = 'switch.on_port' AND NOT e.baseline ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var id string
			var b []byte
			if err := rows.Scan(&id, &b); err != nil {
				t.Fatal(err)
			}
			ev := &eventsv1.Event{}
			if err := proto.Unmarshal(b, ev); err != nil {
				t.Fatal(err)
			}
			at := ev.GetSwitchOnPort()
			if at.GetLeadsToDeviceId() != "" || at.GetByCrowd() {
				t.Errorf("the event says %v", at)
			}
			got = append(got, id+" "+at.GetLocation().GetPort())
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("ports with an announcement: got %v, want %v", got, want)
		}
	}
	t.Run("a silent switch in its place", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		patch(n)
		for h := range 10 {
			n.plug(macNo(h), "attic-1", 9+h, 30)
		}
		for _, minute := range []float64{200, 220, 240} {
			n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
		}
		w.want(t, "the read switch", port, "uplink true")
		w.want(t, "nothing to tell of that one", aboutPorts)
		n.cables = n.cables[:1]
		n.boxes["access-1"].down = []int{3}
		w.one(t, i, only(n.read(t, w, w.at(250), "access-1"), interfaces)...)
		n.boxes["access-1"].down = nil
		n.boxes["desk"] = &box{name: "desk", number: 9, quiet: true}
		n.connect("access-1", 3, "desk", 1)
		for h := range 10 {
			n.plug(macNo(20+h), "desk", 2, 30)
		}
		for minute := 260.0; minute <= 380; minute += 20 {
			n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
		}
		w.want(t, "a replacement with no announcement", aboutPorts, "loud")
	})
	// The switch is off for two hours, or somewhere else. That's no news about the port, and only what comes then can be.
	for name, c := range map[string]struct {
		next string
		want []string
	}{
		"it's off, and comes back":              {"attic-1", nil},
		"it's off, and there's only a computer": {"", nil},
		"it's off, and there's a silent one":    {"desk", []string{"loud"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := attic(t, isSwitch)
			patch(n)
			for h := range 10 {
				n.plug(macNo(h), "attic-1", 9+h, 30)
			}
			for _, minute := range []float64{200, 220, 240} {
				n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
			}
			w.want(t, "the read switch", port, "uplink true")
			cables := n.cables
			n.cables = n.cables[:1]
			n.boxes["access-1"].down = []int{3}
			for minute := 250.0; minute <= 370; minute += 10 {
				n.reads(t, w, i, minute, "access-1", "core-1")
			}
			w.want(t, "while it's off", aboutPorts)
			n.boxes["access-1"].down = nil
			also := []string{"access-1", "core-1"}
			switch c.next {
			case "attic-1":
				n.cables, also = cables, append(also, "attic-1")
			case "desk":
				n.boxes["desk"] = &box{name: "desk", number: 9, quiet: true}
				n.connect("access-1", 3, "desk", 1)
				for h := range 10 {
					n.plug(macNo(20+h), "desk", 2, 30)
				}
			default:
				n.plug(macNo(20), "access-1", 3, 30)
			}
			for minute := 380.0; minute <= 500; minute += 20 {
				n.reads(t, w, i, minute, also...)
			}
			w.want(t, "what comes then", aboutPorts, c.want...)
		})
	}
	for name, inBetween := range map[string]bool{"in its place": false, "in between": true} {
		t.Run("it's patched for real, and then there's one that nobody reads, "+name, func(t *testing.T) {
			t.Parallel()
			w, n, i := attic(t, isSwitch)
			patch(n)
			for minute := 200.0; minute <= 240; minute += 20 {
				n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
			}
			w.want(t, "there's nothing to tell of that one", aboutPorts)
			n.cables = n.cables[:1]
			n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
			n.connect("access-1", 3, "desk", 1)
			if inBetween {
				n.connect("desk", 2, "attic-1", 7)
			}
			for minute := 260.0; minute <= 380; minute += 20 {
				n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
			}
			want := []string{"access-1 0/3"}
			if inBetween {
				want = append(want, "attic-1 0/7")
			}
			wantPorts(t, w, want...)
			// It's gone for an hour, with the one that's read there again, and then it's back. That's news once more.
			n.cables = n.cables[:1]
			n.connect("access-1", 3, "attic-1", 7)
			for minute := 400.0; minute <= 500; minute += 20 {
				n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
			}
			wantPorts(t, w, want...)
			n.cables = n.cables[:1]
			n.connect("access-1", 3, "desk", 1)
			n.connect("desk", 2, "attic-1", 7)
			n.reads(t, w, i, 520, "access-1", "core-1", "attic-1")
			n.reads(t, w, i, 540, "access-1", "core-1", "attic-1")
			want = append(want, "access-1 0/3", "attic-1 0/7")
			slices.Sort(want)
			wantPorts(t, w, want...)
		})
	}
	t.Run("it's patched for real, and nobody can tell which port it names", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		n.boxes["access-1"].unclear = true
		patch(n)
		for minute := 200.0; minute <= 240; minute += 20 {
			n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
		}
		said(t, w, false)
	})
	t.Run("it's added right then", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.add("attic-1", 3)
		n.connect("access-1", 3, "attic-1", 7)
		n.registerAt(t, w, w.at(195), "attic-1")
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "while nobody has read it", aboutPorts)
		n.reads(t, w, i, 210, "attic-1", "access-1", "core-1")
		n.reads(t, w, i, 230, "attic-1", "access-1", "core-1")
		w.want(t, "there's nothing to tell", aboutPorts)
		w.want(t, "it's confirmed", port, "uplink true")
	})
	for name, forge := range map[string]func(n *lan){
		"somebody announces it": func(n *lan) {
			n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["core-1"].mac(0)}
			n.connect("access-1", 3, "desk", 1)
		},
		"somebody sends with its address": func(n *lan) { n.plug(n.boxes["core-1"].mac(0), "access-1", 3, 30) },
	} {
		t.Run(name+", and it's on another port", func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			forge(n)
			n.reads(t, w, i, 200, "access-1")
			w.want(t, "until it's asked", aboutPorts)
			for minute := 205.0; minute <= 245; minute += 10 {
				n.reads(t, w, i, minute, "core-1", "access-1")
			}
			said(t, w, false)
		})
	}
	t.Run("somebody announces it, and it can't show neighbors", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["core-1"].says = nil
		n.reads(t, w, i, 100, "access-1", "core-1")
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["core-1"].mac(0)}
		n.connect("access-1", 3, "desk", 1)
		for minute := 200.0; minute <= 245; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		said(t, w, false)
	})
	t.Run("somebody announces one that can't be read", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["attic-1"].mac(0)}
		n.connect("access-1", 3, "desk", 1)
		for minute := 200.0; minute <= 250; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		w.want(t, "for an hour", aboutPorts)
		n.reads(t, w, i, 265, "access-1", "core-1")
		said(t, w, true)
		n.reads(t, w, i, 275, "access-1", "core-1", "attic-1")
		n.reads(t, w, i, 285, "access-1", "core-1", "attic-1")
		w.want(t, "only once", aboutPorts, "loud")
	})
	t.Run("a person says that it's an uplink", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		w.exec(t, `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', 'access-1', '0/3', 'uplink')`)
		n.reads(t, w, i, 100, "access-1", "core-1")
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["core-1"].mac(0)}
		n.connect("access-1", 3, "desk", 1)
		for minute := 200.0; minute <= 280; minute += 20 {
			n.reads(t, w, i, minute, "access-1", "core-1")
		}
		w.want(t, "that's their word", aboutPorts)
	})
	t.Run("a polled switch is displaced", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		w.exec(t, `UPDATE infrastructure_devices SET displaced_at = $1, poller_eye_id = NULL WHERE infrastructure_device_id = 'core-1'`, w.at(120))
		n.reads(t, w, i, 200, "access-1")
		n.reads(t, w, i, 210, "access-1")
		w.want(t, "the port still leads on", `SELECT role AS a, leads_on AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/8'`, "edge true")
		n.reads(t, w, i, 300, "access-1")
		n.reads(t, w, i, 320, "access-1")
		w.want(t, "displacing a switch isn't a new one", aboutPorts)
	})
	t.Run("a known VoIP phone only says bridge", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["phone"] = &box{name: "phone", number: 9, says: isSwitch}
		phoneMAC := n.boxes["phone"].mac(0)
		n.plug(phoneMAC, "core-1", 1, 30)
		n.reads(t, w, i, 70, "access-1", "core-1")
		isA(t, w, phoneMAC, "VoIP phone")
		delete(n.hosts, phoneMAC)
		n.connect("access-1", 5, "phone", 1)
		n.plug(pc2, "phone", 2, 30)
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "no switch event for a known phone", aboutPorts)
		w.want(t, "the host behind it is plugged in", `SELECT exact AS a FROM locations WHERE mac = '`+pc2+`'`, "true")
		// It's off over the weekend, and the switch is read all the time. After two days, nothing is left of where the phone was.
		cables := n.cables
		n.cables = n.cables[:1]
		n.boxes["access-1"].down = []int{5}
		n.reads(t, w, i, 210, "access-1", "core-1")
		n.reads(t, w, i, 3140, "access-1", "core-1")
		n.cables, n.boxes["access-1"].down = cables, nil
		w.exec(t, `DELETE FROM forwarding_runs WHERE mac = $1::text::macaddr`, phoneMAC)
		w.one(t, i, only(n.read(t, w, w.at(3150), "access-1"), interfaces, lldp)...)
		w.want(t, "a returning phone has time for the next forwarding table", aboutPorts)
	})
	t.Run("a desk phone says bridge and LLDP-MED class III", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["phone"] = &box{name: "phone", number: 9, says: isSwitch, medClass: 3}
		n.connect("access-1", 5, "phone", 1)
		n.plug(pc2, "phone", 2, 30)
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "no switch event for a class-III phone", aboutPorts)
		w.want(t, "the port doesn't lead on", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`, "false")
		w.want(t, "the computer behind it is on the port", `SELECT exact AS a FROM locations WHERE mac = '`+pc2+`'`, "true")
	})
	t.Run("a neighbor that goes by its port MAC is on the port itself", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch, portMAC: true}
		deskMAC := n.boxes["desk"].mac(0)
		n.connect("access-1", 5, "desk", 1)
		n.plug(deskMAC, "desk", 0, 30)
		n.plug(pc2, "desk", 2, 30)
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "the neighbor is plugged in, whoever is behind it isn't", `SELECT mac AS a, exact AS b FROM locations WHERE mac IN ('`+deskMAC+`', '`+pc2+`') ORDER BY 1`, pc2+" false", deskMAC+" true")
	})
	t.Run("somebody forges a switch behind the core that can't show neighbors", func(t *testing.T) {
		t.Parallel()
		w, n := newWorld(t), newLAN()
		n.add("access-1", 1)
		n.add("core-1", 2)
		n.add("attic-1", 3).says = nil
		n.connect("access-1", 8, "core-1", 7)
		n.connect("core-1", 6, "attic-1", 7)
		n.plug(pc, "access-1", 3, 30)
		n.plug(macNo(50), "attic-1", 4, 30)
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "access-1", "core-1", "attic-1")
		n.reads(t, w, i, 60, "access-1", "core-1", "attic-1")
		// In a tree where management traffic goes eye -> core-1 -> attic-1, access-1 may not have seen attic-1's MAC lately.
		w.exec(t, `DELETE FROM forwarding_runs WHERE infrastructure_device_id = 'access-1' AND mac = $1::macaddr`, n.boxes["attic-1"].mac(0))
		w.exec(t, `UPDATE infrastructure_state SET carries = '{}' WHERE infrastructure_device_id = 'access-1'`)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["attic-1"].mac(0)}
		n.connect("access-1", 3, "desk", 1)
		// Also send frames with attic-1's MAC on 0/3; attic-1 still only sees access-1 through core-1.
		n.plug(n.boxes["attic-1"].mac(0), "access-1", 3, 1)
		for minute := 200.0; minute <= 245; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "core-1", "attic-1")
		}
		said(t, w, false)
	})
	t.Run("somebody sends with the address of a switch behind the core, and only that one's own neighbor speaks against it", func(t *testing.T) {
		t.Parallel()
		w, n := newWorld(t), newLAN()
		n.add("access-1", 1)
		n.add("core-1", 2)
		n.add("attic-1", 3)
		n.connect("access-1", 8, "core-1", 7)
		n.connect("core-1", 6, "attic-1", 7)
		n.plug(pc, "access-1", 3, 30)
		n.plug(macNo(50), "attic-1", 4, 30)
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "access-1", "core-1", "attic-1")
		n.reads(t, w, i, 60, "access-1", "core-1", "attic-1")
		// Neither has seen it lately, and nobody reads the core for a while.
		w.exec(t, `DELETE FROM forwarding_runs WHERE infrastructure_device_id <> 'attic-1' AND mac = $1::macaddr`, n.boxes["attic-1"].mac(0))
		w.exec(t, `UPDATE infrastructure_state SET carries = '{}' WHERE infrastructure_device_id = 'access-1'`)
		n.plug(n.boxes["attic-1"].mac(0), "access-1", 3, 1)
		for minute := 200.0; minute <= 245; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "attic-1")
		}
		said(t, w, false)
	})
	t.Run("a switch seen on another port more than an hour ago isn't confirmed by forwarding table", func(t *testing.T) {
		t.Parallel()
		w, n := newWorld(t), newLAN()
		n.add("access-1", 1).says = nil
		n.add("core-1", 2)
		n.add("attic-1", 3).says = nil
		n.connect("access-1", 8, "core-1", 7)
		n.connect("access-1", 6, "attic-1", 7)
		n.plug(pc, "access-1", 3, 30)
		n.plug(macNo(50), "attic-1", 4, 30)
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "access-1", "core-1", "attic-1")
		n.reads(t, w, i, 60, "access-1", "core-1", "attic-1")
		// Remove the cable from 0/6, leave attic-1 still pointing at access-1, and let > 1h pass so Carries forgets 0/6.
		n.cables = n.cables[:1]
		n.reads(t, w, i, 120, "access-1")
		n.reads(t, w, i, 190, "access-1")
		// Now attic-1's MAC shows up on access-1 0/3 while attic-1's open run still leads to access-1: only 0/6's old run blocks confirmation.
		n.plug(n.boxes["attic-1"].mac(0), "access-1", 3, 1)
		n.plug(n.boxes["access-1"].mac(0), "attic-1", 7, 1)
		for minute := 200.0; minute <= 245; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "attic-1")
		}
		said(t, w, false)
	})
	t.Run("a switch announced without its MAC on the port isn't confirmed by forwarding table", func(t *testing.T) {
		t.Parallel()
		w, n := newWorld(t), newLAN()
		n.add("access-1", 1)
		n.add("core-1", 2)
		n.add("attic-1", 3).says = nil
		n.connect("access-1", 8, "core-1", 7)
		n.plug(pc, "access-1", 3, 30)
		n.plug(macNo(50), "attic-1", 4, 30)
		n.plug(n.boxes["access-1"].mac(0), "attic-1", 7, 1)
		i := w.ingest(t, Config{Now: n.time})
		n.reads(t, w, i, 0, "access-1", "core-1", "attic-1")
		n.reads(t, w, i, 60, "access-1", "core-1", "attic-1")
		// attic-1 leads to access-1 directly, while access-1 has no forwarding run for attic-1 at all.
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["attic-1"].mac(0)}
		n.connect("access-1", 3, "desk", 1)
		for minute := 200.0; minute <= 245; minute += 10 {
			n.reads(t, w, i, minute, "access-1", "attic-1")
		}
		said(t, w, false)
	})
	t.Run("alternating switch announcements without loss of link alert once", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
		n.connect("access-1", 3, "desk", 1)
		for step := range 10 {
			if step%2 == 0 {
				n.boxes["desk"].says = isSwitch
			} else {
				n.boxes["desk"].says = saysNothing
			}
			n.reads(t, w, i, 200+float64(step*5), "access-1", "core-1")
		}
		w.want(t, "exactly one alert", aboutPorts, "loud")
	})
	t.Run("somebody in front of a switch that's read says now and then that they're one too", func(t *testing.T) {
		t.Parallel()
		w, n, i := attic(t, isSwitch)
		n.boxes["attic-1"].quiet = false
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing}
		n.connect("access-1", 3, "desk", 1)
		n.connect("desk", 2, "attic-1", 7)
		for step := range 12 {
			if n.boxes["desk"].says = saysNothing; step > 5 && step%2 == 0 {
				n.boxes["desk"].says = isSwitch
			}
			n.reads(t, w, i, 200+float64(step*10), "access-1", "core-1", "attic-1")
		}
		wantPorts(t, w, "access-1 0/3", "attic-1 0/7")
	})
	t.Run("alternating a forged polled switch with nothing still alerts", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: saysNothing, answers: n.boxes["core-1"].mac(0)}
		n.connect("access-1", 3, "desk", 1)
		for step := range 8 {
			if step%2 == 0 {
				n.boxes["desk"].answers = n.boxes["core-1"].mac(0)
			} else {
				n.boxes["desk"].answers = ""
			}
			n.reads(t, w, i, 200+float64(step*5), "access-1", "core-1")
		}
		said(t, w, false)
	})
}

// A switch can have a table for each VLAN, and each comes by itself.
func TestIntegrationACrowdInSeveralVLANs(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	b := n.add("access-1", 1)
	b.cisco = true
	n.add("core-1", 2)
	n.connect("access-1", 8, "core-1", 7)
	n.plug(pc, "access-1", 3, 30)
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "core-1")
	n.reads(t, w, i, 60, "access-1", "core-1")
	for h := range 10 {
		n.plug(macNo(h), "access-1", 5, 30+10*(h%2)) // five in each
	}
	const port = `SELECT crowd AS a, leads_on AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`
	n.reads(t, w, i, 200, "access-1", "core-1")
	w.want(t, "after one round", port, "maybe false")
	n.reads(t, w, i, 210, "access-1", "core-1")
	w.want(t, "after another", port, "yes true")
	w.want(t, "the news about the port", aboutPorts, "loud")
	// Tables of VLANs that nobody on the port is in are read later in the round, and have nothing to do with it.
	n.plug(macNo(20), "access-1", 6, 1)
	for h := range 9 {
		n.plug(macNo(30+h), "access-1", 7, 40)
	}
	for _, minute := range []float64{220, 230} {
		for _, env := range n.read(t, w, w.at(minute), "access-1") {
			at := 0
			if env.GetSnapshot().GetHeader().GetTarget().GetDevice().GetContext().GetVlanId() == 1 {
				at = 90 // seconds after the others
			}
			head := env.GetSnapshot().GetHeader()
			head.StartedAt.Seconds, head.CompletedAt.Seconds = head.GetStartedAt().GetSeconds()+int64(at), head.GetCompletedAt().GetSeconds()+int64(at)
			env.CreatedAt.Seconds += int64(at)
			w.one(t, i, env)
		}
	}
	w.want(t, "another port, with a VLAN that's read much later", `SELECT crowd AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/7'`, "yes")
	// Out-of-order per-VLAN tables with five hosts in each VLAN still count together within the sweep margin.
	for h := range 10 {
		n.plug(macNo(50+h), "access-1", 4, 30+10*(h%2))
	}
	round1 := only(n.read(t, w, w.at(240), "access-1"), fdb)
	round2 := only(n.read(t, w, w.at(245), "access-1"), fdb)
	for h := range 10 {
		n.hosts[macNo(50+h)].quiet = true
	}
	round3 := only(n.read(t, w, w.at(250), "access-1"), fdb)
	// Deliver round3 first so round1 and round2 arrive closed, and offset VLAN 40 by 10 seconds inside each round.
	w.one(t, i, round3...)
	for _, batch := range [][]*envelopev1.Envelope{round1, round2} {
		for _, env := range batch {
			if env.GetSnapshot().GetHeader().GetTarget().GetDevice().GetContext().GetVlanId() == 40 {
				h := env.GetSnapshot().GetHeader()
				h.StartedAt.Seconds += 10
				h.CompletedAt.Seconds += 10
				env.CreatedAt.Seconds += 10
			}
			w.one(t, i, env)
		}
	}
	w.want(t, "out-of-order per-VLAN tables still see the crowd", `SELECT crowd AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/4'`, "yes")
}

// Who the neighbors are can come before or after the forwarding table. Both together are the first look, and what's there after
// that is news, whichever table is late.
func TestIntegrationTheFirstLook(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]envelopev1.Method{"the neighbors come last": lldp, "the forwarding table comes last": fdb} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			n.add("access-1", 1)
			n.plug(pc, "access-1", 3, 30)
			i := w.ingest(t, Config{Now: n.time})
			n.register(t, w, "access-1")
			first := n.read(t, w, w.at(0), "access-1")
			last := only(first, late)
			w.one(t, i, slices.DeleteFunc(first, func(e *envelopev1.Envelope) bool { return slices.Contains(last, e) })...)
			w.one(t, i, last...)
			w.want(t, "it's been looked at", `SELECT DISTINCT leads_on AS a FROM infrastructure_interfaces WHERE physical`, "false")
			for h := range 9 {
				n.plug(macNo(h), "access-1", 5, 30)
			}
			n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
			n.connect("access-1", 3, "desk", 1)
			w.one(t, i, only(n.read(t, w, w.at(20), "access-1"), lldp)...)
			w.want(t, "a switch, before the next forwarding table", aboutPorts, "loud")
			w.one(t, i, only(n.read(t, w, w.at(21), "access-1"), fdb)...)
			w.want(t, "one reading with many isn't enough", `SELECT crowd AS a FROM infrastructure_interfaces WHERE name = '0/5'`, "maybe")
		})
	}
}

// Where hosts are plugged in however many there are, eight at once are told of like one.
func TestIntegrationEightTogether(t *testing.T) {
	t.Parallel()
	const count = `SELECT count(*) AS a FROM events WHERE type = 'device.new_on_port' AND NOT baseline`
	for name, c := range map[string]struct {
		says     []byte
		override bool
		late     bool // it's only known afterwards what's there
	}{
		"a person says that hosts are plugged in": {override: true},
		"behind a phone":                                   {says: isPhone},
		"behind an access point":                           {says: isAP},
		"behind a phone that's heard after them":           {says: isPhone, late: true},
		"a person says so after the first reading of them": {override: true, late: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			at := "access-1"
			says := func() {
				if c.override {
					w.exec(t, `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', 'access-1', '0/5', 'edge')`)
				}
			}
			port := 5
			if c.says != nil {
				n.boxes["other"] = &box{name: "other", number: 9, says: c.says}
				n.connect("access-1", 5, "other", 1)
				at, port = "other", 2
			}
			if !c.late {
				says()
				n.reads(t, w, i, 100, "access-1", "core-1")
			}
			for h := range 9 {
				n.plug(macNo(h), at, port, 30)
			}
			if c.late {
				w.one(t, i, only(n.read(t, w, w.at(200), "access-1", "core-1"), fdb)...)
				w.want(t, "while it's open", count, "0")
				says()
				// Only the neighbors arrive. The next look at another switch mustn't decide these same stays again.
				w.one(t, i, only(n.read(t, w, w.at(202), "access-1"), lldp)...)
				if err := i.reviewSwitches(t.Context(), "acme", w.at(203)); err != nil { // the same neighbors as before settle nothing
					t.Fatal(err)
				}
				w.want(t, "nothing left open", `SELECT crowd AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`, "")
				w.want(t, "before another forwarding table", count, "9")
			}
			n.reads(t, w, i, 205, "access-1", "core-1")
			w.want(t, "the news of them", count, "9")
			n.reads(t, w, i, 215, "access-1", "core-1")
			n.reads(t, w, i, 225, "access-1", "core-1")
			w.want(t, "the news of them later", count, "9")
			w.want(t, "the news about the port", aboutPorts)
		})
	}
	t.Run("an access point alone with thirty clients", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["ap"] = &box{name: "ap", number: 9, says: isAP}
		n.connect("access-1", 5, "ap", 1)
		n.reads(t, w, i, 100, "access-1", "core-1")
		for h := range 30 {
			n.plug(macNo(h), "ap", 2, 30)
		}
		n.reads(t, w, i, 200, "access-1", "core-1")
		n.reads(t, w, i, 210, "access-1", "core-1")
		w.want(t, "all thirty are announced", count, "30")
		w.want(t, "the port stays ordinary", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`, "false")
		w.want(t, "no switch alert", aboutPorts)
	})
	t.Run("two phones behind an unmanaged switch don't make a port firm", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 5, 30)
		}
		// Two distinct desk phones heard through an unmanaged switch on port 0/5.
		w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current)
			VALUES ('acme', 'access-1', '0/5', 'lldp', 'phone-1', '1', '00:00:5e:00:53:71', 'phone-1', '{bridge,telephone}', '{192.0.2.71}', $1, $1, true),
			       ('acme', 'access-1', '0/5', 'lldp', 'phone-2', '1', '00:00:5e:00:53:72', 'phone-2', '{bridge,telephone}', '{192.0.2.72}', $1, $1, true)`, w.at(190))
		n.reads(t, w, i, 200, "access-1", "core-1")
		// Keep both phone neighbors current (raw LLDP poll from lan doesn't know about injected rows).
		w.exec(t, `UPDATE infrastructure_neighbors SET last_seen = $1, current = true WHERE infrastructure_device_id = 'access-1' AND port = '0/5'`, w.at(200))
		w.one(t, i, only(n.read(t, w, w.at(210), "access-1", "core-1"), fdb)...)
		w.want(t, "the port leads on by crowd", `SELECT leads_on AS a, by_crowd AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`, "true true")
		w.want(t, "switch alert fires", aboutPorts, "loud")
	})
	t.Run("one phone speaking both LLDP and CDP counts once", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 5, 30)
		}
		w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current)
			VALUES ('acme', 'access-1', '0/5', 'lldp', 'phone-1', '1', '00:00:5e:00:53:73', 'phone-1', '{bridge,telephone}', '{192.0.2.73}', $1, $1, true),
			       ('acme', 'access-1', '0/5', 'cdp',  'phone-1', '1', NULL,                'phone-1', '{bridge}',           '{192.0.2.73}', $1, $1, true)`, w.at(190))
		w.one(t, i, only(n.read(t, w, w.at(200), "access-1", "core-1"), fdb)...)
		w.one(t, i, only(n.read(t, w, w.at(210), "access-1", "core-1"), fdb)...)
		w.want(t, "the port stays firm", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`, "false")
		w.want(t, "no switch alert", aboutPorts)
	})
	t.Run("a phone with a computer behind it that also announces itself", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.plug(pc2, "access-1", 5, 30)
		w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current)
			VALUES ('acme', 'access-1', '0/5', 'lldp', 'phone-1', '1', '00:00:5e:00:53:74', 'phone-1', '{bridge,telephone}', '{192.0.2.74}', $1, $1, true),
			       ('acme', 'access-1', '0/5', 'lldp', 'pc-1',    '1', $2::macaddr,         'pc-1',    '{station_only}',     '{192.0.2.75}', $1, $1, true)`, w.at(190), pc2)
		w.one(t, i, only(n.read(t, w, w.at(200), "access-1", "core-1"), fdb)...)
		w.want(t, "the port stays ordinary", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/5'`, "false")
		w.want(t, "the computer is plugged in", `SELECT exact AS a FROM locations WHERE mac = '`+pc2+`'`, "true")
	})
}

// If a phone takes the place of a switch, that says nothing about who was behind the switch. If that turns out to have been an
// access point, it does.
func TestIntegrationAPhoneInsteadOfASwitch(t *testing.T) {
	t.Parallel()
	const exact = `SELECT count(*) FILTER (WHERE exact) AS a, count(*) FILTER (WHERE NOT exact) AS b FROM locations WHERE infrastructure_device_id = 'access-1' AND port = '0/3' AND mac::text LIKE '00:00:5e:10:%'`
	start := func(t *testing.T) (*world, *lan, *Ingest) {
		w, n, i := onADesk(t)
		delete(n.hosts, pc)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
		n.connect("access-1", 3, "desk", 1)
		n.reads(t, w, i, 190, "access-1", "core-1")
		for h := range 5 {
			n.plug(macNo(h), "desk", 2+h, 30)
		}
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "the laptops are behind it", exact, "0 5")
		return w, n, i
	}
	t.Run("another device", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.cables = n.cables[:1]
		n.boxes["phone"] = &box{name: "phone", number: 10, says: isPhone}
		n.connect("access-1", 3, "phone", 1)
		for h := range 5 {
			n.hosts[macNo(h)].quiet = true
		}
		n.reads(t, w, i, 210, "access-1", "core-1")
		n.reads(t, w, i, 220, "access-1", "core-1")
		w.want(t, "the port", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "false")
		w.want(t, "they still were behind the switch", exact, "0 5")
		n.plug(macNo(1), "core-1", 4, 30)
		n.reads(t, w, i, 230, "access-1", "core-1")
		w.want(t, "one of them turns up elsewhere", newsOf(macNo(1)), "device.new_on_port loud")
	})
	t.Run("the same one", func(t *testing.T) {
		t.Parallel()
		w, n, i := start(t)
		n.boxes["desk"].says = isAP
		n.reads(t, w, i, 210, "access-1", "core-1")
		w.want(t, "they were on it all along", exact, "5 0")
		w.want(t, "that's nothing to be told of", newsOf(macNo(1)))
		n.plug(macNo(1), "core-1", 4, 30)
		n.reads(t, w, i, 230, "access-1", "core-1")
		w.want(t, "one of them moves", newsOf(macNo(1)), "device.moved loud", "device.new_on_port loud")
	})
	t.Run("a silent switch replaced before the next forwarding table", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		delete(n.hosts, pc)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 3, 30)
		}
		n.reads(t, w, i, 190, "access-1", "core-1")
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "crowd is behind it", exact, "0 9")
		// Link goes down as the silent switch is unplugged, then comes back up with a desk phone; neighbors arrive before FDB.
		n.boxes["access-1"].down = []int{3}
		w.one(t, i, only(n.read(t, w, w.at(205), "access-1"), interfaces)...)
		n.boxes["access-1"].down = nil
		n.boxes["phone"] = &box{name: "phone", number: 10, says: isPhone}
		n.connect("access-1", 3, "phone", 1)
		w.one(t, i, only(n.read(t, w, w.at(210), "access-1"), interfaces, lldp)...)
		w.want(t, "old hosts still behind the silent switch", exact, "0 9")
	})
	t.Run("the phone is heard before the link is known", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		delete(n.hosts, pc)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 3, 30)
		}
		n.reads(t, w, i, 190, "access-1", "core-1")
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "crowd is behind it", exact, "0 9")
		n.boxes["phone"] = &box{name: "phone", number: 10, says: isPhone}
		n.connect("access-1", 3, "phone", 1)
		w.one(t, i, only(n.read(t, w, w.at(210), "access-1"), lldp)...)
		w.want(t, "the port", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "false")
		w.want(t, "nobody can say that they were on it", exact, "0 9")
	})
	for name, seen := range map[string]bool{"a phone that was on the port before": true, "a phone from before comes back between two readings": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			delete(n.hosts, pc)
			n.boxes["phone"] = &box{name: "phone", number: 10, says: isPhone}
			n.connect("access-1", 3, "phone", 1)
			n.reads(t, w, i, 100, "access-1", "core-1") // phone recorded with old first_seen
			// Replaced by a switch that announces itself, with five laptops behind it.
			n.cables = n.cables[:1]
			n.boxes["access-1"].down = []int{3}
			w.one(t, i, only(n.read(t, w, w.at(120), "access-1"), interfaces)...)
			n.boxes["access-1"].down = nil
			n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
			n.connect("access-1", 3, "desk", 1)
			for h := range 5 {
				n.plug(macNo(h), "desk", 2+h, 30)
			}
			n.reads(t, w, i, 190, "access-1", "core-1")
			n.reads(t, w, i, 200, "access-1", "core-1")
			w.want(t, "laptops are behind the switch", exact, "0 5")
			// Switch unplugged and the same phone plugged back in; neighbors arrive before FDB.
			n.cables = n.cables[:1]
			if seen { // the port without a link
				n.boxes["access-1"].down = []int{3}
				w.one(t, i, only(n.read(t, w, w.at(205), "access-1"), interfaces)...)
				n.boxes["access-1"].down = nil
			}
			n.connect("access-1", 3, "phone", 1)
			returned := n.read(t, w, w.at(210), "access-1")
			w.one(t, i, only(returned, lldp)...)
			w.want(t, "the new announcement cannot change the previous stay", exact, "0 5")
			w.one(t, i, only(returned, interfaces)...)
			w.want(t, "laptops stay behind the switch despite old phone first_seen", exact, "0 5")
		})
	}
}

// If the switch in between stops announcing itself, whoever was behind it is still that, also if they're missing for a moment.
// If they were away for long, they've been plugged in.
func TestIntegrationASwitchThatFallsSilent(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	n.add("access-1", 1)
	n.add("core-1", 2)
	n.connect("access-1", 8, "core-1", 7)
	n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
	n.connect("access-1", 3, "desk", 1)
	n.plug(pc, "desk", 2, 30) // since the first look
	n.plug(pc2, "desk", 3, 30)
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "core-1")
	// pc sleeps for more than an hour while the switch is still announcing, then wakes up before the switch falls silent.
	n.hosts[pc].quiet = true
	n.reads(t, w, i, 20, "access-1", "core-1")
	n.reads(t, w, i, 90, "access-1", "core-1")
	n.hosts[pc].quiet = false
	n.reads(t, w, i, 100, "access-1", "core-1")
	n.boxes["desk"].says = nil
	minute := 110.0
	for ; minute <= 200; minute += 10 {
		n.reads(t, w, i, minute, "access-1", "core-1")
	}
	w.want(t, "the port", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "false")
	n.hosts[pc].quiet, n.hosts[pc2].quiet = true, true
	n.reads(t, w, i, 210, "access-1", "core-1")
	n.hosts[pc].quiet = false
	n.reads(t, w, i, 220, "access-1", "core-1")
	w.want(t, "one that slept before and was missing once", newsOf(pc))
	for minute = 230; minute <= 340; minute += 10 {
		n.reads(t, w, i, minute, "access-1", "core-1")
	}
	n.hosts[pc2].quiet = false
	n.reads(t, w, i, 350, "access-1", "core-1")
	n.reads(t, w, i, 360, "access-1", "core-1")
	w.want(t, "one that was away for two hours", newsOf(pc2), "device.new_on_port loud")
	if ev := w.lastEvent(t, "device.new_on_port"); ev.GetOccurredAt().AsTime().Before(w.at(340)) {
		t.Errorf("that was at %v", ev.GetOccurredAt().AsTime())
	}
	w.want(t, "since when it's there", `SELECT exact AS a, since > $$`+w.at(340).Format(time.RFC3339)+`$$ AS b FROM locations WHERE mac = '`+pc2+`'`, "true true")
	w.want(t, "and where it was before", `SELECT exact AS a, since < $$`+w.at(20).Format(time.RFC3339)+`$$ AS b FROM location_history WHERE mac = '`+pc2+`'`, "false true")
}

// Where somebody was is still known once a switch is out of service, or a device is hidden.
func TestIntegrationExactAfterTheEnd(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), row()
	n.plug(pc, "access-1", 1, 30)
	n.plug(pc2, "attic-1", 3, 30) // behind core-1's port 8
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "core-1")
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = $1`, w.at(1.5))
	if err := i.reviewSwitches(t.Context(), "acme", w.at(5)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the history", `SELECT mac AS a, exact AS b FROM location_history WHERE mac IN ('`+pc+`', '`+pc2+`') AND end_reason = 'removed'`, pc+" true", pc2+" false")
	// Later, the one that was only behind core-1's port is plugged in there itself.
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east'`)
	n.cables = n.cables[:1]
	delete(n.hosts, pc2)
	for minute := 200.0; minute <= 280; minute += 20 { // until the switch in between is forgotten
		n.reads(t, w, i, minute, "access-1", "core-1")
	}
	n.plug(pc2, "core-1", 8, 30)
	n.reads(t, w, i, 300, "access-1", "core-1")
	w.want(t, "that's the first time", newsOf(pc2), "device.new_on_port loud")
}

// Eight devices that are there in one reading have been there, and if a switch only loses its power for a moment, nobody was.
func TestIntegrationForAMoment(t *testing.T) {
	t.Parallel()
	const count = `SELECT CASE WHEN baseline THEN 'quiet' ELSE 'loud' END AS a, count(*) AS b FROM events WHERE type = 'device.new_on_port' AND device_id IN (SELECT device_id FROM device_macs WHERE mac::text LIKE '00:00:5e:10:%') GROUP BY 1 ORDER BY 1`
	t.Run("eight for one reading", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 5, 30)
		}
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "while it's open", count)
		for h := range 9 {
			n.hosts[macNo(h)].quiet = true
		}
		n.plug(macNo(4), "access-1", 6, 30) // one has only gone to the next port
		n.reads(t, w, i, 210, "access-1", "core-1")
		w.want(t, "all of them, and one on another port", count, "loud 10")
		w.want(t, "the one that moved", newsOf(macNo(4)), "device.moved loud", "device.new_on_port loud", "device.new_on_port loud")
		n.reads(t, w, i, 220, "access-1", "core-1")
		w.want(t, "after that", count, "loud 10")
		w.want(t, "the news about the port", aboutPorts)
	})
	t.Run("eight for one reading, and one is found on another switch first", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		for h := range 9 {
			n.plug(macNo(h), "access-1", 5, 30)
		}
		n.reads(t, w, i, 200, "access-1", "core-1")
		n.plug(macNo(4), "core-1", 4, 30)
		n.reads(t, w, i, 205, "core-1")
		w.want(t, "while it's open where it was", newsOf(macNo(4)), "device.new_on_port loud")
		w.want(t, "and by the history", `SELECT port AS a, exact AS b FROM location_history WHERE mac = '`+macNo(4)+`'`, "0/5 false")
		for h := range 3 {
			n.hosts[macNo(h)].quiet = true
		}
		n.reads(t, w, i, 210, "access-1", "core-1")
		w.want(t, "once it's clear", newsOf(macNo(4)), "device.moved loud", "device.new_on_port loud", "device.new_on_port loud")
		n.reads(t, w, i, 220, "access-1", "core-1")
		w.want(t, "that's told once", newsOf(macNo(4)), "device.moved loud", "device.new_on_port loud", "device.new_on_port loud")
	})
	t.Run("nobody could read it for over an hour", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
		n.connect("access-1", 3, "desk", 1)
		n.plug(macNo(0), "desk", 2, 30)
		n.reads(t, w, i, 200, "access-1", "core-1")
		w.want(t, "a switch on a desk", aboutPorts, "loud")
		n.boxes["desk"].says = nil // it hasn't announced itself again yet
		n.plug(macNo(1), "desk", 3, 30)
		n.reads(t, w, i, 280, "access-1", "core-1")
		w.want(t, "in the first look after that", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "true")
		n.boxes["desk"].says = isSwitch
		n.reads(t, w, i, 295, "access-1", "core-1")
		w.want(t, "nobody has been plugged in", count)
		w.want(t, "and it's the same switch", aboutPorts, "loud")
		n.boxes["desk"].says = nil
		n.reads(t, w, i, 370, "access-1", "core-1")
		n.reads(t, w, i, 385, "access-1", "core-1")
		w.want(t, "once it stays away", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "false")
	})
	t.Run("no power for a moment", func(t *testing.T) {
		t.Parallel()
		w, n, i := onADesk(t)
		for h := range 10 {
			n.plug(macNo(h), "access-1", 5, 30)
		}
		n.reads(t, w, i, 200, "access-1", "core-1")
		n.reads(t, w, i, 210, "access-1", "core-1")
		w.want(t, "something with many devices", aboutPorts, "loud")
		n.boxes["access-1"].down = []int{5}
		w.one(t, i, only(n.read(t, w, w.at(212), "access-1"), interfaces)...)
		n.boxes["access-1"].down = nil
		for h := range 5 {
			n.hosts[macNo(h)].quiet = true
		}
		n.reads(t, w, i, 215, "access-1", "core-1")
		n.reads(t, w, i, 220, "access-1", "core-1")
		for h := range 5 {
			n.hosts[macNo(h)].quiet = false
		}
		n.reads(t, w, i, 230, "access-1", "core-1")
		w.want(t, "nobody has been plugged in", count)
		w.want(t, "and it's the same thing", aboutPorts, "loud")
	})
}

// A host can be in two VLANs of a port. What's known of it in one doesn't undo the other.
func TestIntegrationExactInTwoVLANs(t *testing.T) {
	t.Parallel()
	w, n, i := onADesk(t)
	for h := range 9 {
		n.plug(macNo(h), "access-1", 5, 30)
	}
	n.reads(t, w, i, 200, "access-1", "core-1")
	n.reads(t, w, i, 210, "access-1", "core-1") // it's a crowd
	n.plug(pc2, "access-1", 5, 30)
	n.hosts[pc2].also = 40
	n.reads(t, w, i, 220, "access-1", "core-1")
	for h := range 9 {
		n.hosts[macNo(h)].quiet = true
	}
	n.hosts[pc2].vlan, n.hosts[pc2].also = 40, 0 // gone from one, and still in the other
	n.boxes["access-1"].down = []int{5}
	w.one(t, i, only(n.read(t, w, w.at(225), "access-1"), interfaces)...)
	n.boxes["access-1"].down = nil
	n.reads(t, w, i, 230, "access-1", "core-1")
	n.reads(t, w, i, 290, "access-1", "core-1")
	const exact = `SELECT vlan AS a, exact AS b FROM locations WHERE mac = '` + pc2 + `' ORDER BY 1`
	const history = `SELECT vlan AS a, exact AS b FROM location_history WHERE mac = '` + pc2 + `' AND vlan = 30`
	w.want(t, "once the crowd is over", exact, "40 true")
	w.want(t, "the old VLAN stayed behind in history", history, "30 false")
	// Even if a non-exact row in another VLAN is still in locations alongside VLAN 40, a review keeps VLAN 40 exact.
	w.exec(t, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, exact)
		SELECT org_id, mac, 30, infrastructure_device_id, switch_device_id, port, $2, $3, false, false FROM locations WHERE org_id = 'acme' AND mac = $1::text::macaddr AND vlan = 40`, pc2, w.at(220), w.at(285))
	if err := i.reviewSwitches(t.Context(), "acme", w.at(292)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "after a review", exact, "30 false", "40 true")
	n.reads(t, w, i, 300, "access-1", "core-1")
	w.want(t, "that's told once", newsOf(pc2), "device.new_on_port loud")
}

// Events that say where somebody is plugged in say it if that's only somewhere behind the port.
func TestIntegrationWhoSaysSoIsSomewhereBehind(t *testing.T) {
	t.Parallel()
	for name, behind := range map[string]bool{"on the port": false, "behind it": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			n.add("access-1", 1)
			n.add("core-1", 2)
			n.connect("access-1", 8, "core-1", 7)
			n.plug(pc, "access-1", 3, 30)
			if behind {
				n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
				n.connect("access-1", 3, "desk", 1)
				n.plug(pc, "desk", 2, 30)
			}
			for _, h := range n.hosts {
				h.vlan = 1 // where the switches have their addresses
			}
			i := w.ingest(t, Config{Now: n.time})
			n.registerAt(t, w, w.at(-5000), "access-1", "core-1")
			w.deliver(t, i, w.sweep(w.at(0), pc+" "+pcAt, n.boxes["core-1"].mac(0)+" 192.0.2.2"))
			w.one(t, i, n.read(t, w, w.at(5), "access-1", "core-1")...)
			env := w.arp(w.at(60), vrrp10, "192.0.2.100")
			env.GetPassive().Source.Mac = hw(pc)
			w.deliver(t, i, env)
			if at := w.lastEvent(t, "gateway.new").GetGatewayNew().GetPluggedIn(); at.GetPort() != "0/3" || at.GetSomewhereBehind() != behind {
				t.Errorf("whoever announces the gateway is at %v", at)
			}
			n.reads(t, w, i, 200, "access-1", "core-1")
			n.boxes["core-1"].claims = [][2]string{{pc, pcAt}}
			n.reads(t, w, i, 400, "access-1", "core-1")
			n.reads(t, w, i, 415, "access-1", "core-1")
			if at := w.lastEvent(t, "switch.claims_host").GetSwitchClaimsHost().GetPluggedIn(); at.GetPort() != "0/3" || at.GetSomewhereBehind() != behind {
				t.Errorf("whose address a switch says is its own is at %v", at)
			}
		})
	}
}

// A host that moved to a newly added switch and went quiet before its neighbors were read is still told of once they arrive.
func TestIntegrationQuietBeforeLateNeighbors(t *testing.T) {
	t.Parallel()
	const news = `SELECT type AS a, baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '` + pc + `' AND type = 'device.moved'`
	w, n := newWorld(t), row()
	n.plug(pc, "access-1", 1, 30)
	i := w.ingest(t, Config{})
	n.reads(t, w, i, 0, "access-1", "core-1")
	n.reads(t, w, i, 15, "access-1", "core-1")
	n.plug(pc, "attic-1", 3, 30)
	n.reads(t, w, i, 30, "access-1", "core-1")
	n.registerAt(t, w, w.at(39), "attic-1")
	cycle := n.read(t, w, w.at(40), "attic-1")
	neighbors := only(cycle, lldp)
	w.one(t, i, slices.DeleteFunc(cycle, func(e *envelopev1.Envelope) bool { return slices.Contains(neighbors, e) })...)
	n.hosts[pc].quiet = true
	w.one(t, i, only(n.read(t, w, w.at(50), "attic-1"), fdb)...)
	w.want(t, "before the neighbors arrive", news)
	w.one(t, i, only(n.read(t, w, w.at(55), "attic-1"), lldp)...)
	w.want(t, "once the neighbors arrive", news, "device.moved false")
}

// How long the wiring takes on a big flat network, under the organization's lock: 200 switches, each with 5,000 addresses on its
// uplink and a table every five minutes for two days. Run it by itself: PANOPTES_MEASURE=1.
func TestIntegrationManyOnEveryUplink(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("it takes a while, and only measures")
	}
	w := newWorld(t)
	n := newLAN()
	for _, sql := range []string{
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) SELECT 'acme', 'sw-'||n, 'sw-'||n, '198.51.100.0'::inet + n, 'hq', 'lan', 'east' FROM generate_series(0, 200) n`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, neighbors_at, forwarding_at, interfaces_at, baseline_until) SELECT 'acme', 'sw-'||n, 'sw-'||n, now(), now(), now(), now(), now() - interval '3 days' FROM generate_series(0, 200) n`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac, role, leads_on)
			SELECT 'acme', 'sw-'||n, '0/'||p, p, 6, true, ('02:00:5e:'||lpad(to_hex(n), 2, '0')||':00:'||lpad(to_hex(p), 2, '0'))::macaddr, 'edge', false FROM generate_series(0, 200) n, generate_series(1, 48) p`,
		`INSERT INTO forwarding_polls (org_id, infrastructure_device_id, context, polled_at, received_at) SELECT 'acme', 'sw-'||n, '', now() - m * interval '5 minutes', now() - m * interval '5 minutes' FROM generate_series(0, 200) n, generate_series(0, 575) m`,
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) SELECT 'acme', 'sw-'||n, ('00:00:5e:10:'||lpad(to_hex(h / 256), 2, '0')||':'||lpad(to_hex(h % 256), 2, '0'))::macaddr, 30, '0/48', now() - (h % 570) * interval '5 minutes'
			FROM generate_series(1, 200) n, generate_series(0, 4999) h`,
		// The core's own address on each uplink, which makes it one.
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) SELECT 'acme', 'sw-'||n, '02:00:5e:00:00:01', 1, '0/48', now() - interval '2 days' FROM generate_series(1, 200) n`,
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) SELECT 'acme', 'sw-0', '00:00:5e:10:00:01', 30, '0/1', now() - interval '2 days'`,
		`ANALYZE`,
	} {
		w.exec(t, sql)
	}
	i := w.ingest(t, Config{Now: n.time})
	measure := func(what string, names ...string) {
		var each []time.Duration
		for _, name := range names {
			if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				network, err := loadNetwork(ctx, tx, "acme")
				if err != nil {
					return err
				}
				s := newSwitches(tx, "acme", network, i.engine, newEvidence("acme", time.Now(), network, &i.cfg, nil))
				s.forwarded[name], s.forwardedAt[name] = true, time.Now()
				began := time.Now()
				err = s.rewire(ctx)
				each = append(each, time.Since(began))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(each)
		var all time.Duration
		for _, d := range each {
			all += d
		}
		t.Logf("%s: %v on average, %v at most, %d tables", what, all/time.Duration(len(each)), each[len(each)-1], len(each))
	}
	var names []string
	for n := 1; n <= 200; n++ {
		names = append(names, fmt.Sprintf("sw-%d", n))
	}
	measure("the first count, before it's known that they're uplinks", names...)
	measure("the second, which stores a crowd for the last ones", names...)
	measure("every one after that", names...)
	w.want(t, "all of them", `SELECT role AS a, crowd AS b, count(*) AS c FROM infrastructure_interfaces WHERE name = '0/48' AND infrastructure_device_id <> 'sw-0' GROUP BY 1, 2`, "uplink yes 200")
}

// How long wiring takes on 200 switches that each keep a separate forwarding table for 25 VLANs (5,000 tables per 5-minute
// cycle). Each complete snapshot has its own transaction, even when the stream delivers many at once.
// Run by itself: PANOPTES_MEASURE=1.
func TestIntegrationManyVLANsOnManySwitches(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("it takes a while, and only measures")
	}
	w := newWorld(t)
	n := newLAN()
	for _, sql := range []string{
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			SELECT 'acme', 'sw-'||n, 'sw-'||n, '198.51.100.0'::inet + n, 'hq', 'lan', 'east' FROM generate_series(0, 200) n`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, neighbors_at, forwarding_at, interfaces_at, baseline_until)
			SELECT 'acme', 'sw-'||n, 'sw-'||n, now(), now(), now(), now(), now() - interval '3 days' FROM generate_series(0, 200) n`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac, role)
			SELECT 'acme', 'sw-'||n, '0/'||p, p, 6, true, ('02:00:5e:'||lpad(to_hex(n), 2, '0')||':00:'||lpad(to_hex(p), 2, '0'))::macaddr, CASE WHEN n > 0 AND p = 48 THEN 'uplink' ELSE 'edge' END
			FROM generate_series(0, 200) n, generate_series(1, 48) p`,
		`INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_by, link_basis, first_read)
			SELECT 'acme', infrastructure_device_id, name, 'up', 'up', now() - interval '3 days', 'first', now() - interval '3 days' FROM infrastructure_interfaces`,
		// The uplink has a crowd, and so do two ports with a switch that nobody reads.
		`UPDATE infrastructure_interfaces SET leads_on = false`,
		`UPDATE infrastructure_interfaces SET crowd = 'yes', crowd_at = now() - interval '2 days', leads_on = true, by_crowd = true, leads_told = true, leads_unread = role = 'edge', leads_seen_at = now() - interval '2 days'
			WHERE infrastructure_device_id <> 'sw-0' AND name IN ('0/20', '0/21', '0/48')`,
		// 25 VLAN contexts per switch, 2 days of 5-minute polls (200 * 25 * 576 = 2.88M rows).
		`INSERT INTO forwarding_polls (org_id, infrastructure_device_id, context, polled_at, received_at)
			SELECT 'acme', 'sw-'||n, 'vlan '||v, now() - m * interval '5 minutes' + v * interval '3 seconds', now() - m * interval '5 minutes' + v * interval '3 seconds'
			FROM generate_series(1, 200) n, generate_series(1, 25) v, generate_series(0, 575) m`,
		`INSERT INTO forwarding_polls (org_id, infrastructure_device_id, context, polled_at, received_at)
			VALUES ('acme', 'sw-0', 'vlan 1', now(), now())`,
		// 5,000 MACs on each uplink across 25 VLANs (200 per VLAN) plus 10 edge hosts per switch, and 40 on each of two crowded ports.
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at)
			SELECT 'acme', 'sw-'||n, 'vlan '||(1 + h % 25), ('00:00:5e:10:'||lpad(to_hex(h / 256), 2, '0')||':'||lpad(to_hex(h % 256), 2, '0'))::macaddr, 1 + h % 25, '0/48', now() - (h % 570) * interval '5 minutes'
			FROM generate_series(1, 200) n, generate_series(0, 4999) h`,
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at)
			SELECT 'acme', 'sw-'||n, 'vlan '||p, ('00:00:5e:20:'||lpad(to_hex(n), 2, '0')||':'||lpad(to_hex(p), 2, '0'))::macaddr, p, '0/'||p, now() - interval '2 days'
			FROM generate_series(1, 200) n, generate_series(1, 10) p`,
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at)
			SELECT 'acme', 'sw-'||n, 'vlan '||(1 + h % 25), ('00:00:5e:2'||(1 + h % 2)||':'||lpad(to_hex(n), 2, '0')||':'||lpad(to_hex(h), 2, '0'))::macaddr, 1 + h % 25, '0/'||(20 + h % 2), now() - (h + 12) * interval '5 minutes'
			FROM generate_series(1, 200) n, generate_series(0, 79) h`,
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at)
			SELECT 'acme', 'sw-'||n, 'vlan 1', '02:00:5e:00:00:01', 1, '0/48', now() - interval '2 days' FROM generate_series(1, 200) n`,
		`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at)
			SELECT 'acme', 'sw-0', 'vlan 1', '00:00:5e:10:00:01', 1, '0/1', now() - interval '2 days'`,
		`ANALYZE`,
	} {
		w.exec(t, sql)
	}
	i := w.ingest(t, Config{Now: n.time})
	runBatch := func(names []string) time.Duration {
		var took time.Duration
		if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			network, err := loadNetwork(ctx, tx, "acme")
			if err != nil {
				return err
			}
			s := newSwitches(tx, "acme", network, i.engine, newEvidence("acme", time.Now(), network, &i.cfg, nil))
			now := time.Now()
			for _, name := range names {
				s.forwarded[name], s.forwardedAt[name] = true, now
			}
			began := time.Now()
			err = s.rewire(ctx)
			took = time.Since(began)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return took
	}
	// Warm carries for all switches once so steady state matches a running estate.
	var all200 []string
	for k := 1; k <= 200; k++ {
		all200 = append(all200, fmt.Sprintf("sw-%d", k))
	}
	runBatch(all200)
	w.want(t, "warmed uplinks", `SELECT count(*) AS a FROM infrastructure_interfaces WHERE name = '0/48' AND role = 'uplink' AND infrastructure_device_id <> 'sw-0'`, "200")
	w.want(t, "warmed crowds", `SELECT count(*) AS a FROM infrastructure_interfaces WHERE name IN ('0/20','0/21') AND by_crowd AND role = 'edge'`, "400")
	measureWaitingTables(t, w, i)

	report := func(label string, batches [][]string, perCycle ...int) {
		var each []time.Duration
		for _, b := range batches {
			each = append(each, runBatch(b))
		}
		slices.Sort(each)
		var sum time.Duration
		for _, d := range each {
			sum += d
		}
		avg := sum / time.Duration(len(each))
		for _, n := range perCycle {
			projected := avg * time.Duration(n)
			t.Logf("%s: avg=%v median=%v max=%v (%d samples) -> %d batches/300s = %v (%.1f%% of 300s)",
				label, avg, each[len(each)/2], each[len(each)-1], len(each), n, projected, 100*projected.Seconds()/300)
		}
	}
	// One switch per call. Rewiring for each VLAN takes 5,000 calls per cycle. Once per switch takes 200.
	var single [][]string
	for k := 1; k <= 20; k++ {
		single = append(single, []string{fmt.Sprintf("sw-%d", k)})
	}
	report("one switch", single, 5000, 200)
	// For comparison only, 64 switches together. The stream's fetch limit does not batch snapshots for rewire.
	var full [][]string
	for b := range 10 {
		var batch []string
		for j := range 64 {
			batch = append(batch, fmt.Sprintf("sw-%d", 1+(b*17+j)%200))
		}
		full = append(full, batch)
	}
	report("64 tables across switches/batch (79/300s)", full, 79)
	// As it was before anybody could tell whether a port has a link: such a crowd is counted again each time that few are left.
	w.exec(t, `DELETE FROM port_states`)
	w.exec(t, `UPDATE forwarding_runs SET last_at = now() - interval '1 hour' WHERE port IN ('0/20', '0/21')`)
	report("one switch with two quiet crowds", single, 5000, 200)
	report("64 tables across switches/batch, two ports of each counted again (79/300s)", full, 79)
}

// The first 24 of 25 VLANs arrive in separate transactions. Include decoding, assignment,
// locks, inventory and commit. The last table's rewire is timed separately.
func measureWaitingTables(t *testing.T, w *world, i *Ingest) {
	t.Helper()
	n := cisco()
	for h := range 200 {
		n.plug(macNo(h), "access-1", 3, 30)
	}
	began := time.Now().UTC().Truncate(time.Second)
	template := about(only(n.read(t, w, began, "access-1"), fdb), 30)[0].GetSnapshot()
	if len(template.GetSnmpFdb().Entries) < 200 {
		t.Fatal("expected 200 addresses per VLAN")
	}
	var elapsed time.Duration
	for device := 1; device <= 200; device++ {
		for vlan := uint32(1); vlan <= 24; vlan++ {
			c := proto.CloneOf(template)
			start := began.Add(time.Duration(vlan) * time.Second)
			env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, start.Add(time.Second))
			c.Header.SnapshotId = "s" + env.GetMessageId()
			c.Header.StartedAt, c.Header.CompletedAt = timestamppb.New(start), timestamppb.New(start.Add(time.Second))
			target := c.Header.GetTarget().GetDevice()
			target.InfrastructureDeviceId = fmt.Sprintf("sw-%d", device)
			target.Context = &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: vlan}, VlanRound: timestamppb.New(began), VlanCount: 25}
			for _, r := range c.GetSnmpFdb().Entries {
				r.VlanId = proto.Uint32(vlan)
			}
			env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
			at := time.Now()
			w.one(t, i, env)
			elapsed += time.Since(at)
		}
	}
	w.want(t, "the tables that wait", `SELECT count(*) AS a FROM infrastructure_snapshots WHERE vlan_round IS NOT NULL`, "4800")
	t.Logf("4800 waiting tables through commit: %v, mean %v (%.1f%% of 300s)", elapsed, elapsed/4800, 100*elapsed.Seconds()/300)
	if elapsed > 100*time.Second {
		t.Errorf("waiting tables alone took more than a third of the cycle")
	}
}
