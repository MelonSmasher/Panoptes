//go:build integration

package ingest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	fdb        = envelopev1.Method_METHOD_SNMP_FDB
	interfaces = envelopev1.Method_METHOD_SNMP_INTERFACES
	lldp       = envelopev1.Method_METHOD_SNMP_LLDP
)

// Hosts on switches.
const (
	pc      = "00:00:5e:00:53:21"
	pc2     = "00:00:5e:00:53:22"
	pc3     = "00:00:5e:00:53:23"
	printer = "00:00:5e:00:53:24"
	desk    = "00:00:5e:00:53:25" // a phone
	mobile  = "00:00:5e:00:53:26"
	mobile2 = "00:00:5e:00:53:27"
)

// office is two switches with a cable between them, and hosts on both.
func office() *lan {
	n := newLAN()
	n.add("core-1", 1)
	n.add("access-1", 2)
	n.connect("core-1", 8, "access-1", 7)
	n.plug(printer, "core-1", 1, 30)
	n.plug(pc, "access-1", 1, 30)
	n.plug(pc2, "access-1", 2, 40)
	return n
}

func TestIntegrationTwoSwitches(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)

	w.want(t, "the locations", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
	w.want(t, "the link", `SELECT infrastructure_device_id AS a, port AS b, remote_device_id AS c, remote_interface AS d, system_name AS e, array_to_string(capabilities, ',') AS f, current AS g
		FROM infrastructure_neighbors ORDER BY 1`, "access-1 0/7 core-1 0/8 core-1 bridge true", "core-1 0/8 access-1 0/7 access-1 bridge true")
	w.want(t, "the devices", `SELECT d.kind AS a, d.status AS b, count(*) AS c, min((SELECT count(*) FROM device_macs m WHERE m.device_id = d.device_id)) AS d
		FROM devices d GROUP BY 1, 2 ORDER BY 1`, "infrastructure active 2 9", "mac active 3 1")
	w.want(t, "who has the switches' addresses", `SELECT host(b.ip) AS a, i.name AS b, b.last_confirmed_alive IS NOT NULL AS c FROM bindings b JOIN infrastructure_devices i USING (device_id)
		WHERE closed_at IS NULL ORDER BY 1`, "192.0.2.1 core-1 true", "192.0.2.2 access-1 true")
	w.want(t, "a host on a switch isn't proven to be alive", `SELECT count(*) AS a FROM devices WHERE kind = 'mac' AND last_confirmed_alive IS NOT NULL`, "0")
	w.want(t, "what a switch says about itself", `SELECT system_name AS a, location AS b, contact AS c, description AS d FROM infrastructure_state WHERE infrastructure_device_id = 'core-1'`,
		"core-1.example.org rack 1 network team Example Switch 8, version 1.0")
	w.want(t, "everything was there from the start", news)
	w.want(t, "the events", eventLog, "device.new 5", "device.new_on_port 3")

	// The same again, a cycle later: nothing is written for hosts that stay.
	before := w.query(t, `SELECT xmin::text AS a FROM public.locations WHERE org_id = 'acme' UNION ALL SELECT xmin::text FROM public.forwarding_runs WHERE org_id = 'acme' UNION ALL SELECT xmin::text FROM public.infrastructure_interfaces WHERE org_id = 'acme' ORDER BY 1`)
	w.one(t, i, n.read(t, w, w.at(15), "core-1", "access-1")...)
	if after := w.query(t, `SELECT xmin::text AS a FROM public.locations WHERE org_id = 'acme' UNION ALL SELECT xmin::text FROM public.forwarding_runs WHERE org_id = 'acme' UNION ALL SELECT xmin::text FROM public.infrastructure_interfaces WHERE org_id = 'acme' ORDER BY 1`); !slices.Equal(before, after) {
		t.Errorf("a cycle without news changed some rows")
	}
	w.want(t, "the events after another cycle", eventLog, "device.new 5", "device.new_on_port 3")
	w.want(t, "when the hosts were last seen", `SELECT DISTINCT last_seen > $$`+w.at(15).Format("2006-01-02 15:04:05Z07:00")+`$$ AS a FROM devices`, "true")
}

// However the first cycle's snapshots arrive, the same comes out of them.
func TestIntegrationFirstCycleInAnyOrder(t *testing.T) {
	t.Parallel()
	for name, order := range map[string]func([]*envelopev1.Envelope) [][]*envelopev1.Envelope{
		"all at once": func(l []*envelopev1.Envelope) [][]*envelopev1.Envelope { return [][]*envelopev1.Envelope{l} },
		"backwards": func(l []*envelopev1.Envelope) (out [][]*envelopev1.Envelope) {
			for _, e := range slices.Backward(l) {
				out = append(out, []*envelopev1.Envelope{e})
			}
			return out
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			i := w.ingest(t, Config{})
			n.register(t, w, "core-1", "access-1")
			for _, batch := range order(n.read(t, w, w.at(0), "core-1", "access-1")) {
				w.deliver(t, i, batch...)
			}
			w.want(t, "the locations", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
			w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
			w.want(t, "news", news)
			w.want(t, "who has the switches' addresses", `SELECT host(b.ip) AS a, i.name AS b FROM bindings b JOIN infrastructure_devices i USING (device_id) WHERE closed_at IS NULL ORDER BY 1`,
				"192.0.2.1 core-1", "192.0.2.2 access-1")
		})
	}
}

// Topology before forwarding tables: without the neighbors, nobody knows which ports lead to
// another switch.
func TestIntegrationHostsWaitForTheTopology(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	cycle := n.read(t, w, w.at(0), "core-1", "access-1")
	w.one(t, i, only(cycle, interfaces, envelopev1.Method_METHOD_SNMP_ADDRESSES, fdb)...)
	w.want(t, "locations without the neighbors", whereEveryoneIs)
	w.one(t, i, only(cycle[:5], lldp)...)
	w.want(t, "locations with the core's neighbors", whereEveryoneIs, printer+" 30 core-1:0/1 here")
	w.one(t, i, only(cycle[5:], lldp)...)
	w.want(t, "locations with both", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
}

func TestIntegrationLAG(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.boxes["core-1"].lag, n.boxes["access-1"].lag = []int{7, 8}, []int{6, 7}
	n.connect("core-1", 7, "access-1", 6)
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.want(t, "the locations", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the ports that aren't edge ports", whatPortsAre,
		"access-1:0/6 uplink neighbor core-1", "access-1:0/7 uplink neighbor core-1", "access-1:lag1 uplink neighbor core-1",
		"core-1:0/7 uplink neighbor access-1", "core-1:0/8 uplink neighbor access-1", "core-1:lag1 uplink neighbor access-1")

	// A server on two ports of a LAG is on the LAG.
	n.cables = nil
	n.boxes["access-1"].lag = []int{1, 2}
	n.hosts = map[string]*plugged{pc3: {box: "access-1", port: 2, vlan: 30}}
	w.one(t, i, n.read(t, w, w.at(180), "core-1", "access-1")...)
	w.want(t, "the server", `SELECT port AS a FROM locations WHERE mac = '`+pc3+`'`, "lag1")
}

// Two switches that don't speak LLDP know each other by the addresses in their tables.
func TestIntegrationSwitchesThatDontAnnounceThemselves(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.boxes["core-1"].says, n.boxes["access-1"].says = nil, nil
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.one(t, i, only(n.read(t, w, w.at(5), "core-1", "access-1"), fdb)...)
	w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink address core-1", "core-1:0/8 uplink address access-1")
	w.want(t, "the locations", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")

	// The cable goes into another port, and the printer into the one that it was in.
	n.cables = []cable{{"core-1", 5, "access-1", 7}}
	n.plug(printer, "core-1", 8, 30)
	w.one(t, i, only(n.read(t, w, w.at(20), "core-1", "access-1"), fdb)...)
	w.want(t, "the ports that aren't edge ports now", whatPortsAre, "access-1:0/7 uplink address core-1", "core-1:0/5 uplink address access-1")
	w.want(t, "the locations now", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/8 here")
	w.want(t, "the news", news, "device.moved "+printer, "device.new_on_port "+printer)

	// It's still known when nobody has read a table since.
	if err := i.reviewSwitches(t.Context(), "acme", w.at(21)); err != nil {
		t.Fatal(err)
	}
	w.one(t, i, only(n.read(t, w, w.at(25), "core-1"), lldp)...)
	w.want(t, "the ports that aren't edge ports later", whatPortsAre, "access-1:0/7 uplink address core-1", "core-1:0/5 uplink address access-1")
}

func TestIntegrationPhoneWithAPCBehindIt(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.boxes["phone-1"] = &box{name: "phone-1", number: 9, says: isPhone}
	n.connect("access-1", 3, "phone-1", 1)
	n.plug(desk, "phone-1", 0, 40)
	n.plug(pc3, "phone-1", 2, 30)
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.want(t, "what's on the phone's port", `SELECT mac AS a, vlan AS b, port AS c FROM locations WHERE infrastructure_device_id = 'access-1' AND port = '0/3' ORDER BY 1`,
		pc3+" 30 0/3", desk+" 40 0/3")
	w.want(t, "the port", `SELECT role AS a, role_reason AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`, "edge ")
	w.want(t, "its neighbor", `SELECT system_name AS a, array_to_string(capabilities, ',') AS b, remote_device_id AS c FROM infrastructure_neighbors WHERE port = '0/3'`, "phone-1 bridge,telephone -")
}

// Hosts behind a switch that nobody polls are on the port that leads there.
func TestIntegrationUnmanagedSwitch(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.boxes["plastic"] = &box{name: "plastic", number: 9}
	n.connect("access-1", 4, "plastic", 1)
	for p, mac := range []string{pc3, desk, mobile} {
		n.plug(mac, "plastic", p+2, 30)
	}
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.want(t, "what's behind it", `SELECT count(*) AS a FROM locations WHERE infrastructure_device_id = 'access-1' AND port = '0/4' AND vlan = 30`, "3")
	w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
}

// Whoever announces the name of a switch isn't that switch yet. What's behind such a port would
// disappear if it were.
func TestIntegrationNameOfAnotherSwitch(t *testing.T) {
	t.Parallel()
	for what, b := range map[string]struct {
		box  *box
		port int
	}{
		"a switch with the same name, and an address of its own": {&box{number: 9, calls: "core-1", announces: "192.0.2.99"}, 1},
		"a laptop that lies": {&box{number: 9, calls: "core-1.example.org"}, 99},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			b.box.name, b.box.says = "stranger", isSwitch
			n.boxes["stranger"] = b.box
			n.connect("access-1", 4, "stranger", b.port)
			n.plug(pc3, "stranger", 2, 30)
			i := w.ingest(t, Config{})
			n.register(t, w, "core-1", "access-1")
			for _, minutes := range []float64{0, 15, 30} {
				w.one(t, i, n.read(t, w, w.at(minutes), "core-1", "access-1")...)
			}
			w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
			w.want(t, "what's behind it", `SELECT mac::text AS a, vlan AS b FROM locations WHERE infrastructure_device_id = 'access-1' AND port = '0/4'`, pc3+" 30")
			w.want(t, "the neighbor", `SELECT coalesce(remote_device_id, 'nobody') AS a FROM infrastructure_neighbors WHERE port = '0/4'`, "nobody")
		})
	}
}

// Wireless devices are on the access point's port, and go from one to the other all day.
func TestIntegrationAccessPoints(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.boxes["ap-1"] = &box{name: "ap-1", number: 11, says: isAP}
	n.boxes["ap-2"] = &box{name: "ap-2", number: 12, says: isAP}
	n.connect("access-1", 5, "ap-1", 1)
	n.connect("core-1", 5, "ap-2", 1)
	n.plug(mobile, "ap-1", 0, 40)
	n.plug(mobile2, "ap-2", 0, 40)
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	wireless := `SELECT mac AS a, infrastructure_device_id || ':' || port AS b FROM locations WHERE port = '0/5' ORDER BY 1`
	w.want(t, "the wireless devices", wireless, mobile+" access-1:0/5", mobile2+" core-1:0/5")
	n.plug(mobile, "ap-2", 0, 40)
	w.one(t, i, n.read(t, w, w.at(20), "core-1", "access-1")...)
	w.want(t, "the wireless devices later", wireless, mobile+" core-1:0/5", mobile2+" core-1:0/5")
	w.want(t, "the news", news, "device.moved "+mobile, "device.new_on_port "+mobile)
	if ev := w.lastEvent(t, "device.moved").GetDeviceMoved(); !ev.GetRoamed() || ev.GetFrom().GetPort() != "0/5" || ev.GetTo().GetVlan() != 40 {
		t.Errorf("the event says %v", ev)
	}
}

// A polled access point can keep quiet about what it is, or altogether. Then it's known by its type, and by its own
// address in the switch's table. Whoever is connected through it is indexed again when that changes, or its name does.
func TestIntegrationQuietAccessPoints(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	w.onOneDay(91)
	plain, mute := n.add("ap-plain", 11), n.add("ap-mute", 12)
	plain.silent, mute.silent, mute.says = true, true, nil
	n.connect("access-1", 5, "ap-plain", 1)
	n.connect("core-1", 5, "ap-mute", 1)
	n.plug(mobile, "ap-plain", 0, 40)
	i := w.ingest(t, Config{FirstCycle: time.Minute})
	all := []string{"core-1", "access-1", "ap-plain", "ap-mute"}
	n.register(t, w, all...)
	w.one(t, i, n.read(t, w, w.at(0), all...)...)
	w.one(t, i, n.read(t, w, w.at(5), all...)...)
	w.exec(t, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		SELECT org_id, device_id, 'WAP', 0.9, 'x', '[]', 1, now() FROM infrastructure_devices WHERE infrastructure_device_id LIKE 'ap-%'`)
	through := `SELECT a.how_many AS a, a.polled AS b, a.access_point AS c FROM locations l CROSS JOIN LATERAL announced_on_port(l.org_id, l.infrastructure_device_id, l.port, NULL) a WHERE l.mac = '` + mobile + `'`
	w.want(t, "what it's connected through", through, "1 ap-plain true")

	n.plug(mobile, "ap-mute", 0, 40)
	w.one(t, i, n.read(t, w, w.at(20), all...)...)
	w.want(t, "what it's connected through later", through, "1 ap-mute true")
	if ev := w.lastEvent(t, "device.moved").GetDeviceMoved(); !ev.GetRoamed() || ev.GetTo().GetPort() != "0/5" {
		t.Errorf("the event says %v", ev)
	}

	version := `SELECT version AS a FROM devices JOIN device_macs USING (device_id) WHERE mac = '` + mobile + `'`
	review := func(minutes float64) {
		t.Helper()
		if err := i.reviewSwitches(t.Context(), "acme", w.at(minutes)); err != nil {
			t.Fatal(err)
		}
	}
	review(21)
	was := w.query(t, version)
	review(22)
	w.want(t, "the version after nothing happened", version, was...)
	w.exec(t, `UPDATE infrastructure_devices SET name = 'Attic' WHERE infrastructure_device_id = 'ap-mute'`)
	review(23)
	if is := w.query(t, version); slices.Equal(is, was) {
		t.Error("the access point has another name, and the device there isn't indexed again")
	}
	w.one(t, i, n.read(t, w, w.at(25), all...)...)
	was = w.query(t, version)
	w.one(t, i, n.read(t, w, w.at(30), all...)...)
	w.want(t, "the version after nothing new was read", version, was...)
	mute.quiet = true // that counts after an hour
	for _, minutes := range []float64{40, 50, 60, 70, 80, 89.5} {
		w.one(t, i, n.read(t, w, w.at(minutes), all...)...)
	}
	w.want(t, "what it's connected through for that hour", through, "1 ap-mute true")
	others := `SELECT version AS a FROM devices JOIN device_macs USING (device_id) WHERE mac = '` + printer + `'`
	was = w.query(t, version)
	wereOthers := w.query(t, others)
	w.one(t, i, n.read(t, w, w.at(90.5), all...)...)
	w.want(t, "the version of a device that has nothing to do with it", others, wereOthers...)
	if is := w.query(t, version); slices.Equal(is, was) {
		t.Error("the access point's address is gone from the port, and the device there isn't indexed again")
	}
	w.want(t, "what it's connected through in the end", through)
}

func TestIntegrationDeviceMoves(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)

	// The switch that it left hasn't been read again when the other one has it.
	n.plug(pc, "core-1", 2, 30)
	cycle := n.read(t, w, w.at(20), "core-1", "access-1")
	w.one(t, i, cycle[:5]...)
	w.want(t, "where it is", whereEveryoneIs, pc+" 30 core-1:0/2 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.one(t, i, cycle[5:]...)
	w.want(t, "where it is, by both", whereEveryoneIs, pc+" 30 core-1:0/2 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the news", news, "device.moved "+pc, "device.new_on_port "+pc)
	w.want(t, "the history", `SELECT mac AS a, port AS b, end_reason AS c, ended_at > last_seen AS d FROM location_history`, pc+" 0/1 moved true")
	ev := w.lastEvent(t, "device.moved").GetDeviceMoved()
	switchID := w.query(t, `SELECT device_id AS a FROM infrastructure_devices WHERE infrastructure_device_id = 'core-1'`)[0]
	if ev.GetTo().GetSwitchDeviceId() != switchID || ev.GetTo().GetPort() != "0/2" || ev.GetFrom().GetPort() != "0/1" || ev.GetRoamed() {
		t.Errorf("the event says %v", ev)
	}

	// Back where it was: it has moved, and the port isn't new to it. The switch that it comes
	// back to is read last.
	n.plug(pc, "access-1", 1, 30)
	w.one(t, i, n.read(t, w, w.at(40), "core-1")...)
	w.want(t, "while it's nowhere to be found", `SELECT port AS a, current AS b FROM locations WHERE mac = '`+pc+`'`, "0/2 false")
	w.one(t, i, n.read(t, w, w.at(41), "access-1")...)
	w.want(t, "the news after that", news, "device.moved "+pc, "device.new_on_port "+pc, "device.moved "+pc)

	// Unplugged, it's where it was last.
	n.hosts[pc].quiet = true
	w.one(t, i, n.read(t, w, w.at(60), "core-1", "access-1")...)
	w.want(t, "where it was last", `SELECT port AS a, current AS b FROM locations WHERE mac = '`+pc+`'`, "0/1 false")
}

// Somebody has added a switch again, and says that it's the same one. Whoever was on a port under its other record isn't
// new there.
func TestIntegrationBackOnAPortOfTheSameSwitch(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		same string
		want []string
	}{
		"the same switch": {"core-1", []string{"device.moved " + pc}}, "another one": {"", []string{"device.moved " + pc, "device.new_on_port " + pc}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			i := w.ingest(t, Config{})
			n.register(t, w, "core-1", "access-1")
			w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
			w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at, same_as)
				SELECT org_id, 'before', 'Before', address, site_id, address_space_id, $1, nullif($2, '') FROM infrastructure_devices WHERE infrastructure_device_id = 'core-1'`, w.at(-60*24), c.same)
			w.exec(t, `INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
				SELECT org_id, $1::text::macaddr, 30, 'before', device_id, '0/2', $2, $3, $3, 'removed' FROM infrastructure_devices WHERE infrastructure_device_id = 'core-1'`, pc, w.at(-60*48), w.at(-60*24))
			n.plug(pc, "core-1", 2, 30)
			w.one(t, i, n.read(t, w, w.at(20), "core-1", "access-1")...)
			w.want(t, "the news", news, c.want...)
		})
	}
}

// For how long what's found on a new switch isn't news is a setting.
func TestIntegrationFirstCycleOfASwitch(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		cfg      Config
		baseline string
	}{"by default": {Config{}, "true"}, "a short one": {Config{FirstCycle: 5 * time.Second}, "false"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			i := w.ingest(t, c.cfg)
			n.register(t, w, "core-1", "access-1")
			w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
			n.plug(pc, "core-1", 2, 30)
			w.one(t, i, n.read(t, w, w.at(2), "core-1", "access-1")...)
			w.want(t, "the move", `SELECT baseline AS a FROM events WHERE type = 'device.moved'`, c.baseline)
		})
	}
}

func TestIntegrationVLANChanges(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.plug(pc, "access-1", 1, 40)
	w.one(t, i, n.read(t, w, w.at(20), "core-1", "access-1")...)
	w.want(t, "where it is", whereEveryoneIs, pc+" 40 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the news", news, "device.vlan_changed "+pc)
	if ev := w.lastEvent(t, "device.vlan_changed").GetDeviceVlanChanged(); ev.GetFrom().GetVlan() != 30 || ev.GetTo().GetVlan() != 40 {
		t.Errorf("the event says %v", ev)
	}
}

// One move is one piece of news, however many VLANs the device was in. Each VLAN that it has left is
// one of its own.
func TestIntegrationMoveToAnotherVLAN(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	n.hosts[pc].also = 40
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.want(t, "where it is", `SELECT vlan AS a, port AS b FROM locations WHERE mac = '`+pc+`' ORDER BY 1`, "30 0/1", "40 0/1")
	n.plug(pc, "access-1", 3, 50)
	for _, minute := range []float64{20, 35} {
		w.one(t, i, n.read(t, w, w.at(minute), "core-1", "access-1")...)
	}
	w.want(t, "where it is then", `SELECT vlan AS a, port AS b FROM locations WHERE mac = '`+pc+`' ORDER BY 1`, "50 0/3")
	w.want(t, "the news", `SELECT type AS a, count(*) AS b FROM events WHERE type IN ('device.moved', 'device.vlan_changed') GROUP BY 1 ORDER BY 1`, "device.moved 1", "device.vlan_changed 2")
}

// A switch that restarts can number its interfaces anew. Until they've been read again, its
// forwarding table says nothing.
func TestIntegrationSwitchIsRenumbered(t *testing.T) {
	t.Parallel()
	w, n := newWorldBeside(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.boxes["access-1"].first = 1001
	n.plug(pc3, "access-1", 3, 30)
	cycle := n.read(t, w, w.at(20), "core-1", "access-1")
	w.one(t, i, only(cycle, fdb)...)
	w.want(t, "where everyone is", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "what waits", `SELECT infrastructure_device_id AS a FROM infrastructure_snapshots WHERE pending`, "access-1")
	w.one(t, i, only(n.read(t, w, w.at(25), "access-1"), interfaces)...)
	w.want(t, "where everyone is with the new numbers", whereEveryoneIs,
		pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", pc3+" 30 access-1:0/3 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
	w.want(t, "what waits after that", `SELECT infrastructure_device_id AS a FROM infrastructure_snapshots WHERE pending`)
	w.want(t, "the history", `SELECT count(*) AS a FROM location_history`, "0")
	w.want(t, "the news", news, "device.new "+pc3, "device.new_on_port "+pc3)
}

// When a switch is polled that wasn't before, its hosts turn out to be there. They haven't
// moved.
// The other switch is in the inventory already, by its MAC. Broken in review: if it was only set up to
// answer the day after somebody had added it, it stayed a stranger to itself for good.
func TestIntegrationSwitchIsAddedLater(t *testing.T) {
	t.Parallel()
	for name, added := range map[string]float64{"it answers right away": 199, "it only answers a day and a half later": -2000} {
		t.Run(name, func(t *testing.T) { t.Parallel(); switchIsAddedLater(t, added) })
	}
}

func switchIsAddedLater(t *testing.T, added float64) {
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-3000), "core-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1")...)
	w.want(t, "where everyone is", whereEveryoneIs, pc+" 30 core-1:0/8 here", pc2+" 40 core-1:0/8 here", printer+" 30 core-1:0/1 here",
		n.boxes["access-1"].mac(0)+" 1 core-1:0/8 here")
	n.registerAt(t, w, w.at(added), "access-1")
	clock = w.at(199)
	if err := i.reviewSwitches(t.Context(), "acme", clock); err != nil {
		t.Fatal(err)
	}
	clock = w.at(201)
	w.one(t, i, n.read(t, w, w.at(200), "access-1")...)
	w.want(t, "where everyone is with the other switch", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the history", `SELECT end_reason AS a, count(*) AS b FROM location_history GROUP BY 1 ORDER BY 1`, "infrastructure 1", "rewired 2")
	w.want(t, "the news", news)
	w.want(t, "the switches", `SELECT kind AS a, count(*) AS b FROM devices WHERE status = 'active' GROUP BY 1 ORDER BY 1`, "infrastructure 2", "mac 3")
}

// Two sites with the same addresses: a switch that nobody polls has the address of one that's polled
// somewhere else. The two were taken for one.
func TestIntegrationNeighborWithAnAddressFromElsewhere(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		polled []string // the address spaces that have a polled one at the address
		vrf    bool     // whether the one that hears it is in the other site's too
		want   string
	}{
		"polled in the other site":                    {[]string{"lab"}, false, "-"},
		"polled in its own":                           {[]string{"lan", "lab"}, false, "in-lan"},
		"polled in a site that it's in by a VRF":      {[]string{"lab"}, true, "in-lab"},
		"polled in both sites that it's in by a VRF":  {[]string{"lan", "lab"}, true, "-"},
		"nobody polls anything at that address there": {nil, true, "-"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			i := w.ingest(t, Config{})
			n.add("core-1", 1)
			n.add("stranger", 2).announces = "192.0.2.2"
			n.connect("core-1", 8, "stranger", 1)
			n.plug(pc, "stranger", 3, 30)
			n.register(t, w, "core-1")
			for _, space := range tt.polled {
				w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', $1, $1, '192.0.2.2', 'hq', $2, 'east')`, "in-"+space, space)
			}
			if tt.vrf {
				w.exec(t, `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'core-1', 'lab', 'lab')`)
			}
			w.one(t, i, n.read(t, w, w.at(0), "core-1")...)
			const link = `SELECT remote_device_id AS a FROM infrastructure_neighbors`
			w.want(t, "who the neighbor is", link, tt.want)
			if tt.want != "-" {
				return
			}
			const port = `SELECT role AS a, leads_to AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'core-1' AND name = '0/8'`
			w.want(t, "what the port is", port, "edge -")
			w.want(t, "where the host behind it is", whereEveryoneIs, pc+" 30 core-1:0/8 here", n.boxes["stranger"].mac(0)+" 1 core-1:0/8 here")

			// A link from before that was known is judged again by itself.
			if len(tt.polled) > 0 {
				w.exec(t, `UPDATE infrastructure_neighbors SET remote_device_id = $1`, "in-"+tt.polled[0])
				w.exec(t, `UPDATE infrastructure_interfaces SET role = 'uplink', role_reason = 'neighbor', leads_to = $1 WHERE name = '0/8'`, "in-"+tt.polled[0])
				if err := i.reviewSwitches(t.Context(), "acme", w.at(5)); err != nil {
					t.Fatal(err)
				}
				w.want(t, "who the neighbor is after a review", link, "-")
				w.want(t, "what the port is after a review", port, "edge -")
			}
		})
	}
}

func TestIntegrationReviewSwitches(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	review := func(minutes float64) {
		t.Helper()
		if err := i.reviewSwitches(t.Context(), "acme", w.at(minutes)); err != nil {
			t.Fatal(err)
		}
	}
	review(1)
	versions := `SELECT sum(version) AS a FROM devices WHERE kind = 'mac'`
	was := w.query(t, versions)
	review(2)
	w.want(t, "the versions after nothing happened", versions, was...)

	// An administrator says that nobody is plugged into a port, and then takes it back.
	w.exec(t, `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', 'access-1', '0/1', 'uplink')`)
	review(3)
	w.want(t, "who's left on the switch", `SELECT mac AS a FROM locations WHERE infrastructure_device_id = 'access-1'`, pc2)
	w.exec(t, `DELETE FROM port_overrides`)
	review(4)
	w.want(t, "who's on the switch", `SELECT mac AS a FROM locations WHERE infrastructure_device_id = 'access-1' ORDER BY 1`, pc, pc2)

	// Renaming it is news to its own place in the index, and to that of whoever is on it.
	was = w.query(t, `SELECT version AS a FROM devices JOIN device_macs USING (device_id) WHERE mac = '`+pc2+`'`)
	itself := `SELECT version AS a FROM devices JOIN infrastructure_devices USING (device_id) WHERE infrastructure_device_id = 'access-1'`
	wasItself := w.query(t, itself)
	w.exec(t, `UPDATE infrastructure_devices SET name = 'basement' WHERE infrastructure_device_id = 'access-1'`)
	review(5)
	if is := w.query(t, `SELECT version AS a FROM devices JOIN device_macs USING (device_id) WHERE mac = '`+pc2+`'`); slices.Equal(is, was) {
		t.Error("a host on a renamed switch isn't indexed again")
	}
	if is := w.query(t, itself); len(is) != 1 || slices.Equal(is, wasItself) {
		t.Errorf("a renamed switch isn't indexed again itself: %v, then %v", wasItself, is)
	}

	// Taking it away puts its hosts behind the port that leads there, and makes it one of them.
	w.exec(t, `DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`)
	review(6)
	w.want(t, "where everyone is without it", whereEveryoneIs, pc+" 30 core-1:0/8 here", pc2+" 40 core-1:0/8 here", printer+" 30 core-1:0/1 here",
		n.boxes["access-1"].mac(0)+" 1 core-1:0/8 here")
	w.want(t, "the devices", `SELECT kind AS a, count(*) AS b FROM devices GROUP BY 1 ORDER BY 1`, "infrastructure 1", "mac 4")
	w.want(t, "its address", `SELECT router_device_id AS a FROM addresses WHERE ip = '192.0.2.2'`, "-")
	w.want(t, "the news", news)
}

// Forwarding tables keep a device from going stale, and their silence lets it.
func TestIntegrationHostGoesStale(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	quiet := func(minutes float64) []string {
		t.Helper()
		if err := i.noticeQuiet(t.Context(), "acme", w.at(minutes)); err != nil {
			t.Fatal(err)
		}
		return w.query(t, `SELECT m.mac AS a FROM devices d JOIN device_macs m USING (device_id) WHERE d.status = 'stale' ORDER BY 1`)
	}
	for m := 0.0; m <= 150; m += 10 {
		if m == 70 {
			n.hosts[pc].quiet = true
		}
		cycle := n.read(t, w, w.at(m), "core-1", "access-1")
		if int(m)%30 != 0 {
			cycle = only(cycle, fdb)
		}
		w.deliver(t, i, cycle...)
		if m == 70 {
			if got := quiet(m); len(got) > 0 {
				t.Errorf("stale after 70 minutes on the network: %v", got)
			}
		}
	}
	if got := quiet(150); !slices.Equal(got, []string{pc}) {
		t.Errorf("stale: %v, want only %s", got, pc)
	}
	w.want(t, "where it was last", `SELECT port AS a, current AS b FROM locations WHERE mac = '`+pc+`'`, "0/1 false")
}

// A switch is being watched from one reading to the next, by how often it's usually read.
func TestIntegrationSwitchesAreWatched(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.register(t, w, "core-1", "access-1")
	read := func(device string, method identity.Method, minutes ...float64) {
		t.Helper()
		err := inventory.New(w.pool, inventory.Config{}).Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			s := &switches{Tx: tx, org: "acme"}
			for _, m := range minutes {
				if err := s.watch(ctx, &polled{deviceRow: deviceRow{ID: device}}, method, "", w.at(m)); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	read("core-1", identity.MethodSNMPFDB, 0, 5, 10, 15, 8, 60, 65, 70)                            // a break, and one that comes late
	read("core-1", identity.MethodSNMPAddresses, 0, 60, 120, 180, 480, 540)                        // by the hour, and then not for five
	read("access-1", identity.MethodSNMPFDB, 0, 0.1, 0.2, 30, 30.1, 30.2, 60, 60.1, 60.2, 90, 120) // a slow one, with a table for each VLAN
	// The first outage passed for how often it's read, and so the second one for watching.
	read("access-1", identity.MethodSNMPNeighbors, 0, 5, 10, 2950, 4450, 4455)
	w.want(t, "when they were watched", `SELECT infrastructure_device_id AS a, method AS b,
			round(extract(epoch FROM watched_from - $$`+w.at(0).Format(time.RFC3339)+`$$::timestamptz) / 60) AS c,
			round(extract(epoch FROM watched_until - $$`+w.at(0).Format(time.RFC3339)+`$$::timestamptz) / 60) AS d FROM infrastructure_watches ORDER BY 1, 2, 3`,
		"access-1 snmp_fdb 0 0", "access-1 snmp_fdb 30 30", "access-1 snmp_fdb 60 120",
		"access-1 snmp_neighbors 0 10", "access-1 snmp_neighbors 2950 2950", "access-1 snmp_neighbors 4450 4455",
		"core-1 snmp_addresses 0 180", "core-1 snmp_addresses 480 540",
		"core-1 snmp_fdb 0 15", "core-1 snmp_fdb 60 70")
}

func TestIntegrationSwitchStopsAnswering(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	first := n.read(t, w, w.at(0), "core-1", "access-1")
	w.one(t, i, first...)
	stale := `SELECT i.name AS a FROM devices d JOIN infrastructure_devices i USING (device_id) WHERE d.status = 'stale'`
	for m := 10.0; m <= 90; m += 10 {
		failed := only(clone(first[5:]), envelopev1.Method_METHOD_SNMP_SYSTEM)[0]
		again := w.run("east", w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, failed.GetSnapshot().GetHeader().GetTarget(), func(c *envelopev1.SnapshotChunk) {
			c.Header.Complete = false
			c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "no answer"}}
			c.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
		})
		w.one(t, i, again)
		if err := i.reviewSwitches(t.Context(), "acme", w.at(m)); err != nil {
			t.Fatal(err)
		}
		if m == 50 {
			w.want(t, "stale after 50 minutes", stale)
		}
	}
	w.want(t, "stale after 90 minutes", stale, "access-1")
	addresses := `SELECT host(ip) AS a FROM bindings WHERE closed_at IS NULL ORDER BY 1`
	w.want(t, "whose addresses are left", addresses, "192.0.2.1")
	w.want(t, "what it said still stands", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
	w.one(t, i, n.read(t, w, w.at(100), "access-1")...)
	w.want(t, "stale when it's back", stale)
	w.want(t, "whose addresses there are when it's back", addresses, "192.0.2.1", "192.0.2.2")
	w.want(t, "the news", news, "device.stale "+n.boxes["access-1"].mac(0), "device.returned "+n.boxes["access-1"].mac(0))
}

func TestIntegrationPollsAreChecked(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	cycle := n.read(t, w, w.at(0), "core-1")
	const add = `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'core-1', 'core-1', '192.0.2.1', 'hq', 'lan', `
	for what, prepare := range map[string]string{
		"a device that nobody added": `SELECT 1`, "another eye's device": add + `'west')`, "a device that nobody polls": add + `NULL)`,
	} {
		w.exec(t, `DELETE FROM infrastructure_devices`)
		w.exec(t, prepare)
		if d := w.deliver(t, i, cycle[0])[0]; reasonOf(d.refused) != ReasonUnassigned {
			t.Errorf("%s: %v", what, d.refused)
		}
	}
	w.want(t, "what's left of it", `SELECT count(*) AS a FROM infrastructure_snapshots`, "0")
}

// Property: once a network is known, it doesn't matter in which order the readings come in,
// or in which batches: every host is found where it really is, and the record of the
// forwarding tables is the same.
func TestIntegrationPropertyReadingsInAnyOrder(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 0)
	for seed := first; seed < first+number(t, seedRounds, 2); seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 1))
			a, b, n := newWorld(t), newWorld(t), office()
			b.start = a.start
			n.boxes["plastic"] = &box{name: "plastic", number: 9}
			for _, name := range []string{"core-1", "access-1"} {
				n.boxes[name].cisco, n.boxes[name].names = r.IntN(2) == 0, map[int]string{}
			}
			n.connect("access-1", 4, "plastic", 1)
			known := n.read(t, a, a.at(0), "core-1", "access-1")
			var later []*envelopev1.Envelope
			macs := []string{pc, pc2, pc3, printer, desk}
			for cycle := range 6 {
				for range 2 {
					n.plug(macs[r.IntN(len(macs))], []string{"core-1", "access-1", "plastic"}[r.IntN(3)], 2+r.IntN(2), []int{30, 40}[r.IntN(2)])
				}
				if r.IntN(3) == 0 { // somebody gives a port another name
					n.boxes[[]string{"core-1", "access-1"}[r.IntN(2)]].names[1+r.IntN(8)] = fmt.Sprint("Room ", cycle)
				}
				later = append(later, only(n.read(t, a, a.at(float64(5*cycle+5)), "core-1", "access-1"), fdb, lldp, interfaces)...)
			}
			mixed := clone(later)
			r.Shuffle(len(mixed), func(i, j int) { mixed[i], mixed[j] = mixed[j], mixed[i] })
			var really []string
			for mac, h := range n.hosts {
				at := h.box + ":" + n.boxes[h.box].portName(h.port)
				if h.box == "plastic" {
					at = "access-1:" + n.boxes["access-1"].portName(4)
				}
				really = append(really, fmt.Sprintf("%s %d %s here", mac, h.vlan, at))
			}
			slices.Sort(really)
			var got [2][]string
			for x, w := range []*world{a, b} {
				i := w.ingest(t, Config{})
				n.register(t, w, "core-1", "access-1")
				w.deliver(t, i, clone(known)...)
				if x == 0 {
					w.one(t, i, later...)
				} else {
					for len(mixed) > 0 {
						size := min(1+r.IntN(4), len(mixed))
						w.deliver(t, i, mixed[:size]...)
						mixed = mixed[size:]
					}
				}
				if err := i.reviewSwitches(t.Context(), "acme", w.at(60)); err != nil {
					t.Fatal(err)
				}
				w.want(t, fmt.Sprintf("seed %d, order %d: where everyone is", seed, x), `SELECT * FROM (`+whereEveryoneIs+`) l WHERE d = 'here'`, really...)
				// One that went back to an earlier VLAN on the same port could as well be in both.
				w.want(t, fmt.Sprintf("seed %d, order %d: who's elsewhere too", seed, x), `SELECT q.mac AS a, q.vlan AS b, q.port AS c FROM locations q
					JOIN locations l ON l.mac = q.mac AND l.current WHERE NOT q.current AND (q.infrastructure_device_id, q.port) <> (l.infrastructure_device_id, l.port)`)
				got[x] = slices.Concat(w.query(t, whereEveryoneIs), w.query(t, whatPortsAre), w.query(t, `SELECT infrastructure_device_id AS a, mac AS b, vlan AS c, port AS d, first_at AS e, last_at AS f FROM forwarding_runs ORDER BY 1, 2, 3, 4, 5`))
			}
			sameFacts(t, fmt.Sprintf("seed %d, in another order", seed), got[0], got[1])
		})
	}
}

// An entry that's still there lasts until its own table was read last. A switch can have a table for
// each VLAN, and they aren't read at the same time.
func TestIntegrationEntriesLastUntilTheirOwnReading(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, site_id, address_space_id, address, poller_eye_id)
		VALUES ('acme', 'sw1', 'Core', 'hq', 'lan', '192.0.2.250', 'east'), ('acme', 'sw2', 'Attic', 'hq', 'lan', '192.0.2.251', 'east')`)
	for _, r := range []struct {
		device, vlan string
		minute       float64
	}{{"sw1", "vlan 10", 0}, {"sw1", "vlan 10", 5}, {"sw1", "vlan 20", 0}, {"sw1", "vlan 20", 15}, {"sw2", "", 60}} {
		w.exec(t, `INSERT INTO forwarding_polls (org_id, infrastructure_device_id, context, polled_at, received_at) VALUES ('acme', $1, $2, $3, $3)`, r.device, r.vlan, w.at(r.minute))
	}
	const entry = `INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at, last_at) VALUES ('acme', 'sw1', $1, $2, $3, '0/1', $4, $5)`
	w.exec(t, entry, "vlan 10", pc, 10, w.at(0), nil)
	w.exec(t, entry, "vlan 20", pc, 20, w.at(0), w.at(5))
	w.exec(t, entry, "vlan 20", pc2, 20, w.at(0), nil)
	if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		s := newSwitches(tx, "acme", &network{}, i.engine, nil)
		list, err := s.loadRuns(ctx, `r.mac = ANY($2::macaddr[])`, []string{pc, pc2})
		var got []string
		for _, r := range list {
			got = append(got, fmt.Sprintf("%v in VLAN %d until %v, read at %v: %v", r.MAC, r.VLAN, r.Last.Sub(w.at(0)), r.Polled.Sub(w.at(0)), r.Current))
		}
		slices.Sort(got)
		sameFacts(t, "the entries", []string{pc + " in VLAN 10 until 5m0s, read at 5m0s: true", pc + " in VLAN 20 until 5m0s, read at 15m0s: false", pc2 + " in VLAN 20 until 15m0s, read at 15m0s: true"}, got)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Each run counts once, even if two interfaces list the same MAC. A MAC
// owned by another device is excluded, but an unassigned one still counts.
func TestIntegrationCarriedRuns(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
		VALUES ('acme','switch',1,'infrastructure','active',$1,false,'hq',$1,$1,$1), ('acme','other',1,'mac','active',$1,false,'hq',$1,$1,$1)`, w.at(0))
	w.exec(t, `INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,site_id,address_space_id,address,poller_eye_id,device_id)
		VALUES ('acme','sw1','Core','hq','lan','192.0.2.250','east',NULL),
		       ('acme','sw2','Attic','hq','lan','192.0.2.251','east','switch'),
		       ('acme','sw3','Old','hq','lan','192.0.2.252','east',NULL)`)
	w.exec(t, `UPDATE infrastructure_devices SET displaced_at=$1 WHERE org_id='acme' AND infrastructure_device_id='sw3'`, w.at(1))
	w.exec(t, `INSERT INTO infrastructure_interfaces (org_id,infrastructure_device_id,name,if_index,if_type,physical,mac)
		VALUES ('acme','sw2','p1',1,6,true,$1), ('acme','sw2','p2',2,6,true,$1),
		       ('acme','sw2','p3',3,6,true,$2), ('acme','sw2','p4',4,6,true,$3), ('acme','sw2','p5',5,6,true,NULL)`, macA, macB, macC)
	w.exec(t, `INSERT INTO device_macs (org_id,mac,address_space_id,device_id)
		VALUES ('acme',$1,'','switch'), ('acme',$1,'lab','other'), ('acme',$2,'','other')`, macA, macC)
	w.exec(t, `INSERT INTO forwarding_polls (org_id,infrastructure_device_id,context,polled_at,received_at)
		SELECT 'acme',id,'main',$1,$1 FROM unnest(ARRAY['sw1','sw2','sw3']) id`, w.at(10))
	w.exec(t, `INSERT INTO forwarding_runs (org_id,infrastructure_device_id,context,mac,vlan,port,first_at,last_at)
		SELECT 'acme',id,'main',mac,10,'p1',$2,NULL FROM unnest(ARRAY['sw1','sw2','sw3']) id CROSS JOIN unnest($1::macaddr[]) mac`,
		[]string{macA, macB, macC, macR}, w.at(0))
	w.exec(t, `INSERT INTO forwarding_runs (org_id,infrastructure_device_id,context,mac,vlan,port,first_at,last_at)
		VALUES ('acme','sw1','main',$1,10,'p2',$2,$3), ('acme','sw1','unread',$1,20,'p3',$2,NULL)`, macA, w.at(0), w.at(4))
	if err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		s := newSwitches(tx, "acme", &network{}, i.engine, nil)
		if list, err := s.carriedRuns(ctx, nil); err != nil || len(list) != 0 {
			t.Fatalf("empty selection got %v, %v", list, err)
		}
		list, err := s.carriedRuns(ctx, []string{"sw1", "sw3", "sw1"})
		if err != nil {
			return err
		}
		var got []string
		for _, r := range list {
			got = append(got, fmt.Sprintf("%s %v %s %v %v", r.Device, r.MAC, r.Port, r.Last.Sub(w.at(0)), r.Current))
		}
		slices.Sort(got)
		sameFacts(t, "carried entries", []string{"sw1 " + macA + " p1 10m0s true", "sw1 " + macA + " p2 4m0s false", "sw1 " + macB + " p1 10m0s true"}, got)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
