//go:build integration

package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	guestPhone  = "da:a1:19:00:00:01"
	guestPhone2 = "da:a1:19:00:00:02"
)

// guests adds a network for guests to a world, 203.0.113.0/24 on east's vlan50, which nobody has marked yet. Both of
// east's networks have been swept before the story begins, so that whatever turns up is news.
func (w *world) guests(t testing.TB, i *Ingest) {
	t.Helper()
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'guests', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan50')`)
	w.exec(t, `UPDATE ranges SET sweep_every = '30 minutes' WHERE range_id IN ('office', 'guests')`)
	w.one(t, i, w.sweep(w.at(-60)), w.sweepGuests(w.at(-60)))
}

// guestRouter answers when nobody else does. A sweep that nobody answers proves nothing.
const guestRouter = "02:00:5e:32:00:01"

// guestsSwept are sweeps of the guests' network after which nobody has an address there but its router.
func (w *world) guestsSwept(minute float64) []*envelopev1.Envelope {
	const router = guestRouter + " 203.0.113.1"
	return []*envelopev1.Envelope{w.sweepGuests(w.at(minute), router), w.sweepGuests(w.at(minute+30), router), w.sweepGuests(w.at(minute+60), router)}
}

// sweepGuests is a sweep of the guests' network that these answer: "mac ip".
func (w *world) sweepGuests(at time.Time, pairs ...string) *envelopev1.Envelope {
	target := rangeTarget("guests", "203.0.113.0/24")
	target.GetRange().InterfaceName = proto.String("vlan50")
	return w.run("east", at, envelopev1.Method_METHOD_ARP_SWEEP, target, func(c *envelopev1.SnapshotChunk) {
		rows := &envelopev1.ArpSweepRows{}
		for _, p := range pairs {
			mac, ip, _ := strings.Cut(p, " ")
			rows.Rows = append(rows.Rows, &envelopev1.ArpSweepRow{Ip: addr(ip), Mac: hw(mac), RepliedAt: timestamppb.New(at.Add(time.Second))})
		}
		c.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: rows}
	})
}

func (w *world) mark(t testing.TB, id, cidr, vlans string, at time.Time) {
	t.Helper()
	w.exec(t, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, marked_at) VALUES ('acme', $1, 'lan', $2::text::cidr, $3::text::integer[], $4)`, id, cidr, vlans, at)
}

const (
	whoVisits = `SELECT m.mac AS a, CASE WHEN d.visitor_since IS NOT NULL THEN 'visitor' ELSE 'ours' END AS b, CASE WHEN d.joined_at IS NOT NULL THEN 'joined' ELSE '' END AS c
		FROM device_macs m JOIN devices d USING (org_id, device_id) ORDER BY 1`
	loud  = `SELECT type AS a, (SELECT min(m.mac::text) FROM device_macs m WHERE m.device_id = e.device_id) AS b FROM events e WHERE NOT baseline ORDER BY occurred_at, 1, 2`
	quiet = `SELECT type AS a, count(*) AS b FROM events WHERE baseline GROUP BY 1 ORDER BY 1`
)

func TestIntegrationVisitors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))

	w.one(t, i, on("vlan50", w.arp(w.at(0), guestPhone, "203.0.113.20")), w.arp(w.at(0), macA, "192.0.2.10"))
	w.want(t, "who visits", whoVisits, macA+" ours ", guestPhone+" visitor ")
	w.want(t, "what people hear", loud, "device.new "+macA)

	// Another address, and one that's in no network, which only the interface tells about.
	w.one(t, i, on("vlan50", w.arp(w.at(40), guestPhone, "203.0.113.21")), on("vlan50", w.nd(w.at(41), guestPhone, "2001:db8:50::7")))
	w.want(t, "who visits after that", whoVisits, macA+" ours ", guestPhone+" visitor ")
	w.want(t, "where its addresses are", `SELECT host(ip) AS a, visitor_network_id AS b FROM bindings WHERE closed_at IS NULL ORDER BY ip`, "192.0.2.10 ", "203.0.113.20 v1", "203.0.113.21 v1", "2001:db8:50::7 v1")
	w.want(t, "what people hear after that", loud, "device.new "+macA)
	w.want(t, "what's kept to ourselves", quiet, "device.ip_changed 1", "device.new 1")

	// One of ours on the guests' network is still ours.
	w.one(t, i, on("vlan50", w.arp(w.at(50), macA, "203.0.113.30")))
	// And the visitor's first time in the office is news.
	w.one(t, i, w.arp(w.at(60), guestPhone, "192.0.2.77"))
	w.want(t, "who visits in the end", whoVisits, macA+" ours ", guestPhone+" ours joined")
	w.want(t, "what people hear in the end", loud, "device.new "+macA, "device.ip_changed "+macA, "device.ip_changed "+guestPhone, "device.new "+guestPhone)
	if since := w.lastEvent(t, "device.new").GetDeviceNew().GetVisitorSince().AsTime(); !since.Equal(w.at(0)) {
		t.Errorf("the event says that it was a visitor since %v, want %v", since, w.at(0))
	}
}

// A switch has a host in its table before anybody knows an address of it.
func TestIntegrationVisitorsBySwitch(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.plug(guestPhone, "access-1", 3, 50)
	n.plug(macA, "access-1", 4, 30)
	w.one(t, i, n.read(t, w, w.at(15), "core-1", "access-1")...)
	const new = `SELECT m.mac AS a, d.visitor_since IS NOT NULL AS b, d.unplaced AS c FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac IN ('` + guestPhone + `', '` + guestPhone2 + `', '` + macA + `', '` + macB + `') ORDER BY 1`
	w.want(t, "who visits", new, macA+" false false", guestPhone+" true false")
	w.want(t, "what people hear", loud, "device.new "+macA, "device.new_on_port "+macA)

	// Once there's a network whose VLANs nobody has entered, an unknown one can be that one's. The first address tells.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'lounge', 'hq', 'lan', 'east', 'attached', '198.18.0.0/24', 'vlan60')`)
	w.mark(t, "v2", "198.18.0.0/24", "{}", w.at(20))
	n.plug(guestPhone2, "access-1", 5, 60)
	n.plug(macB, "access-1", 6, 30)
	w.one(t, i, n.read(t, w, w.at(30), "core-1", "access-1")...)
	w.want(t, "who can't be told yet", new, macA+" false false", macB+" false true", guestPhone+" true false", guestPhone2+" false true")
	w.want(t, "nobody hears of them yet", loud, "device.new "+macA, "device.new_on_port "+macA)
	w.one(t, i, w.arp(w.at(31), macB, "192.0.2.11"), on("vlan60", w.arp(w.at(31), guestPhone2, "198.18.0.9")))
	w.want(t, "who can now", new, macA+" false false", macB+" false false", guestPhone+" true false", guestPhone2+" true false")
	w.want(t, "what people hear then", loud, "device.new "+macA, "device.new_on_port "+macA, "device.new "+macB)

	// If nothing ever tells, it's one like all the others after a while. Whoever doesn't show where it is can't stay quiet.
	n.plug(macC, "access-1", 6, 60)
	w.one(t, i, n.read(t, w, w.at(45), "core-1", "access-1")...)
	for _, c := range []struct {
		at   float64
		want []string
	}{{59, nil}, {61, []string{"device.new " + macC}}, {90, []string{"device.new " + macC}}} {
		if err := i.tellUnsure(t.Context(), "acme", w.at(c.at)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("who's told of after %v minutes", c.at), `SELECT * FROM (`+loud+`) x WHERE b = '`+macC+`'`, c.want...)
	}
	w.one(t, i, on("vlan60", w.arp(w.at(95), macC, "198.18.0.12")))
	w.want(t, "who visits after that", `SELECT visitor_since IS NOT NULL AS a FROM devices JOIN device_macs USING (org_id, device_id) WHERE mac = '`+macC+`'`, "false")
}

// What somebody has decided about keeps its voice.
func TestIntegrationVisitorsWhoAreKnown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, on("vlan50", w.arp(w.at(0), macA, "203.0.113.20")), on("vlan50", w.arp(w.at(0), macB, "203.0.113.21")))
	w.exec(t, `UPDATE devices SET known = true WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr)`, macA)
	w.one(t, i, on("vlan50", w.arp(w.at(40), macA, "203.0.113.30")), on("vlan50", w.arp(w.at(40), macB, "203.0.113.31")))
	w.want(t, "what people hear", loud, "device.ip_changed "+macA)

	// It's no news to anybody that the one that they know exists.
	w.one(t, i, w.arp(w.at(60), macA, "192.0.2.20"), w.arp(w.at(60), macB, "192.0.2.21"))
	w.want(t, "who's new", `SELECT (SELECT min(m.mac::text) FROM device_macs m WHERE m.device_id = e.device_id) AS a FROM events e WHERE NOT baseline AND type = 'device.new'`, macB)
}

// A conflict is one whoever is behind it.
func TestIntegrationVisitorsInConflict(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, on("vlan50", w.arp(w.at(0), macA, "203.0.113.20")))
	id := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = '`+macA+`'`)[0]
	if err := i.store.Update(t.Context(), identity.OrgID("acme"), func(_ context.Context, tx *inventory.Tx) error {
		at := timestamppb.New(w.at(1))
		tx.Event(&eventsv1.Event{OccurredAt: at, DeviceId: &id, Detail: &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{AddressSpaceId: "lan", Ip: addr("203.0.113.20")}}})
		tx.Event(&eventsv1.Event{OccurredAt: at, DeviceId: &id, Detail: &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{}}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what people hear", loud, "device.ip_conflict "+macA)
	w.want(t, "and it's the same on the bus", `SELECT subject AS a FROM outbox WHERE subject LIKE '%opened'`, "evt.acme.service.opened")
	if ev := w.lastEvent(t, "service.opened"); !ev.GetVisitor() || !ev.GetBaseline() {
		t.Errorf("a service on a visitor: %v", ev)
	}
}

func TestIntegrationVisitorsAreHiddenAfterADay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, w.sweepGuests(w.at(0), macA+" 203.0.113.20", macB+" 203.0.113.21"), w.arp(w.at(0), macC, "192.0.2.12"))
	w.exec(t, `INSERT INTO enrichment_settings (org_id, device_id, off) SELECT 'acme', device_id, true FROM device_macs WHERE mac = '`+macB+`'`)
	const statuses = `SELECT m.mac AS a, d.status AS b FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac <> '` + guestRouter + `' ORDER BY 1`
	w.one(t, i, w.guestsSwept(60)...)
	if err := i.expireDevices(t.Context(), "acme", w.at(24*60-1)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "before the day is over", statuses, macA+" active", macB+" active", macC+" active")
	if err := i.expireDevices(t.Context(), "acme", w.at(24*60+1)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "after it", statuses, macA+" retired", macB+" active", macC+" active")
}

// A visitor that has left is hidden long before a switch's entries about it are forgotten. It had one location, however
// often anybody looks, and gets a new one when it comes back.
func TestIntegrationHiddenVisitorsHaveNoLocation(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.plug(guestPhone, "access-1", 3, 50)
	n.plug(guestPhone2, "access-1", 4, 50)
	w.one(t, i, n.read(t, w, w.at(15), "core-1", "access-1")...)
	n.plug(guestPhone2, "core-1", 2, 50) // it has been on two switches
	w.one(t, i, n.read(t, w, w.at(30), "core-1", "access-1")...)
	delete(n.hosts, guestPhone)
	delete(n.hosts, guestPhone2)
	w.one(t, i, n.read(t, w, w.at(45), "core-1", "access-1")...)
	const (
		where = `SELECT mac AS a, infrastructure_device_id AS b, port AS c, current AS d FROM locations WHERE mac IN ('` + guestPhone + `', '` + guestPhone2 + `') ORDER BY 1`
		was   = `SELECT mac AS a, infrastructure_device_id AS b, end_reason AS c, count(*) AS d FROM location_history GROUP BY 1, 2, 3 ORDER BY 1, 2`
	)
	w.want(t, "where they were last", where, guestPhone+" access-1 0/3 false", guestPhone2+" core-1 0/2 false")
	for k := range 4 {
		at := w.at(26*60 + 5*float64(k))
		w.one(t, i, n.read(t, w, at, "core-1", "access-1")...)
		if err := i.tick(t.Context(), at.Add(time.Minute), []step{i.expireDevices, i.reviewSwitches}); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "that they're hidden", `SELECT status AS a, count(*) AS b FROM devices WHERE visitor_since IS NOT NULL GROUP BY 1`, "retired 2")
	w.want(t, "where they are now", where)
	w.want(t, "where they have been", was, guestPhone+" access-1 retired 1", guestPhone2+" access-1 moved 1", guestPhone2+" core-1 retired 1")

	n.plug(guestPhone, "access-1", 3, 50)
	w.one(t, i, n.read(t, w, w.at(27*60), "core-1", "access-1")...)
	w.want(t, "where the one is that has come back", where, guestPhone+" access-1 0/3 true")
}

// A switch that hasn't answered for a day hasn't said that anybody has left. After a week, a visitor is hidden all the
// same. The switch's last word on where it is still stands then, and that's one location and not a new one with every look.
func TestIntegrationHiddenVisitorsOnASilentSwitch(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	// A randomized MAC without confirmation expires independently after a day.
	n.plug(macA, "access-1", 3, 50)
	w.one(t, i, n.read(t, w, w.at(15), "core-1", "access-1")...)
	const day = 24 * 60
	const status = `SELECT status AS a FROM devices WHERE visitor_since IS NOT NULL`
	if err := i.expireDevices(t.Context(), "acme", w.at(2*day)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "that it isn't hidden yet", status, "active")
	for k := range 4 {
		if err := i.tick(t.Context(), w.at(9*day+5*float64(k)), []step{i.expireDevices, i.reviewSwitches}); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "that it's hidden", status, "retired")
	w.want(t, "its history", `SELECT count(*) AS a FROM location_history`, "0")
	delete(n.hosts, macA)
	w.one(t, i, n.read(t, w, w.at(10*day), "core-1", "access-1")...)
	for k := range 3 {
		if err := i.tick(t.Context(), w.at(10*day+5*float64(k)+1), []step{i.reviewSwitches}); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "its history once the switch says that it's gone", `SELECT mac AS a, end_reason AS b, count(*) AS c FROM location_history GROUP BY 1, 2`, macA+" retired 1")
}

// Marking a network makes visitors of those who were only ever there, and taking the mark off makes ordinary devices of
// them again. Nobody hears of either.
func TestIntegrationMarkingANetwork(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.one(t, i, on("vlan50", w.arp(w.at(0), macA, "203.0.113.20")), // a guest
		on("vlan50", w.arp(w.at(0), macB, "203.0.113.21")), w.arp(w.at(40), macB, "192.0.2.21"), // one of ours that was there once
		w.arp(w.at(0), macC, "192.0.2.12"),                 // never there
		on("vlan50", w.arp(w.at(0), macD, "203.0.113.22")), // the TV in the lobby
		on("vlan50", w.arp(w.at(0), macE, "203.0.113.23"))) // a switch has it in another VLAN
	w.exec(t, `UPDATE devices SET known = true WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macD+`')`)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw', 'sw', '192.0.2.250', 'hq', 'lan')`)
	w.exec(t, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		SELECT 'acme', x.mac::macaddr, x.vlan, 'sw', (SELECT device_id FROM device_macs WHERE mac = '`+macC+`'), '1', now(), now(), true FROM (VALUES ('`+macA+`', 50), ('`+macE+`', 30)) x (mac, vlan)`)
	before := w.query(t, `SELECT count(*) AS a FROM events`)
	review := func() {
		t.Helper()
		w.exec(t, `DELETE FROM outbox`)
		if err := i.reviewVisitors(t.Context(), "acme", w.at(100)); err != nil {
			t.Fatal(err)
		}
	}
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(90))
	review()
	w.want(t, "who visits", whoVisits, macA+" visitor ", macB+" ours ", macC+" ours ", macD+" visitor ", macE+" ours ")
	w.want(t, "since when", `SELECT DISTINCT visitor_since = $$`+w.at(90).Format(time.RFC3339)+`$$ AS a FROM devices WHERE visitor_since IS NOT NULL`, "true")
	w.want(t, "who doesn't count as one", `SELECT m.mac AS a FROM device_macs m WHERE is_visitor(m.org_id, m.device_id)`, macA)
	w.want(t, "what's indexed again", `SELECT count(*) AS a FROM outbox WHERE subject LIKE 'idx.%'`, "2")
	review()
	w.want(t, "it's done once", `SELECT count(*) AS a FROM outbox`, "0")

	// A larger one takes its place in one step. Whoever visits goes on doing so, since the same moment.
	w.exec(t, `UPDATE visitor_networks SET removed_at = $1`, w.at(92))
	w.mark(t, "v2", "203.0.0.0/16", "{50}", w.at(92))
	review()
	w.want(t, "who visits in the larger one", whoVisits, macA+" visitor ", macB+" ours ", macC+" ours ", macD+" visitor ", macE+" ours ")
	w.want(t, "since when, in the larger one", `SELECT DISTINCT visitor_since = $$`+w.at(90).Format(time.RFC3339)+`$$ AS a FROM devices WHERE visitor_since IS NOT NULL`, "true")
	w.want(t, "which marks there are", `SELECT visitor_network_id AS a FROM visitor_networks`, "v2")
	w.want(t, "nobody has changed", `SELECT count(*) AS a FROM outbox`, "0")

	w.exec(t, `UPDATE visitor_networks SET removed_at = $1`, w.at(95))
	review()
	w.want(t, "who visits without the mark", whoVisits, macA+" ours ", macB+" ours ", macC+" ours ", macD+" ours ", macE+" ours ")
	w.want(t, "what's left of it", `SELECT visitor_network_id AS a FROM visitor_networks`)
	w.want(t, "who was told", `SELECT count(*) AS a FROM events`, before...)
}

// Ingest and everybody who asks Postgres have to agree about where an address is.
func TestIntegrationWhereAnAddressIs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'big', 'hq', 'lan', 'east', 'attached', '10.50.0.0/16', 'vlan50'), ('acme', 'till', 'hq', 'lan', 'west', 'attached', '10.50.3.0/24', 'vlan51'),
		('acme', 'inner', 'hq', 'lan', 'west', 'attached', '10.50.3.128/25', 'vlan52'), ('acme', 'six', 'hq', 'lan', 'west', 'attached', '2001:db8:50::/64', 'vlan53'),
		('acme', 'half', 'hq', 'lan', 'west', 'attached', '203.0.113.0/24', 'vlan54')`)
	w.mark(t, "v1", "10.50.0.0/16", "{}", w.at(0))
	w.mark(t, "v2", "10.50.3.128/25", "{}", w.at(0))
	w.mark(t, "v3", "2001:db8:50::/48", "{}", w.at(0))
	w.mark(t, "v4", "203.0.113.128/25", "{}", w.at(0))
	w.mark(t, "gone", "192.0.2.0/24", "{}", w.at(0))
	w.exec(t, `UPDATE visitor_networks SET removed_at = now() WHERE visitor_network_id = 'gone'`)
	n, err := loadNetwork(t.Context(), w.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]identity.Place{
		"10.50.1.1": {Visitors: "v1"}, "10.50.3.1": {Visitors: "v1"}, "10.50.3.200": {Visitors: "v2"}, "192.0.2.9": {Ordinary: true},
		"10.51.0.1": {}, "2001:db8:50::1": {Visitors: "v3"}, "2001:db8:51::1": {}, "203.0.113.200": {Visitors: "v4"}, "203.0.113.1": {Ordinary: true},
	} {
		if got := n.placeAt("lan", netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %+v, want %+v", ip, got, want)
		}
		if got := n.placeAt("lab", netip.MustParseAddr(ip)); got != (identity.Place{}) {
			t.Errorf("%s in another address space: %+v", ip, got)
		}
		if got := w.placeInSQL(t, ip); got != want {
			t.Errorf("Postgres has %s: %+v, want %+v", ip, got, want)
		}
	}
	for _, c := range []struct {
		eye, iface, space string
		want              identity.Place
	}{
		{"east", "vlan50", "lan", identity.Place{Visitors: "v1"}}, {"west", "vlan51", "lan", identity.Place{Visitors: "v1"}},
		{"east", "vlan30", "lan", identity.Place{Ordinary: true}}, {"west", "vlan54", "lan", identity.Place{}}, // a part of it is
		{"east", "vlan99", "lan", identity.Place{}}, {"east", "vlan50", "lab", identity.Place{}}, {"west", "vlan50", "lan", identity.Place{}},
	} {
		if got := n.placeOn(c.eye, c.iface, c.space); got != c.want {
			t.Errorf("%s of %s in %s: %+v, want %+v", c.iface, c.eye, c.space, got, c.want)
		}
	}
}

func (w *world) placeInSQL(t testing.TB, ip string) (p identity.Place) {
	t.Helper()
	if err := w.pool.QueryRow(t.Context(), `SELECT coalesce(visitor_network('acme', 'lan', $1::text::inet), ''), ordinary_network('acme', 'lan', $1::text::inet)`, ip).Scan((*string)(&p.Visitors), &p.Ordinary); err != nil {
		t.Fatal(err)
	}
	return p
}

// People mark the IPv4 network. The IPv6 network on the same interface is for visitors then too, whether an eye or only a
// router is there. Ingest and Postgres agree about that as well.
func TestIntegrationIPv6BesideVisitors(t *testing.T) {
	t.Parallel()
	ipv6BesideVisitors(t, 5)
}

func ipv6BesideVisitors(t *testing.T, octet int) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'guests6', 'hq', 'lan', 'east', 'attached', '2001:db8:50::/64', 'vlan50'), ('acme', 'office6', 'hq', 'lan', 'east', 'attached', '2001:db8:30::/64', 'vlan30')`)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'r1', 'r1', '192.0.2.250', 'hq', 'lan')`)
	w.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'r1', 'lan', '203.0.113.1', 1, 24), ('acme', 'r1', 'lan', '2001:db8:51::1', 1, 64), ('acme', 'r1', 'lan', 'fe80::1', 1, 64), -- the guests
		('acme', 'r1', 'lan', '198.51.100.1', 2, 24), ('acme', 'r1', 'lan', '2001:db8:20::1', 2, 64), -- the annex
		('acme', 'r1', 'lan', '10.9.9.1', 3, 24), ('acme', 'r1', 'lan', '2001:db8:99::1', 3, 64), -- a network that nobody has configured
		('acme', 'r1', 'lan', $1::text::inet, 5, 16), ('acme', 'r1', 'lan', '2001:db8:73::1', 5, 64),
        ('acme', 'r1', 'lan', '203.0.113.2', 4, 24), ('acme', 'r1', 'lan', '192.0.2.2', 4, 24), ('acme', 'r1', 'lan', '2001:db8:77::1', 4, 64)`, fmt.Sprintf("10.71.%d.1", octet)) // both
	// An interface with the office and the guests, one where only a part of the network is for guests, and one with two
	// networks for visitors, of which one is scanned.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'six', 'hq', 'lan', 'west', 'attached', '2001:db8:51::/64', 'six'),
        ('acme', 'sixpart', 'hq', 'lan', 'west', 'attached', '2001:db8:73::/64', 'sixpart'),
        ('acme', 'mix4a', 'hq', 'lan', 'west', 'attached', '10.70.1.0/24', 'vlan70'), ('acme', 'mix4b', 'hq', 'lan', 'west', 'attached', '10.70.2.0/24', 'vlan70'), ('acme', 'mix6', 'hq', 'lan', 'west', 'attached', '2001:db8:70::/64', 'vlan70'),
		('acme', 'part4', 'hq', 'lan', 'west', 'attached', '10.71.0.0/16', 'vlan71'), ('acme', 'part6', 'hq', 'lan', 'west', 'attached', '2001:db8:71::/64', 'vlan71'),
		('acme', 'two4a', 'hq', 'lan', 'west', 'attached', '10.72.1.0/24', 'vlan72'), ('acme', 'two4b', 'hq', 'lan', 'west', 'attached', '10.72.2.0/24', 'vlan72'), ('acme', 'two6', 'hq', 'lan', 'west', 'attached', '2001:db8:72::/64', 'vlan72')`)
	w.mark(t, "m1", "10.70.2.0/24", "{70}", w.at(-30))
	w.mark(t, "p1", "10.71.5.0/24", "{71}", w.at(-30))
	w.mark(t, "a-scanned", "10.72.1.0/24", "{72}", w.at(-30))
	w.mark(t, "b-not", "10.72.2.0/24", "{72}", w.at(-30))
	w.exec(t, `UPDATE visitor_networks SET scan = true WHERE visitor_network_id = 'a-scanned'`)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	n, err := loadNetwork(t.Context(), w.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]identity.Place{
		"2001:db8:50::7": {Visitors: "v1"}, "2001:db8:51::7": {Visitors: "v1"}, "2001:db8:30::7": {Ordinary: true}, "2001:db8:20::7": {Ordinary: true},
		"2001:db8:99::7": {}, "2001:db8:77::7": {}, "2001:db8:1::7": {}, "fe80::7": {},
		"2001:db8:73::7": {}, "2001:db8:70::7": {}, "2001:db8:71::7": {}, "2001:db8:72::7": {Visitors: "b-not"},
	} {
		if got := n.placeAt("lan", netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %+v, want %+v", ip, got, want)
		}
		if got := w.placeInSQL(t, ip); got != want {
			t.Errorf("Postgres has %s: %+v, want %+v", ip, got, want)
		}
	}
	for iface, want := range map[string]identity.Place{"six": {Visitors: "v1"}, "sixpart": {}} {
		if got := n.placeOn("west", iface, "lan"); got != want {
			t.Errorf("%s got %+v want %+v", iface, got, want)
		}
	}
	if got := n.placeOn("east", "vlan50", "lan"); got != (identity.Place{Visitors: "v1"}) {
		t.Errorf("the interface with both: %+v", got)
	}

	w.one(t, i, on("vlan50", w.arp(w.at(0), guestPhone, "203.0.113.20")), on("vlan50", w.nd(w.at(1), guestPhone, "2001:db8:50::7")))
	w.want(t, "a guest with an address of each", whoVisits, guestPhone+" visitor ")
	w.one(t, i, w.nd(w.at(2), guestPhone, "2001:db8:30::7"))
	w.want(t, "the same in the office", whoVisits, guestPhone+" ours joined")
}

const (
	macD, macE = "00:00:5e:00:53:0d", "00:00:5e:00:53:0e"
	whoIsWhat  = `SELECT m.mac AS a, CASE WHEN is_visitor(d.org_id, d.device_id) THEN 'visitor' WHEN d.visitor_since IS NOT NULL THEN 'protected' ELSE 'ours' END AS b, d.status AS c
		FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac::text LIKE '00:00:5e:00:53:0_' OR m.mac::text LIKE 'da:%' ORDER BY 1`
)

func (w *world) review(t testing.TB, i *Ingest, minute float64) {
	t.Helper()
	if err := i.reviewVisitors(t.Context(), "acme", w.at(minute)); err != nil {
		t.Fatal(err)
	}
}

// A switch knows many devices that nobody has an address of. A mark with the wrong VLAN takes some of ours for visitors,
// and correcting it, or taking it off, brings them back as if it had never been there.
func TestIntegrationMarkWithAWrongVLAN(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'guests', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan50')`)
	n.plug(macA, "access-1", 3, 30)
	n.plug(guestPhone, "access-1", 4, 50)
	n.plug(macB, "access-1", 5, 30) // this one goes to the guests' Wi-Fi
	n.plug(macC, "access-1", 6, 30) // and this one has left by the time of the mark
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.plug(macB, "access-1", 5, 50)
	delete(n.hosts, macC)
	w.one(t, i, n.read(t, w, w.at(15), "core-1", "access-1")...)
	before := w.query(t, `SELECT count(*) AS a FROM events WHERE NOT baseline`)

	w.mark(t, "v1", "203.0.113.0/24", "{30}", w.at(20))
	w.review(t, i, 21)
	w.want(t, "with the wrong VLAN", whoIsWhat, macA+" visitor active", macB+" ours active", macC+" visitor active", guestPhone+" ours active")
	w.exec(t, `UPDATE visitor_networks SET vlans = '{50}', reviewed_at = NULL`)
	w.review(t, i, 22)
	w.want(t, "with the right one", whoIsWhat, macA+" ours active", macB+" ours active", macC+" ours active", guestPhone+" visitor active")

	// It's wrong again, over the weekend. Whoever is off is hidden after a day.
	w.exec(t, `UPDATE visitor_networks SET vlans = '{30}', reviewed_at = NULL`)
	w.review(t, i, 23)
	delete(n.hosts, macA)
	const monday = 3 * 24 * 60
	w.one(t, i, n.read(t, w, w.at(monday), "core-1", "access-1")...)
	if err := i.expireDevices(t.Context(), "acme", w.at(monday)); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `UPDATE devices SET first_seen = $1, last_seen = $1 WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macC+`')`, w.at(monday-91*24*60))
	w.want(t, "after the weekend", whoIsWhat, macA+" visitor retired", macB+" ours active", macC+" visitor retired", guestPhone+" ours active")
	w.exec(t, `UPDATE visitor_networks SET removed_at = $1`, w.at(monday))
	w.review(t, i, monday+1)
	w.want(t, "without the mark", whoIsWhat, macA+" ours stale", macB+" ours active", macC+" ours retired", guestPhone+" ours active") // the last one would be hidden by now anyway
	w.want(t, "what's left of the mark", `SELECT visitor_network_id AS a FROM visitor_networks`)
	w.want(t, "who was told", `SELECT count(*) AS a FROM events WHERE NOT baseline`, before...)
}

// Whoever was in the office once isn't a visitor, however long ago that was and however it was seen there.
func TestIntegrationAPastVisitToTheOfficeCounts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	for k, m := range []string{macA, macB, macC, macD} {
		w.one(t, i, on("vlan50", w.arp(w.at(0), m, fmt.Sprintf("203.0.113.%d", 20+k))))
	}
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw', 'sw', '192.0.2.250', 'hq', 'lan')`)
	w.exec(t, `INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		SELECT 'acme', x.mac::macaddr, x.vlan, 'sw', 'x', '1', now(), now(), now(), 'moved' FROM (VALUES ('`+macA+`', 50), ('`+macB+`', 30)) x (mac, vlan)`)
	w.exec(t, `UPDATE devices SET joined_at = now() WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macC+`')`) // it had been a visitor of another network
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(10))
	w.review(t, i, 11)
	w.want(t, "who visits", whoIsWhat, macA+" visitor active", macB+" ours active", macC+" ours active", macD+" visitor active")
}

// Somebody may be working on an alert about a device, so a mark doesn't hide that one. But every guest was a new device
// once, and an alert about that is no reason. And nothing that a visitor brings about keeps it quiet in the office.
func TestIntegrationAlertsAndVisitors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	var there []string
	for k, m := range []string{macA, macB, macC, macD, macE} {
		there = append(there, fmt.Sprintf("%s 203.0.113.%d", m, 20+k))
	}
	w.one(t, i, w.sweepGuests(w.at(0), there...))
	alerted := func(id, mac, trigger string, minute float64) {
		t.Helper()
		w.exec(t, `INSERT INTO alerts (org_id, alert_id, type, created_at, content) SELECT 'acme', $1, 'alert', $2, json_build_object('event', json_build_object('trigger', $3::text, 'device', json_build_object('id', device_id)))
			FROM device_macs WHERE mac = $4::text::macaddr`, id, w.at(minute), trigger, mac)
	}
	const day = 24 * 60
	alerted("a", macA, "new_device", 0)
	alerted("b", macB, "new_vuln", -27*day)
	alerted("c", macC, "new_vuln", -31*day)
	w.exec(t, `INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', 's', 'S', 'port:23', 'port:23', true)`)
	w.exec(t, `INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled) VALUES ('acme', 'r', 'R', 's', 'new', true)`)
	w.exec(t, `INSERT INTO alert_rule_matches (org_id, rule_id, device_id, place, told_at) SELECT 'acme', 'r', device_id, '', now() FROM device_macs WHERE mac = '`+macD+`'`)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(10))
	w.review(t, i, 11)
	w.want(t, "after the mark", whoIsWhat, macA+" visitor active", macB+" protected active", macC+" visitor active", macD+" protected active", macE+" visitor active")
	w.one(t, i, w.guestsSwept(60)...)
	if err := i.expireDevices(t.Context(), "acme", w.at(day+1)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "a day later", whoIsWhat, macA+" visitor retired", macB+" protected active", macC+" visitor retired", macD+" protected active", macE+" visitor retired")
	w.exec(t, `UPDATE alert_rule_matches SET gone_at = now()`)
	w.review(t, i, 4*day)
	w.want(t, "once the alert is old and the rule doesn't match", `SELECT count(*) AS a FROM devices WHERE alerted_until IS NOT NULL`, "0")

	// They all go to the office. A person has said of one that it belongs here, and of another whose it is.
	alerted("e", macE, "ip_conflict", 4*day)
	w.review(t, i, 4*day+1)
	w.want(t, "alert after mark", `SELECT count(*) AS a FROM devices WHERE alerted_until IS NOT NULL`, "1")
	w.exec(t, `UPDATE devices SET known = true WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macC+`')`)
	w.exec(t, `UPDATE devices SET notes = 'whose is this?' WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macD+`')`)
	for k, m := range []string{macA, macB, macC, macD, macE} {
		w.one(t, i, w.arp(w.at(float64(5*day+k)), m, fmt.Sprintf("192.0.2.%d", 30+k)))
	}
	w.want(t, "who's announced", `SELECT * FROM (`+loud+`) x WHERE a = 'device.new' AND b <> '`+macR+`' ORDER BY 2`,
		"device.new "+macA, "device.new "+macA, "device.new "+macB, "device.new "+macB, "device.new "+macC, "device.new "+macD, "device.new "+macD, "device.new "+macE, "device.new "+macE)
}

// An eye that's cut off for longer than a day has kept what it saw. As long as nobody has looked, no visitor is hidden,
// and who had which address is known in the end.
func TestIntegrationVisitorsWhileAnEyeIsAway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, w.sweepGuests(w.at(0), macA+" 203.0.113.20"))
	const hour = 60
	if err := i.tick(t.Context(), w.at(26*hour), []step{i.noticeQuiet, i.expireDevices}); err != nil {
		t.Fatal(err)
	}
	w.want(t, "while it's away", whoIsWhat, macA+" visitor active")
	// macA left soon after, and macB got the address.
	w.one(t, i, w.guestsSwept(1*hour)...)
	w.one(t, i, w.sweepGuests(w.at(3*hour), macB+" 203.0.113.20"))
	w.one(t, i, w.guestsSwept(4*hour)...)
	w.want(t, "who had the address", `SELECT m.mac AS a, round(extract(epoch FROM b.opened_at - '`+w.start.Format(time.RFC3339)+`') / 3600) AS b, b.close_reason AS c
		FROM bindings b JOIN device_macs m USING (org_id, device_id) WHERE b.ip = '203.0.113.20' ORDER BY 2`, macA+" 0 absent", macB+" 3 absent") // and not that nobody knows
	if err := i.tick(t.Context(), w.at(28*hour), []step{i.noticeQuiet, i.expireDevices}); err != nil {
		t.Fatal(err)
	}
	w.want(t, "once it has told", whoIsWhat, macA+" visitor retired", macB+" visitor retired")

	// If nobody ever looks again, that has an end too: no eye keeps anything for longer than a week.
	w.one(t, i, w.sweepGuests(w.at(30*hour), macC+" 203.0.113.30"))
	for _, c := range []struct {
		days float64
		want string
	}{{7, "active"}, {9.5, "retired"}} {
		if err := i.expireDevices(t.Context(), "acme", w.at(c.days*24*hour)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("after %v days without the eye", c.days), `SELECT d.status AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+macC+`'`, c.want)
	}
}

func TestIntegrationHiddenVisitorAfterUndo(t *testing.T) {
	t.Parallel()
	for _, legacy := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("legacy=%t/reverse=%t", legacy, reverse), func(t *testing.T) { hiddenVisitorUndo(t, legacy, reverse) })
		}
	}
}
func hiddenVisitorUndo(t *testing.T, legacy, reverse bool) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "v1", "203.0.113.0/24", "{50}", w.at(-30))
	w.one(t, i, w.sweepGuests(w.at(0), macA+" 203.0.113.20"))
	w.one(t, i, w.guestsSwept(60)...)
	const day = 24 * 60
	if err := i.expireDevices(t.Context(), "acme", w.at(day+1)); err != nil {
		t.Fatal(err)
	}
	const state = `SELECT status AS a, visitor_since IS NOT NULL AS b FROM devices JOIN device_macs USING (org_id, device_id) WHERE mac = '` + macA + `'`
	w.want(t, "before the merge", state, "retired true")
	w.one(t, i, w.sweepGuests(w.at(day+2), macB+" 203.0.113.21"))
	a, b := macB, macA
	if reverse {
		a, b = b, a
	}
	undo := w.merges(t, i, a, b, w.at(day+3), legacy)
	w.one(t, i, w.arp(w.at(day+4), macB, "192.0.2.21"))
	undo(w.at(day + 5))
	w.want(t, "after undoing the merge", state, "stale false")
	w.want(t, "both parts remember joining", "SELECT count(*) AS a FROM devices WHERE joined_at IS NOT NULL", "2")
	w.one(t, i, w.arp(w.at(day+4), macA, "192.0.2.20"))
	w.want(t, "late after undo", state, "active false")
}
