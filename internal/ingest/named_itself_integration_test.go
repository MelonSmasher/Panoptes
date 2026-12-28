//go:build integration

package ingest

import (
	"cmp"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// aCore is an EXOS switch that lists only the address that it's read at. Its other addresses are in the names of its interfaces.
type aCore struct {
	*world
	i     *Ingest
	clock time.Time
	// up are the addresses that its interfaces have in their names, and down those of interfaces that are down.
	up, down []string
	// mac is what its interfaces have, and base the MAC of the one that it's read at.
	mac, base string
}

const (
	coreMAC, routedMAC = "02:00:5e:00:01:01", "02:00:5e:77:01:01" // of no kin
	coreKey            = "AAAAthecoresownhostkeyAAAAA"
)

func newCore(t *testing.T, start time.Duration, up ...string) *aCore {
	t.Helper()
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	w := newWorldOn(t, d)
	if start != 0 {
		w.start = time.Now().UTC().Add(-start).Truncate(time.Minute)
	}
	x := &aCore{world: w, clock: w.at(0), up: up, mac: coreMAC, base: coreMAC}
	x.i = w.ingest(t, Config{Now: func() time.Time { return x.clock }})
	office().registerAt(t, w, w.at(-5000), "core-1", "access-1")
	return x
}

func (x *aCore) comes(t *testing.T, minute float64, envs ...*envelopev1.Envelope) {
	t.Helper()
	x.clock = x.at(minute + 1)
	x.one(t, x.i, envs...)
}

// reads has the switch read: what it is, its interfaces and its addresses.
func (x *aCore) reads(t *testing.T, minute float64) {
	t.Helper()
	run := func(after float64, method envelopev1.Method, rows func(*envelopev1.SnapshotChunk)) {
		t.Helper()
		x.comes(t, minute+after, x.run("east", x.at(minute+after), method, gearTarget("core-1"), rows))
	}
	run(0, envelopev1.Method_METHOD_SNMP_SYSTEM, func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{
			SysName: proto.String("core-1"), SysDescr: proto.String("ExtremeXOS (X000-24t) version 30.9.8.7"), SysObjectId: proto.String("1.3.6.1.4.1.1916.2.999")}}
	})
	run(0.1, envelopev1.Method_METHOD_SNMP_INTERFACES, func(c *envelopev1.SnapshotChunk) {
		rows := &envelopev1.SnmpInterfacesRows{}
		add := func(ip, mac string, state envelopev1.InterfaceOperStatus) {
			index := uint32(101 + len(rows.GetInterfaces())) //nolint:gosec // a few
			rows.Interfaces = append(rows.Interfaces, &envelopev1.InterfaceRow{IfIndex: index, IfName: proto.String("v" + ip + " rtif(" + ip + "/24)"), IfType: proto.Uint32(136), Mac: hw(mac), OperStatus: state.Enum()})
		}
		add("192.0.2.1", x.base, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP)
		for _, ip := range x.up {
			add(ip, x.mac, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP)
		}
		for _, ip := range x.down {
			add(ip, x.mac, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN)
		}
		c.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: rows}
	})
	run(0.2, envelopev1.Method_METHOD_SNMP_ADDRESSES, func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{Addresses: []*envelopev1.InterfaceAddressRow{{Ip: addr("192.0.2.1"), IfIndex: 101, PrefixLength: proto.Uint32(24)}}}}
	})
}

// In a network where no eye is, each address of a switch that answers is a device without a MAC. If the switch says in two readings that one is its
// own, and nobody speaks against it, it is.
func TestIntegrationAddressesInNamesAreTheSwitch(t *testing.T) {
	t.Parallel()
	const elses = "BBBBsomebodyelsesBBBBBBBBBB"
	at := func(change func(*answering)) *answering {
		a := answering{engine: engineWith(coreMAC), key: coreKey, boots: 3, started: -1000, at: 6}
		change(&a)
		return &a
	}
	same := at(func(*answering) {})
	put := func(sql string) string {
		return `WITH x AS (SELECT device_id FROM public.bindings WHERE org_id = 'acme' AND host(ip) = '` + behindAt + `' AND closed_at IS NULL) ` + sql
	}
	for name, tt := range map[string]struct {
		down   bool
		before string     // what else there is
		there  *answering // what a worker has found at that address
		polled *answering // and where the switch is read
		one    bool
		key    string
	}{
		"nobody has looked there":            {one: true},
		"the same host key":                  {there: at(func(a *answering) { a.engine = "" }), polled: same, one: true, key: "SHA256:" + coreKey},
		"nothing that can be compared":       {there: same, one: true},
		"another host key":                   {there: at(func(a *answering) { a.engine, a.key = "", elses }), polled: same},
		"another engine":                     {there: at(func(a *answering) { a.engine, a.key, a.started = engineWith(printer), "", 0 }), polled: same},
		"the same key with another engine":   {there: at(func(a *answering) { a.engine, a.started = engineWith(printer), 0 }), polled: same},
		"the VLAN is down":                   {down: true},
		"another switch says the same":       {before: `INSERT INTO infrastructure_named_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'access-1', 'lan', '` + behindAt + `', 7, 24)`},
		"another switch lists it":            {before: `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'access-1', 'lan', '` + behindAt + `', 7)`},
		"another switch is read there":       {before: `UPDATE infrastructure_devices SET address = '` + behindAt + `' WHERE infrastructure_device_id = 'access-1'`},
		"somebody else was seen there":       {before: `INSERT INTO sightings (org_id, address_space_id, ip, mac, seen_at) VALUES ('acme', 'lan', '` + behindAt + `', '` + macB + `', now() - interval '20 days')`},
		"somebody else was seen a while ago": {before: `INSERT INTO sightings (org_id, address_space_id, ip, mac, seen_at) VALUES ('acme', 'lan', '` + behindAt + `', '` + macB + `', now() - interval '40 days')`, one: true},
		"it has a name of its own":           {before: put(`INSERT INTO public.device_names (org_id, device_id, source, address_space_id, name, reporter, first_seen, last_seen) SELECT 'acme', device_id, 'mdns', 'lan', 'attic', 'east', now(), now() FROM x`)},
		"it goes by the switch's name":       {before: put(`INSERT INTO public.device_names (org_id, device_id, source, address_space_id, name, reporter, first_seen, last_seen) SELECT 'acme', device_id, 'mdns', 'lan', 'core-1.example.org', 'east', now(), now() FROM x`), one: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newCore(t, 0, behindAt)
			if tt.down {
				x.up, x.down = nil, x.up
			}
			x.comes(t, 1, x.answers(x.at(1), behindAt))
			x.reads(t, 5)
			if tt.before != "" {
				x.exec(t, tt.before)
			}
			if tt.there != nil {
				x.finds(t, behindAt, *tt.there)
			}
			if tt.polled != nil {
				x.finds(t, "192.0.2.1", *tt.polled)
			}
			x.want(t, "after one reading", whoIsBehind, "provisional active")
			x.reads(t, 35)
			if !tt.one {
				x.reads(t, 65)
				x.want(t, "who's there", whoIsBehind, "provisional active")
				x.want(t, "decisions", decisions, "0")
				return
			}
			x.want(t, "who's there", whoIsBehind, "infrastructure active")
			x.want(t, "why", `SELECT because ->> 'named' AS a, coalesce(because ->> 'host_key', 'no key') AS b, because ? 'mac' AS c, record IS NOT NULL AS d FROM device_decisions`, "true "+cmp.Or(tt.key, "no key")+" false true")
			// It answers again without a MAC, and its names are gone for a while. It stays the switch.
			x.comes(t, 70, x.answers(x.at(70), behindAt))
			x.up, x.down = nil, nil
			x.reads(t, 95)
			x.reads(t, 125)
			x.want(t, "who's there when the names are gone", whoIsBehind, "infrastructure active")
			x.want(t, "devices without a MAC", `SELECT count(*) AS a FROM devices WHERE kind = 'provisional' AND status = 'active'`, "0")
		})
	}
}

// A hundred addresses don't make a hundred messages, and nothing that people have said about one of them is lost.
func TestIntegrationManyAddressesInNames(t *testing.T) {
	t.Parallel()
	var ips []string
	for n := range 12 {
		ips = append(ips, fmt.Sprintf("198.51.100.%d", 9+n))
	}
	x := newCore(t, 0, ips...)
	x.comes(t, 1, x.answers(x.at(1), ips...))
	const first = `(SELECT device_id FROM public.bindings WHERE org_id = 'acme' AND host(ip) = '198.51.100.9' AND closed_at IS NULL)`
	const left = `SELECT count(*) AS a FROM devices WHERE kind = 'provisional' AND status = 'active'`
	x.reads(t, 5)
	x.want(t, "devices without a MAC after one reading", left, "12")
	x.exec(t, `INSERT INTO public.device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ('acme', `+first+`, 'user', 'Way out', '', now(), now())`)
	x.exec(t, `INSERT INTO public.device_tags (org_id, device_id, tag) VALUES ('acme', `+first+`, 'critical')`)
	x.exec(t, `UPDATE public.devices SET notes = 'Ask the provider' WHERE org_id = 'acme' AND device_id = `+first)
	since := x.query(t, `SELECT opened_at::text AS a FROM bindings WHERE host(ip) = '198.51.100.9'`)[0]
	x.reads(t, 35)
	x.want(t, "after two, with so many for each table", left, fmt.Sprint(12-2*maxItself))
	x.reads(t, 65)
	x.want(t, "after three", left, "0")
	x.want(t, "what people hear of", `SELECT type AS a, count(*) AS b FROM events WHERE type = 'device.merged' AND NOT baseline GROUP BY 1`)
	x.want(t, "what the timeline has", `SELECT count(*) AS a FROM events WHERE type = 'device.merged' AND baseline`, "12")
	x.want(t, "what people have said", `SELECT d.notes AS a, (SELECT string_agg(tag, ',') FROM device_tags t WHERE t.device_id = d.device_id) AS b, (SELECT string_agg(name, ',') FROM device_names n WHERE n.device_id = d.device_id AND n.source = 'user') AS c
		FROM devices d JOIN infrastructure_devices i USING (device_id) WHERE i.infrastructure_device_id = 'core-1'`, "Ask the provider critical Way out")
	x.want(t, "since when it has had the address", `SELECT opened_at::text AS a FROM bindings b JOIN infrastructure_devices i USING (org_id, device_id) WHERE host(b.ip) = '198.51.100.9' AND b.closed_at IS NULL`, since)
}

// Something else turns out to be at such an address. It leaves the switch, and the switch's word alone doesn't bring it back.
func TestIntegrationSomethingElseAtAnAddressInAName(t *testing.T) {
	t.Parallel()
	x := newCore(t, 0, behindAt)
	is := answering{engine: engineWith(coreMAC), key: coreKey, boots: 3, started: -1000}
	x.comes(t, 1, x.answers(x.at(1), behindAt))
	x.reads(t, 5)
	x.reads(t, 35)
	x.want(t, "at first", whoIsBehind, "infrastructure active")
	x.finds(t, behindAt, answering{key: "BBBBsomebodyelsesBBBBBBBBBB", at: 40})
	x.finds(t, "192.0.2.1", is.but(func(a *answering) { a.at = 41 }))
	x.reads(t, 65)
	x.want(t, "after a look", whoIsBehind)
	x.comes(t, 70, x.answers(x.at(70), behindAt))
	x.reads(t, 95)
	x.reads(t, 125)
	x.want(t, "whoever answers then", whoIsBehind, "provisional active")
	// A look finds the switch there again.
	x.finds(t, behindAt, is.but(func(a *answering) { a.at = 126 }))
	x.reads(t, 155)
	x.want(t, "after the switch was found there", whoIsBehind, "infrastructure active")
}

// The names were stored by the version before, which didn't know since when an interface is up. Nothing about the switch changes after that.
func TestIntegrationNamesFromTheVersionBefore(t *testing.T) {
	t.Parallel()
	x := newCore(t, 0, behindAt)
	x.comes(t, 1, x.answers(x.at(1), behindAt))
	x.reads(t, 5)
	x.exec(t, `UPDATE infrastructure_named_addresses SET up_since = NULL`)
	x.reads(t, 35)
	x.want(t, "after the first reading with this version", whoIsBehind, "provisional active")
	x.reads(t, 65)
	x.want(t, "after the second", whoIsBehind, "infrastructure active")
}

// The switch is silent at such an address for long, more than once. It's the switch again each time, and that's no news to anybody.
func TestIntegrationASilentAddressInAName(t *testing.T) {
	t.Parallel()
	x := newCore(t, 0, behindAt)
	x.comes(t, 1, x.answers(x.at(1), behindAt))
	x.reads(t, 5)
	x.reads(t, 35)
	x.want(t, "at first", whoIsBehind, "infrastructure active")
	for _, from := range []float64{100, 300, 500} {
		x.exec(t, `UPDATE public.bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1::timestamptz + interval '8 days' WHERE host(ip) = '`+behindAt+`' AND closed_at IS NULL`, x.at(from-50))
		x.comes(t, from, x.answers(x.at(from), behindAt))
		x.comes(t, from+60, x.answers(x.at(from+60), behindAt))
		x.want(t, "who answers after a silence", whoIsBehind, "provisional active")
		x.reads(t, from+65)
		x.want(t, "who's there after a reading", whoIsBehind, "infrastructure active")
		x.want(t, "what stands of it", standing, "1")
	}
	x.want(t, "how often people have heard of it since the first day", `SELECT count(*) AS a FROM events WHERE type IN ('device.new', 'device.merged') AND NOT baseline AND occurred_at > $$`+x.at(50).Format(time.RFC3339)+`$$`, "0")
}

// Somebody undoes it on a page. Then it isn't done again.
func TestIntegrationUndoingAnAddressInAName(t *testing.T) {
	t.Parallel()
	x := newCore(t, 100*time.Minute, behindAt) // the page goes by the real clock, so the story has to end right now
	x.comes(t, 1, x.answers(x.at(1), behindAt))
	x.reads(t, 5)
	x.reads(t, 35)
	x.want(t, "at first", whoIsBehind, "infrastructure active")
	client, url := x.signsIn(t)
	id := x.query(t, `SELECT decision_id AS a FROM device_decisions`)[0]
	if _, err := apiv1connect.NewSameDeviceServiceClient(client, url).UndoDecision(t.Context(), connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: id})); err != nil {
		t.Fatal(err)
	}
	x.want(t, "after undoing it", whoIsBehind, "provisional active")
	x.reads(t, 98.1)
	x.reads(t, 98.6)
	x.want(t, "after two more readings", whoIsBehind, "provisional active")
}

// An eye has seen one of the switch's own MACs at such an address, and that MAC is known as a host.
func TestIntegrationASecondRecordOfTheSwitch(t *testing.T) {
	t.Parallel()
	const at = "192.0.2.130"
	const whose = `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '` + routedMAC + `'`
	// The switch has been read for days when that MAC turns up, and more than two hours later, it's on its interfaces.
	old := func(t *testing.T) *aCore {
		t.Helper()
		x := newCore(t, 0)
		x.reads(t, 1)
		x.exec(t, `UPDATE infrastructure_state SET interfaces_first_at = interfaces_first_at - interval '3 days' WHERE infrastructure_device_id = 'core-1'`)
		x.comes(t, 5, x.arp(x.at(5), routedMAC, at))
		x.want(t, "whose it is at first", whose, "mac")
		x.mac = routedMAC
		return x
	}
	t.Run("the VLAN is up", func(t *testing.T) {
		t.Parallel()
		x := old(t)
		x.up = []string{at}
		x.reads(t, 200)
		x.want(t, "after one reading", whose, "mac")
		x.reads(t, 230)
		x.want(t, "after two", whose, "infrastructure")
		x.want(t, "why", `SELECT because ->> 'named' AS a, because ->> 'mac' AS b, because #>> '{at,0,ip}' AS c FROM device_decisions`, "true "+routedMAC+" "+at)
		x.reads(t, 260)
		x.reads(t, 290)
		x.want(t, "later", whose, "infrastructure")
	})
	t.Run("the VLAN is down", func(t *testing.T) {
		t.Parallel()
		x := old(t)
		x.down = []string{at}
		for _, minute := range []float64{200, 230, 260} {
			x.reads(t, minute)
		}
		x.want(t, "whose it is", whose, "mac")
	})
	t.Run("the switch is new", func(t *testing.T) {
		t.Parallel()
		x := newCore(t, 0)
		x.comes(t, 1, x.arp(x.at(1), routedMAC, at))
		x.mac, x.down = routedMAC, []string{at}
		x.reads(t, 5)
		x.reads(t, 35)
		x.want(t, "whose it is", whose, "infrastructure")
		x.want(t, "decisions", decisions, "0")
	})
	t.Run("it's only seen somewhere else", func(t *testing.T) {
		t.Parallel()
		x := newCore(t, 0)
		x.mac, x.down = routedMAC, []string{at}
		x.reads(t, 5)
		x.want(t, "whose it is before anybody has seen it", whose, "infrastructure")
		x.comes(t, 10, x.arp(x.at(10), routedMAC, "192.0.2.77"))
		for _, minute := range []float64{35, 65, 95} {
			x.reads(t, minute)
		}
		x.want(t, "whose it is then", whose, "mac")
	})
}

// A core's interface names include two addresses known at a different site. Keep
// those records separate, even when all three addresses have the same engine and key.
func TestIntegrationNamedAddressesAtAnotherSite(t *testing.T) {
	t.Parallel()
	ips := []string{behindAt, "198.51.100.10", "198.51.100.11"}
	x := newCore(t, 0, ips...)
	x.comes(t, 1, x.answers(x.at(1), ips...))
	x.reads(t, 5)
	x.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'branch', 'Branch', 'lan')`)
	x.exec(t, `UPDATE public.devices d SET site_id = 'branch' FROM public.bindings b
		WHERE d.org_id = b.org_id AND d.device_id = b.device_id AND b.ip IN ('198.51.100.10', '198.51.100.11') AND b.closed_at IS NULL`)
	const branch = `SELECT host(ip) AS a, d.device_id AS b, b.opened_at AS c FROM bindings b JOIN devices d USING (org_id, device_id)
		WHERE d.kind = 'provisional' AND d.status = 'active' AND d.site_id = 'branch' AND b.closed_at IS NULL ORDER BY b.ip`
	before := x.query(t, branch)
	if len(before) != 2 {
		t.Fatalf("expected two provisional records, got %v", before)
	}
	x.reads(t, 35)
	x.want(t, "the local address", whoIsBehind, "infrastructure active")
	x.want(t, "elsewhere after two readings", branch, before...)
	for _, ip := range append(ips, "192.0.2.1") {
		x.finds(t, ip, answering{engine: engineWith(coreMAC), key: coreKey, boots: 4, started: 39, at: 42})
	}
	x.reads(t, 65)
	x.reads(t, 95)
	x.want(t, "elsewhere after the engine replies", branch, before...)
	x.want(t, "the local address stays with the switch", whoIsBehind, "infrastructure active")
	x.want(t, "only one merge", decisions, "1")
}
