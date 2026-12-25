//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	cache = envelopev1.Method_METHOD_SNMP_NEIGHBORS

	// farA and farB are hosts in the annex, where no eye is.
	farA = "00:00:5e:00:53:31"
	farB = "00:00:5e:00:53:32"

	waitingAddresses = `SELECT host(ip) AS a, array_to_string(routers, ',') AS b, round(extract(epoch FROM until - last_answered) / 3600) AS c FROM waiting_addresses ORDER BY 1`
	annex            = `SELECT host(ip) AS a, coalesce(mac::text, 'no MAC') AS b, coalesce(close_reason, 'open') AS c FROM bindings WHERE ip << '198.51.100.0/24' AND ip > '198.51.100.9' ORDER BY ip, opened_at` // without the routers'
)

// behindARouter is a network with the annex behind a router that's polled.
func behindARouter(t *testing.T, cfg Config) (*world, *lan, *Ingest) {
	t.Helper()
	w, n := newWorld(t), newLAN()
	r := n.add("router-1", 1)
	r.serves, r.cache = "198.51.100.1", map[string]string{}
	n.register(t, w, "router-1")
	return w, n, w.ingest(t, cfg)
}

// Where a router sends what isn't for its own networks is remembered for a while, also while it says nothing about it.
func TestIntegrationDefaultRoutes(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	r := n.boxes["router-1"]
	const routes = `SELECT address_space_id AS a, if_index AS b, host(next_hop) AS c, extract(epoch FROM last_seen - $T)::bigint / 86400 AS d FROM infrastructure_default_routes ORDER BY 2, 3`
	want := func(what string, want ...string) {
		t.Helper()
		w.want(t, what, strings.ReplaceAll(routes, "$T", "'"+w.at(0).Format(time.RFC3339)+"'::timestamptz"), want...)
	}
	day := func(d float64, uplinks map[string]int) {
		t.Helper()
		r.uplinks = uplinks
		w.one(t, i, n.read(t, w, w.at(d*24*60), "router-1")...)
	}
	day(0, nil)
	want("a router that says nothing")
	day(1, map[string]int{"203.0.113.1": 7})
	want("its provider", "lan 7 203.0.113.1 1")
	day(1.5, map[string]int{"203.0.113.1": 7})
	want("half a day later, nothing is written", "lan 7 203.0.113.1 1")
	day(3, map[string]int{"198.51.100.254": 8})
	want("on the other line, since the first one is down", "lan 7 203.0.113.1 1", "lan 8 198.51.100.254 3")
	day(60, nil)
	want("it says nothing for a while", "lan 7 203.0.113.1 1", "lan 8 198.51.100.254 3")
	day(92, map[string]int{"198.51.100.254": 8, "0.0.0.0": 9})
	want("after three months, the first one is forgotten, and there's one without a next router", "lan 8 198.51.100.254 92", "lan 9 0.0.0.0 92")
}

// An IP sweep finds out that there's a host, and the router says which one.
func TestIntegrationRouterSaysWhoAnswered(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	w.want(t, "who's there to begin with", annex)

	w.one(t, i, w.answers(w.at(10), "198.51.100.10", "198.51.100.11"))
	w.want(t, "who's there while the router hasn't been asked", annex)
	n.boxes["router-1"].cache["198.51.100.10"] = farA
	w.one(t, i, only(n.read(t, w, w.at(12), "router-1"), cache)...)
	// The router knows nothing of the other one, so nobody ever will.
	w.want(t, "who's there by the router", annex, "198.51.100.10 "+farA+" open", "198.51.100.11 no MAC open")
	w.want(t, "the devices", `SELECT kind AS a, count(*) AS b FROM devices WHERE status = 'active' GROUP BY 1 ORDER BY 1`, "infrastructure 1", "mac 1", "provisional 1")
	w.want(t, "who reported it", `SELECT DISTINCT s ->> 'method' AS a, s ->> 'reporter' AS b FROM bindings, jsonb_array_elements(sources) s WHERE mac = '`+farA+`' ORDER BY 1`,
		"ip_sweep east", "snmp_neighbors router-1")
	w.want(t, "a router's word isn't an answer", `SELECT last_confirmed_alive < last_observed AS a FROM bindings WHERE mac = '`+farA+`'`, "true")

	// Nothing is written about a host that stays.
	before := w.query(t, `SELECT xmin::text AS a FROM public.router_listings WHERE org_id = 'acme'`)
	w.one(t, i, only(n.read(t, w, w.at(17), "router-1"), cache)...)
	if after := w.query(t, `SELECT xmin::text AS a FROM public.router_listings WHERE org_id = 'acme'`); !slices.Equal(before, after) || len(after) != 1 {
		t.Errorf("the router's entries were %v and are %v", before, after)
	}
}

// Somebody has a router's cache read more rarely, or more often. A host that's in it at two readings in a row was
// there in between, however far apart they are.
func TestIntegrationHowOftenACacheIsRead(t *testing.T) {
	t.Parallel()
	for every, want := range map[string]string{"": "00:05:00", "1 minute": "00:05:00", "45 minutes": "00:45:00"} {
		t.Run(every, func(t *testing.T) {
			t.Parallel()
			w, n, i := behindARouter(t, Config{})
			w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, profile, version, credentials, neighbors_every) VALUES ('acme', 'router-1', 161, 'auto', 'v2c', '', nullif($1, '')::interval)
				ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET neighbors_every = EXCLUDED.neighbors_every`, every)
			n.boxes["router-1"].cache["198.51.100.10"] = farA
			w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
			w.want(t, "how far apart its readings can be", `SELECT DISTINCT poll_interval AS a FROM router_listings`, want)
		})
	}
}

// Without a router to ask, an answer has nothing to wait for.
func TestIntegrationNobodyToAsk(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	cycle := n.read(t, w, w.at(0), "router-1")
	w.one(t, i, cycle...)
	w.exec(t, `DELETE FROM infrastructure_devices`)
	w.one(t, i, w.answers(w.at(10), "198.51.100.10"))
	w.want(t, "who's there", annex, "198.51.100.10 no MAC open")
}

func TestIntegrationHostChangesBehindARouter(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	r := n.boxes["router-1"]
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	read := func(minutes float64, mac string) {
		t.Helper()
		r.cache["198.51.100.10"] = mac
		w.one(t, i, only(n.read(t, w, w.at(minutes), "router-1"), cache)...)
	}
	read(5, farA)
	read(10, farB)
	w.want(t, "who had it", annex, "198.51.100.10 "+farA+" taken", "198.51.100.10 "+farB+" open")
	w.want(t, "unsettled addresses", `SELECT host(ip) AS a FROM unsettled_addresses`)

	// Two hosts that take turns are a problem to tell of once, and the address isn't scanned.
	read(15, farA)
	w.want(t, "unsettled addresses after a change back", `SELECT host(ip) AS a, announced_device_id = (SELECT device_id FROM device_macs WHERE mac = '`+farB+`') AS b FROM unsettled_addresses`,
		"198.51.100.10 true")
	read(20, farB)
	read(25, farA)
	w.want(t, "the conflict", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "1")
	if hosts := w.lastEvent(t, "device.ip_conflict").GetDeviceIpConflict().GetHosts(); len(hosts) != 2 {
		t.Errorf("the conflict is between %v", hosts)
	}
	// A day with one of them settles it.
	if err := i.passTime(t.Context(), "acme", w.at(25+23*60)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "unsettled addresses after 23 hours", `SELECT host(ip) AS a FROM unsettled_addresses`, "198.51.100.10")
	if err := i.passTime(t.Context(), "acme", w.at(25+25*60)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "unsettled addresses after a day", `SELECT host(ip) AS a FROM unsettled_addresses`)
}

// A host that only a router knows is gone when the router has forgotten it, and not while the
// router can't be read.
func TestIntegrationRouterForgetsAHost(t *testing.T) {
	t.Parallel()
	for name, answers := range map[string]bool{"the router is read": true, "the router doesn't answer": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := behindARouter(t, Config{})
			r := n.boxes["router-1"]
			r.cache["198.51.100.10"], r.cache["198.51.100.11"] = farA, farB
			w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
			w.one(t, i, only(n.read(t, w, w.at(5), "router-1"), cache)...)
			delete(r.cache, "198.51.100.10")
			for m := 10.0; m <= 90; m += 5 {
				envs := only(n.read(t, w, w.at(m), "router-1"), cache)
				if !answers {
					h := envs[0].GetSnapshot().GetHeader()
					h.Complete = false
					h.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "no answer"}}
				}
				w.one(t, i, envs...)
			}
			if err := i.noticeQuiet(t.Context(), "acme", w.at(90)); err != nil {
				t.Fatal(err)
			}
			want := []string{"198.51.100.10 " + farA + " open", "198.51.100.11 " + farB + " open"}
			if answers {
				want[0] = "198.51.100.10 " + farA + " absent"
			}
			w.want(t, "who's there", annex, want...)
		})
	}
}

// On a small network, a Linux router lists a host for good. That neither brings
// back one that a sweep of the segment didn't find, nor keeps one that came back for a few minutes.
func TestIntegrationRouterNeverForgets(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	r := n.add("router-1", 1)
	r.serves, r.cache = "192.0.2.254", map[string]string{"192.0.2.10": macA}
	n.register(t, w, "router-1")
	i := w.ingest(t, Config{})
	read := func(minutes float64) {
		t.Helper()
		w.one(t, i, only(n.read(t, w, w.at(minutes), "router-1"), cache)...)
	}
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macC+" 192.0.2.12"))
	w.one(t, i, n.read(t, w, w.at(1), "router-1")...)
	w.deliver(t, i, w.sweep(w.at(30), macC+" 192.0.2.12"))
	read(31)
	w.deliver(t, i, w.sweep(w.at(60), macC+" 192.0.2.12"))
	read(61)
	w.want(t, "the host that left", holders10, macA+" absent 1")
	read(65)
	delete(r.cache, "192.0.2.10")
	read(70)
	r.cache["192.0.2.10"] = macA
	read(75)
	w.want(t, "when the router has learned that it's back", holders10, macA+" absent 1", macA+" open 2")
	w.deliver(t, i, w.sweep(w.at(90), macC+" 192.0.2.12"))
	read(91)
	w.deliver(t, i, w.sweep(w.at(120), macC+" 192.0.2.12"))
	read(121)
	w.want(t, "after two sweeps", holders10, macA+" absent 1", macA+" absent 2")
}

// Broken in use: a host was only overheard, and left before any sweep. A Linux router listed it for good, and so it was
// there for good, with all of its addresses. If it had left long before the update that puts that right, it's no news.
func TestIntegrationRouterRemembersAVisitor(t *testing.T) {
	t.Parallel()
	const six = "2001:db8:30::77"
	for name, updated := range map[string]float64{"it had left before the update": 120, "it left afterwards": -3000} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := dbtest.New(t)
			w, n := newWorldOn(t, d), newLAN()
			if _, err := d.Owner(t).Exec(t.Context(), `UPDATE rules_since SET since = $1`, w.at(updated)); err != nil { // only a migration can
				t.Fatal(err)
			}
			r := n.add("router-1", 1)
			r.serves, r.cache = "192.0.2.254", map[string]string{"192.0.2.10": macA, "192.0.2.12": macC}
			n.register(t, w, "router-1")
			clock := w.at(4)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			w.deliver(t, i, w.sweep(w.at(0), macC+" 192.0.2.12"), w.arp(w.at(2), macA, "192.0.2.10"), w.nd(w.at(2), macA, six))
			w.one(t, i, n.read(t, w, w.at(3), "router-1")...)
			// Its IPv6 address is in the router's cache as well.
			remember := func(m float64) {
				w.exec(t, `UPDATE bindings SET last_observed = $1, sources = sources || jsonb_build_array(jsonb_build_object('method', 'snmp_neighbors', 'reporter', 'router-1', 'first', $1::timestamptz, 'last', $1::timestamptz))
					WHERE ip = '`+six+`' AND closed_at IS NULL`, w.at(m))
			}
			clock = w.at(15)
			w.deliver(t, i, w.arp(w.at(14), macC, "192.0.2.12"))
			for m := 30.0; m <= 240; m += 30 {
				clock = w.at(m + 3)
				w.deliver(t, i, w.sweep(w.at(m), macC+" 192.0.2.12"))
				w.one(t, i, only(n.read(t, w, w.at(m+1), "router-1"), cache)...)
				remember(m + 1)
				if m == 30 {
					w.want(t, "who's there at first", `SELECT mac AS a, status AS b FROM device_macs JOIN devices USING (org_id, device_id) WHERE mac IN ('`+macA+`', '`+macC+`') ORDER BY 1`, macA+" active", macC+" active")
				}
				if err := i.noticeQuiet(t.Context(), "acme", w.at(m+3)); err != nil {
					t.Fatal(err)
				}
				clock = w.at(m + 21)
				w.deliver(t, i, w.arp(w.at(m+10), macC, "192.0.2.12")) // the eye is listening all the time
				w.deliver(t, i, w.arp(w.at(m+20), macC, "192.0.2.12"))
			}
			w.want(t, "who's there four hours later", `SELECT mac AS a, status AS b FROM device_macs JOIN devices USING (org_id, device_id) WHERE mac IN ('`+macA+`', '`+macC+`') ORDER BY 1`, macA+" stale", macC+" active")
			w.want(t, "the visitor's addresses", `SELECT family(ip) AS a, close_reason AS b FROM bindings WHERE mac = '`+macA+`' ORDER BY 1`, "4 absent", "6 absent")
			w.want(t, "whether it's news", `SELECT baseline AS a FROM events WHERE type = 'device.stale'`, fmt.Sprint(updated > 0))

			// It's back for a few minutes, and nobody but the router notices. No eye has ever seen it at this address.
			delete(r.cache, "192.0.2.10")
			for m := 270.0; m <= 480; m += 30 {
				clock = w.at(m + 3)
				w.deliver(t, i, w.sweep(w.at(m), macC+" 192.0.2.12"))
				w.one(t, i, only(n.read(t, w, w.at(m+1), "router-1"), cache)...)
				if m == 270 {
					r.cache["192.0.2.11"] = macA
				}
				if m == 300 {
					w.want(t, "whether it's back", `SELECT host(ip) AS a FROM bindings WHERE mac = '`+macA+`' AND closed_at IS NULL`, "192.0.2.11")
				}
				clock = w.at(m + 21)
				w.deliver(t, i, w.arp(w.at(m+10), macC, "192.0.2.12"), w.arp(w.at(m+20), macC, "192.0.2.12"))
			}
			w.want(t, "where it is in the end", `SELECT host(ip) AS a FROM bindings WHERE mac = '`+macA+`' AND closed_at IS NULL`)
		})
	}
}

// While a router can't be read, its hosts still answer sweeps. They're who they were, and not new
// devices, even if another router says that it doesn't know them.
func TestIntegrationRouterIsSilentForHours(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	other := n.add("router-2", 2)
	other.serves, other.cache = "198.51.100.2", map[string]string{}
	n.register(t, w, "router-2")
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"] = farA
	w.one(t, i, n.read(t, w, w.at(0), "router-1", "router-2")...)
	w.one(t, i, w.answers(w.at(3), "198.51.100.10"))
	w.one(t, i, only(n.read(t, w, w.at(5), "router-1", "router-2"), cache)...)
	const who = `SELECT mac AS a, generation AS b, coalesce(close_reason, 'open') AS c FROM bindings WHERE ip = '198.51.100.10' ORDER BY opened_at`
	w.want(t, "who's there", who, farA+" 1 open")
	devices, events := w.query(t, `SELECT count(*) AS a FROM devices`), w.query(t, eventLog)
	for m := 30.0; m <= 150; m += 30 {
		w.one(t, i, w.answers(w.at(m), "198.51.100.10"))
		w.one(t, i, only(n.read(t, w, w.at(m+3), "router-2"), cache)...)
	}
	// One that's really new has to wait for the router, and that can be seen.
	w.one(t, i, w.answers(w.at(181), "198.51.100.10", "198.51.100.77"))
	w.want(t, "who's there after three hours", who, farA+" 1 open")
	w.want(t, "how many devices there are", `SELECT count(*) AS a FROM devices`, devices...)
	w.want(t, "the events", eventLog, events...)
	w.want(t, "what waits for the routers", waitingAddresses, "198.51.100.77 router-1,router-2 24")
	w.one(t, i, only(n.read(t, w, w.at(183), "router-2"), cache)...)
	w.want(t, "what still waits for the router", waitingAddresses, "198.51.100.77 router-1 24")
	r.cache["198.51.100.77"] = farB
	w.one(t, i, only(n.read(t, w, w.at(185), "router-1", "router-2"), cache)...)
	w.want(t, "who's there when the router is back", who, farA+" 1 open")
	w.want(t, "what waits when the router is back", waitingAddresses)
	w.want(t, "who's new", `SELECT host(ip) AS a, mac AS b FROM bindings WHERE ip = '198.51.100.77'`, "198.51.100.77 "+farB)
}

// Each VRF is an address space of its own, and one that nobody has said anything about is left
// out.
func TestIntegrationRouterWithVRFs(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	w.exec(t, `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'router-1', 'lab', 'lab')`)
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"] = farA
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	for minutes, vrf := range []string{"lab", "guests"} {
		r.cache["198.51.100.10"] = farB
		env := only(n.read(t, w, w.at(float64(1+minutes)), "router-1"), cache)[0]
		env.GetSnapshot().GetHeader().GetTarget().GetDevice().Context = &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: vrf}}
		for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
			row.Vrf = &vrf
		}
		w.one(t, i, env)
	}
	w.want(t, "who's where", `SELECT address_space_id AS a, mac AS b FROM bindings WHERE ip = '198.51.100.10' AND closed_at IS NULL ORDER BY 1`, "lab "+farB, "lan "+farA)
	w.want(t, "what's being watched", `SELECT address_space_id AS a FROM infrastructure_watches WHERE method = 'snmp_neighbors' ORDER BY 1`, "lab", "lan")
	if n := i.Counts()["unknown_vrf"]; n != 1 {
		t.Errorf("%d readings were of an unknown VRF", n)
	}
}

func TestIntegrationTidyRouters(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"], r.cache["198.51.100.11"] = farA, farB
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	delete(r.cache, "198.51.100.10")
	w.one(t, i, only(n.read(t, w, w.at(5), "router-1"), cache)...)
	left := `SELECT (SELECT count(*) FROM router_polls) AS a, (SELECT count(*) FROM router_listings) AS b`
	if err := i.tidySwitches(t.Context(), "acme", w.at(10)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what's kept", left, "2 2")
	if err := i.tidySwitches(t.Context(), "acme", w.at(20*24*60)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what's kept after weeks without a reading", left, "1 1")
}

// A device can't fill the store with endless invented VRFs: past the limit a new context isn't kept,
// so reading all of them back later can't run the process out of memory.
func TestIntegrationADeviceCantInventEndlessContexts(t *testing.T) {
	t.Parallel()
	cfg := Config{}
	cfg.caps = defaultCaps
	cfg.caps.storedContexts = 3
	w, n, i := behindARouter(t, cfg)
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"] = farA
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...) // the default context: one kept
	for minutes := range 6 {
		vrf := fmt.Sprintf("vrf%d", minutes)
		w.exec(t, `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'router-1', $1, 'lab') ON CONFLICT DO NOTHING`, vrf)
		env := only(n.read(t, w, w.at(float64(1+minutes)), "router-1"), cache)[0]
		env.GetSnapshot().GetHeader().GetTarget().GetDevice().Context = &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: vrf}}
		for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
			row.Vrf = &vrf
		}
		w.one(t, i, env)
	}
	w.want(t, "only the limit's worth of contexts is kept", `SELECT count(*)::text AS a FROM infrastructure_snapshots WHERE method = 'snmp_neighbors'`, "3")
}

// The byte limit holds for a refresh too, not only a new context: an eye can't keep a few contexts
// small and then grow each to the largest snapshot. The sum kept never goes over the limit.
func TestIntegrationKeptSnapshotBytesStayUnderTheLimit(t *testing.T) {
	t.Parallel()
	cfg := Config{}
	cfg.caps = defaultCaps
	cfg.caps.snapshotBytes = 300 // only a couple of small neighbor snapshots fit
	w, n, i := behindARouter(t, cfg)
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"] = farA
	const sum = `SELECT (coalesce(sum(octet_length(snapshot)), 0) <= 300)::text AS a FROM infrastructure_snapshots WHERE method = 'snmp_neighbors'`
	deliver := func(at float64, vrf string) {
		w.exec(t, `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'router-1', $1, 'lab') ON CONFLICT DO NOTHING`, vrf)
		env := only(n.read(t, w, w.at(at), "router-1"), cache)[0]
		env.GetSnapshot().GetHeader().GetTarget().GetDevice().Context = &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: vrf}}
		for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
			row.Vrf = &vrf
		}
		w.one(t, i, env)
	}
	// Many contexts, more than fit.
	for minute := range 10 {
		deliver(float64(minute), fmt.Sprintf("vrf%d", minute))
		w.want(t, "the sum is within the limit after a new context", sum, "true")
	}
	// Refresh the ones that were kept, later; the sum still can't go over.
	for minute := range 10 {
		deliver(float64(20+minute), fmt.Sprintf("vrf%d", minute))
		w.want(t, "the sum is within the limit after a refresh", sum, "true")
	}
	w.want(t, "fewer contexts are kept than were sent", `SELECT (count(*) < 10)::text AS a FROM infrastructure_snapshots WHERE method = 'snmp_neighbors'`, "true")
	if i.Counts()["switch_tables_full"] == 0 {
		t.Error("nothing was refused, so the limit wasn't reached")
	}
	t.Logf("kept %s", w.query(t, `SELECT count(*)::text AS a, coalesce(sum(octet_length(snapshot)),0)::text AS b FROM infrastructure_snapshots WHERE method = 'snmp_neighbors'`))
}

// A router also knows who's on its other side. They're listed, but it's no news to anybody when they come and
// go, unless it's an address of ours.
func TestIntegrationWhoIsOnTheOtherSide(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	r := n.boxes["router-1"]
	w.exec(t, `DELETE FROM owned_networks`)
	w.exec(t, `INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '203.0.113.128/25')`)
	const (
		provider, ours, office = "02:00:5e:00:07:01", "02:00:5e:00:07:02", "02:00:5e:00:07:03"
		news                   = `SELECT m.mac AS a, e.type AS b, e.baseline AS c FROM events e JOIN device_macs m USING (org_id, device_id)
			WHERE m.mac >= '02:00:5e:00:07:00' AND m.mac <= '02:00:5e:00:07:ff' AND e.type <> 'device.classified' ORDER BY e.occurred_at, m.mac, e.type`
	)
	for minutes := 0.0; minutes <= 10; minutes += 5 {
		w.one(t, i, only(n.read(t, w, w.at(minutes), "router-1"), cache)...)
	}
	r.cache["203.0.113.1"], r.cache["203.0.113.200"], r.cache["10.7.0.9"] = provider, ours, office
	w.one(t, i, only(n.read(t, w, w.at(15), "router-1"), cache)...)
	w.want(t, "what's news when they come", news, provider+" device.new true", ours+" device.new false", office+" device.new false")

	// The provider gives us another network, and with it another address to its router.
	delete(r.cache, "203.0.113.1")
	r.cache["203.0.113.65"] = provider
	w.one(t, i, only(n.read(t, w, w.at(20), "router-1"), cache)...)
	w.want(t, "what's news when it changes", news+` OFFSET 3`, provider+" device.ip_changed true")
}

// A router's cache can bring any number of devices, because anybody behind it can make MACs up. So there's only
// room for so many, as with a switch: some, and one for each address in the ranges behind it.
func TestIntegrationRoomForNewDevicesBehindARouter(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	w.exec(t, `UPDATE ranges SET cidr = '198.51.100.0/28' WHERE cidr = '198.51.100.0/24'`) // 16 addresses
	r := n.add("router-1", 1)
	r.serves, r.cache = "198.51.100.1", map[string]string{}
	n.register(t, w, "router-1")
	now := w.at(0)
	i := w.ingest(t, Config{NewDevices: 10, NewDevicesPerHour: 6, Now: func() time.Time { return now }})
	next := 0
	list := func(k int) {
		for range k { // in no range, so that there's an address for each
			next++
			r.cache[fmt.Sprintf("203.0.113.%d", next)] = someMAC(next)
		}
	}
	read := func() {
		t.Helper()
		w.one(t, i, only(n.read(t, w, now, "router-1"), cache)...)
	}
	want := func(what, devices, refused string) {
		t.Helper()
		w.want(t, what, `SELECT count(*) AS a FROM device_macs WHERE mac BETWEEN '`+someMAC(1)+`' AND '`+someMAC(next)+`'`, devices)
		w.want(t, what+", left out", `SELECT refused AS a FROM newcomer_budgets WHERE kind = 'switch' AND target = 'router-1'`, refused)
	}

	list(60)
	w.one(t, i, n.read(t, w, now, "router-1")...)
	w.want(t, "all who are there at first", `SELECT count(*) AS a FROM device_macs WHERE mac BETWEEN '`+someMAC(1)+`' AND '`+someMAC(next)+`'`, "60")

	now = now.Add(10 * time.Minute)
	list(40)
	read()
	want("ten minutes later", "86", "14")
	w.want(t, "somebody who was there is still listed", `SELECT count(*) AS a FROM router_listings WHERE mac = '`+someMAC(1)+`' AND end_at IS NULL`, "1")
	told := overruns(t, w)
	if len(told) != 1 || told[0].GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_DEVICES || told[0].GetInfrastructureDeviceId() != "router-1" || told[0].GetRefused() != 14 || told[0].GetEyeId() != "east" {
		t.Errorf("people were told %v", told)
	}

	// They turn up as soon as there's room.
	now = now.Add(30 * time.Minute)
	read()
	want("half an hour later", "89", "25")
	now = now.Add(24 * time.Hour)
	read()
	want("a day later", "100", "25")
}

// Behind a router, too, one device can claim any number of addresses that are in no range. Phones get theirs.
func TestIntegrationRoomForNewAddressesBehindARouter(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	r := n.add("router-1", 1)
	r.serves, r.cache = "198.51.100.1", map[string]string{}
	n.register(t, w, "router-1")
	now := w.at(0)
	i := w.ingest(t, Config{NewDevices: 10, NewDevicesPerHour: 1, Now: func() time.Time { return now }})
	for k := range 20 {
		r.cache[fmt.Sprintf("198.51.100.%d", 10+k)] = someMAC(k)
	}
	w.one(t, i, n.read(t, w, now, "router-1")...)
	now = now.Add(25 * time.Hour)
	r.cache["198.51.100.40"] = someMAC(40) // new, so it isn't at home there yet
	w.one(t, i, only(n.read(t, w, now, "router-1"), cache)...)
	if err := i.countAtHome(t.Context(), "acme", now); err != nil {
		t.Fatal(err)
	}
	w.want(t, "who's at home there", `SELECT at_home AS a FROM newcomer_budgets WHERE kind = 'switch' AND target = 'router-1'`, "20")

	for k := range 100 {
		r.cache[fmt.Sprintf("203.0.113.%d", 1+k)] = someMAC(0)
	}
	for k := 1; k < 20; k++ {
		r.cache[fmt.Sprintf("203.0.113.%d", 150+k)] = someMAC(k)
	}
	now = now.Add(5 * time.Minute)
	w.one(t, i, only(n.read(t, w, now, "router-1"), cache)...)
	got := `SELECT count(*) AS a FROM bindings WHERE ip <<= '203.0.113.0/24' AND mac `
	w.want(t, "one device with many", got+`= '`+someMAC(0)+`'`, fmt.Sprint(addressesPerDevice))
	w.want(t, "all others", got+`<> '`+someMAC(0)+`'`, "19")
	w.want(t, "the address that it had before", `SELECT count(*) AS a FROM bindings WHERE ip = '198.51.100.10' AND closed_at IS NULL`, "1")
	told := overruns(t, w)
	if len(told) != 1 || told[0].GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES || told[0].GetInfrastructureDeviceId() != "router-1" || identity.MAC(told[0].GetLoudestMac()).String() != someMAC(0) {
		t.Errorf("people were told %v", told)
	}
}
