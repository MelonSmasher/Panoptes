//go:build integration

package ingest

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	macsAt50 = `SELECT mac AS a FROM bindings WHERE ip = '192.0.2.50' AND closed_at IS NULL`
	bothMACs = `SELECT mac AS a, status AS b FROM device_macs JOIN devices USING (org_id, device_id) WHERE mac IN ('` + macB + `', '` + macC + `') ORDER BY 1`
)

type state = envelopev1.RouterNeighborState

const (
	reachable = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE
	stale     = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_STALE
	noState   = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_UNSPECIFIED
)

// onlyKnownToARouter is a network with two hosts that nobody but a router knows. The function reads the router at a minute. It has
// reached the one at 192.0.2.51 then, but for one reading, and first is what it says of the other one. If tells is false, it doesn't say how sure it is
// of either.
func onlyKnownToARouter(t *testing.T, days int, updated float64) (w *world, i *Ingest, r *box, read func(minute float64, tells bool, first state)) {
	t.Helper()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), newLAN()
	w.start = time.Now().UTC().AddDate(0, 0, -days).Truncate(time.Minute)
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE rules_since SET since = $1`, w.at(updated)); err != nil { // only a migration can
		t.Fatal(err)
	}
	r = n.add("router-1", 1)
	r.serves, r.cache = "192.0.2.254", map[string]string{"192.0.2.50": macB, "192.0.2.51": macC}
	n.register(t, w, "router-1")
	w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, version, credentials, neighbors_every) VALUES ('acme', 'router-1', 'v2c', '', '20 minutes')`)
	i = w.ingest(t, Config{})
	return w, i, r, func(minute float64, tells bool, first state) {
		t.Helper()
		envs := n.read(t, w, w.at(minute), "router-1")
		if minute > 0 { // its ports and the like stay as they are, and storing them again takes about a third of the time
			envs = only(envs, envelopev1.Method_METHOD_SNMP_NEIGHBORS)
		}
		for _, env := range envs {
			if r.cut && env.GetSnapshot().GetSnmpNeighbors() != nil {
				w.failed(env, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
			}
			for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
				if r.vrf != "" && ipOf(row.GetIp()).String() == "192.0.2.50" {
					row.Vrf = &r.vrf
				}
				switch row.State = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE.Enum(); {
				case !tells:
					row.State = nil
				case ipOf(row.GetIp()).String() != "192.0.2.50":
					if minute == 20 { // or else it would seem to say "reachable" of whoever it lists
						row.State = stale.Enum()
					}
				case first == noState:
					row.State = nil
				default:
					row.State = first.Enum()
				}
			}
		}
		w.one(t, i, envs...)
		if err := i.noticeQuiet(t.Context(), "acme", w.at(minute+1)); err != nil {
			t.Fatal(err)
		}
	}
}

// Only a router knows two hosts. It reaches both, and then only one, though it never forgets the other. That one is gone after
// absence.StillThere, and back once the router reaches it again. If the router doesn't tell whom it reaches, both stay.
func TestIntegrationWhomARouterReaches(t *testing.T) {
	t.Parallel()
	still := absence.StillThere.Minutes()
	for name, tells := range map[string]bool{"it tells": true, "it doesn't": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, i, r, read := onlyKnownToARouter(t, 3, -3000)
			read(0, tells, reachable)
			read(20, tells, reachable)
			for m := 40.0; m < still; m += 20 {
				read(m, tells, stale)
			}
			w.want(t, "before it's been that long", bothMACs, macB+" active", macC+" active")
			for m := still; m <= still+120; m += 20 {
				read(m, tells, stale)
			}
			if !tells {
				w.want(t, "nobody can tell", bothMACs, macB+" active", macC+" active")
				return
			}
			w.want(t, "after that", bothMACs, macB+" stale", macC+" active")
			w.want(t, "its address", macsAt50)
			w.want(t, "whether it's news", `SELECT baseline AS a FROM events WHERE type = 'device.stale'`, "false")
			read(still+140, true, stale)
			w.want(t, "the old entry doesn't bring it back", macsAt50)
			read(still+160, true, reachable)
			w.want(t, "being reached does", macsAt50, macB)
			w.want(t, "and the device", bothMACs, macB+" active", macC+" active")
			w.want(t, "since when", `SELECT back_at IS NOT NULL AS a FROM router_listings WHERE ip = '192.0.2.50'`, "true")
			// Once the router has forgotten it, there's nothing left to keep.
			delete(r.cache, "192.0.2.50")
			read(still+180, true, reachable)
			if err := i.tidy(t.Context(), "acme", w.at(still+180+3*still)); err != nil {
				t.Fatal(err)
			}
			w.want(t, "whom it has reached, days later", `SELECT mac AS a FROM router_reached`, macC)
		})
	}
}

// An eye reads a printer over SNMP that only a router lists, and that's never reachable just when the router is read. It was gone after
// a day, although it answered all along. Now it's gone a day after it has stopped answering.
func TestIntegrationWhoAnswersAnEyeIsThere(t *testing.T) {
	t.Parallel()
	still := absence.StillThere.Minutes()
	w, _, _, read := onlyKnownToARouter(t, 4, -3000)
	read(0, true, stale)
	w.exec(t, `INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac)
		SELECT 'acme', device_id, 'printer', 'lan', ip, 161, 'east', 'printers', 1, false, mac FROM bindings WHERE ip = '192.0.2.50'`)
	stop := still + 200
	for m := 20.0; m <= stop; m += 20 {
		w.exec(t, `UPDATE single_approvals SET last_read_at = $1 WHERE generation = 'printer'`, w.at(m-5))
		read(m, true, stale)
	}
	w.want(t, "while it answers", bothMACs, macB+" active", macC+" active")
	for m := stop + 20; m < stop+still; m += 20 {
		read(m, true, stale)
	}
	w.want(t, "less than a day after that", bothMACs, macB+" active", macC+" active")
	for m := stop + still; m <= stop+still+60; m += 20 {
		read(m, true, stale)
	}
	w.want(t, "after that day", bothMACs, macB+" stale", macC+" active")
	w.want(t, "whether it may still be read", `SELECT generation AS a FROM single_approvals`, "printer")
}

// A router reached a host for long, couldn't be read for two days, and then didn't reach it. What it had said before
// was thrown away by then, so the host was gone at once.
func TestIntegrationARouterThatCouldntBeRead(t *testing.T) {
	t.Parallel()
	w, i, _, read := onlyKnownToARouter(t, 5, -3000)
	for m := 0.0; m <= 180; m += 20 {
		read(m, true, reachable)
	}
	const back = 180 + 49*60
	if err := i.tidy(t.Context(), "acme", w.at(back-5)); err != nil {
		t.Fatal(err)
	}
	still := absence.StillThere.Minutes()
	m := float64(back)
	for ; m < back+still; m += 20 {
		read(m, true, stale)
		if m == back {
			w.want(t, "what it had said", `SELECT mac AS a FROM router_reached ORDER BY 1`, macB, macC)
			w.want(t, "when it's read again", bothMACs, macB+" active", macC+" active")
		}
	}
	w.want(t, "for the whole time after that", bothMACs, macB+" active", macC+" active")
	for ; m <= back+still+60; m += 20 {
		read(m, true, stale)
	}
	w.want(t, "in the end", bothMACs, macB+" stale", macC+" active")
}

// Who had left long before the update, and only seems to leave because of it, is in the history. Nobody is told.
func TestIntegrationWhoOnlyLeavesByAnUpdate(t *testing.T) {
	t.Parallel()
	w, _, _, read := onlyKnownToARouter(t, 3, 30)
	for m := 0.0; m <= absence.StillThere.Minutes()+100; m += 20 {
		read(m, true, stale)
	}
	w.want(t, "who's there", bothMACs, macB+" stale", macC+" active")
	var raw []byte
	if err := w.seen.QueryRow(t.Context(), `SELECT event FROM events WHERE type = 'device.stale'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(raw, ev); err != nil {
		t.Fatal(err)
	}
	if !ev.GetUpdate() || !ev.GetBaseline() {
		t.Errorf("the event is %v, want one that nobody is told of", ev)
	}
}

// A router says of a part of its entries only how sure it is. The others counted as unreached then.
func TestIntegrationAnEntryWithoutAState(t *testing.T) {
	t.Parallel()
	still := absence.StillThere.Minutes()
	for name, tt := range map[string]struct {
		until float64 // the last reading that says nothing of the host
		want  string
	}{"it never says so of this one": {1e9, macB + " active"}, "it does later": {200, macB + " stale"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, _, read := onlyKnownToARouter(t, 3, -3000)
			for m := 0.0; m <= still+300; m += 20 {
				state := stale
				if m <= tt.until {
					state = noState
				}
				read(m, true, state)
				if m == 200+still-20 {
					w.want(t, "while it hasn't said so for long enough", bothMACs, macB+" active", macC+" active")
				}
			}
			w.want(t, "in the end", bothMACs, tt.want, macC+" active")
		})
	}
}

// A router had told for days, but nobody wrote down whom it reaches outside the ranges. When somebody added a range,
// everybody in it was gone two minutes later.
func TestIntegrationARangeThatIsAddedLater(t *testing.T) {
	t.Parallel()
	w, _, _, read := onlyKnownToARouter(t, 4, -3000)
	w.exec(t, `UPDATE ranges SET cidr = '203.0.113.0/24' WHERE range_id = 'office'`)
	still := absence.StillThere.Minutes()
	for m := 0.0; m <= still+60; m += 20 {
		read(m, true, reachable)
	}
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/24' WHERE range_id = 'office'`)
	for m := still + 80; m < 2*still+80; m += 20 {
		read(m, true, stale)
		if m == still+120 {
			w.want(t, "just after that", bothMACs, macB+" active", macC+" active")
		}
	}
	w.want(t, "a day later", bothMACs, macB+" active", macC+" active")
	read(2*still+80, true, stale)
	read(2*still+100, true, stale)
	w.want(t, "in the end", bothMACs, macB+" stale", macC+" active")
}

// Some call every entry reachable for as long as they have it. Whoever had left, and was found gone by the sweeps,
// was back with the next reading then.
func TestIntegrationARouterThatCallsAllReachable(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		other state // what it says of another entry
		want  []string
	}{"it says nothing else": {reachable, nil}, "it does": {stale, []string{macB}}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, i, r, _ := onlyKnownToARouter(t, 3, -3000)
			delete(r.cache, "192.0.2.51")
			r.cache["192.0.2.52"] = macA
			n := newLAN()
			n.boxes["router-1"] = r
			read := func(m float64) {
				envs := n.read(t, w, w.at(m), "router-1")
				for _, env := range envs {
					for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
						if row.State = reachable.Enum(); ipOf(row.GetIp()).String() == "192.0.2.52" {
							row.State = tt.other.Enum()
						}
					}
				}
				w.one(t, i, envs...)
			}
			read(0)
			read(20)
			// The sweeps don't find it any more.
			w.exec(t, `UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1::timestamptz + interval '8 days' WHERE ip = '192.0.2.50'`, w.at(30))
			read(40)
			w.want(t, "who's back", macsAt50, tt.want...)
		})
	}
}

// On a small network, a router can have reached everybody at every reading for days. It has called an entry something else before, so
// that goes on counting. If it only did for the reading itself, everybody would be gone after a day.
func TestIntegrationEverybodyIsReachable(t *testing.T) {
	t.Parallel()
	w, _, _, read := onlyKnownToARouter(t, 3, -3000)
	for m := 0.0; m <= absence.StillThere.Minutes()+100; m += 20 {
		read(m, true, reachable)
	}
	w.want(t, "who's there", bothMACs, macB+" active", macC+" active")
	w.want(t, "whether they were reached at the last reading", `SELECT count(*) AS a FROM router_reached JOIN router_states USING (org_id, infrastructure_device_id, context) WHERE last_at = told_until`, "2")
}

// Whoever only seemed to be hidden from an eye, by the word of a router that calls every entry reachable, isn't any more after an
// update. Where another router can tell, that counts, and nobody knows before a day has passed.
func TestIntegrationWhoOnlySeemedToBeHidden(t *testing.T) {
	t.Parallel()
	const hidden = `SELECT host(ip) AS a FROM hidden_hosts ORDER BY ip`
	w, i, _, _ := onlyKnownToARouter(t, 3, 0)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) SELECT 'acme', x, x, ('192.0.2.' || n)::inet, 'hq', 'lan' FROM (VALUES ('constant', 201), ('real', 202), ('silent', 203)) v (x, n)`)
	w.exec(t, `INSERT INTO router_states (org_id, infrastructure_device_id, told_until, shown, reaches) VALUES ('acme', 'constant', now(), false, true), ('acme', 'real', now(), true, true), ('acme', 'silent', now(), false, false)`)
	w.exec(t, `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval)
		SELECT 'acme', x || n, x, 'lan', ('192.0.2.' || n)::inet, ('00:00:5e:00:53:' || n)::macaddr, now(), '5 minutes' FROM (VALUES ('constant', 60), ('constant', 61), ('real', 61), ('real', 62), ('silent', 63), ('constant', 64), ('silent', 64), ('constant', 66)) v (x, n)`)
	w.exec(t, `INSERT INTO hidden_hosts (org_id, address_space_id, ip, eye_id, mac, hidden_on) SELECT 'acme', 'lan', ('192.0.2.' || n)::inet, 'east', ('00:00:5e:00:53:' || n)::macaddr, $1::timestamptz::date FROM generate_series(60, 65) n`, w.at(0))
	// This one is from after the update, by the word of a router that isn't there any more.
	w.exec(t, `INSERT INTO hidden_hosts (org_id, address_space_id, ip, eye_id, mac, hidden_on) VALUES ('acme', 'lan', '192.0.2.66', 'east', '00:00:5e:00:53:66', ($1::timestamptz AT TIME ZONE 'UTC')::date + 1)`, w.at(0))
	for hours, want := range [][]string{{"192.0.2.60", "192.0.2.61", "192.0.2.62", "192.0.2.63", "192.0.2.64", "192.0.2.65", "192.0.2.66"}, {"192.0.2.61", "192.0.2.62", "192.0.2.63", "192.0.2.65", "192.0.2.66"}} {
		if err := i.tidy(t.Context(), "acme", w.at(float64(60+hours*24*60))); err != nil {
			t.Fatal(err)
		}
		w.want(t, "who's hidden", hidden, want...)
	}
}

// A router that's out of service, or a VRF that's gone from the settings, still listed whom it had listed last. It never
// said anything of them any more, so nobody it had listed could end.
func TestIntegrationARouterThatIsntReadAnyMore(t *testing.T) {
	t.Parallel()
	still := absence.StillThere.Minutes()
	for name, tt := range map[string]struct{ outOfService, displaced, context, want string }{
		"it's out of service":      {"now()", "NULL", "", macB + " stale"},
		"it isn't at its address":  {"NULL", "now()", "", macB + " stale"},
		"its VRF is gone":          {"NULL", "NULL", "vrf guest", macB + " stale"},
		"it's only not read today": {"NULL", "NULL", "", macB + " active"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, _, read := onlyKnownToARouter(t, 3, -3000)
			read(0, true, reachable)
			w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at, displaced_at) VALUES ('acme', 'old', 'Old', '192.0.2.253', 'hq', 'lan', `+tt.outOfService+`, `+tt.displaced+`)`)
			w.exec(t, `INSERT INTO router_states (org_id, infrastructure_device_id, context, told_from, told_until, reached_at, shown) VALUES ('acme', 'old', $1, $2, $3, $3, true)`, tt.context, w.at(-3000), w.at(-60))
			w.exec(t, `INSERT INTO router_polls (org_id, infrastructure_device_id, context, polled_at) VALUES ('acme', 'old', $1, $2)`, tt.context, w.at(-60))
			w.exec(t, `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, context, address_space_id, ip, mac, first_at, poll_interval, stated_from) VALUES ('acme', 'before', 'old', $1, 'lan', '192.0.2.50', $2::text::macaddr, $3, '5 minutes', $3)`, tt.context, macB, w.at(-3000))
			for m := 20.0; m <= still+100; m += 20 {
				read(m, true, stale)
			}
			w.want(t, "in the end", bothMACs, tt.want, macC+" active")
		})
	}
}

// The router that a network uses doesn't say whom it reaches, and one on standby does. When the first forgot a quiet
// host, or all of them because it restarted, only the word of the other was left. That had never reached them, so they were gone at once.
func TestIntegrationAStandbyRouterDoesntDecide(t *testing.T) {
	t.Parallel()
	still := absence.StillThere.Minutes()
	for name, tt := range map[string]struct {
		told, stated any  // since when the first router has told, if it does
		nobody       bool // whether it hadn't reached anybody since the start, though it told
		want         string
	}{
		"the first one doesn't tell":             {nil, nil, false, macB + " active"},
		"it has only told since a while ago":     {still, 0.0, false, macB + " active"},
		"it doesn't say so of this entry":        {0.0, nil, false, macB + " active"},
		"it told for long that it isn't reached": {-3000.0, -3000.0, false, macB + " stale"},
		// That it hadn't reached this one either counted.
		"it told for long, and reached nobody at all": {-3000.0, -3000.0, true, macB + " active"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, _, read := onlyKnownToARouter(t, 4, -3000)
			when := func(v any) any {
				if m, ok := v.(float64); ok {
					return w.at(m)
				}
				return nil
			}
			read(0, true, stale)
			w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'first', 'First', '192.0.2.253', 'hq', 'lan')`)
			w.exec(t, `INSERT INTO router_states (org_id, infrastructure_device_id, told_from, told_until, reached_at, shown) VALUES ('acme', 'first', $1, greatest($1, $2::timestamptz), $2, true)`, when(tt.told), w.at(0))
			w.exec(t, `INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ('acme', 'first', $1)`, w.at(-20))
			w.exec(t, `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval, stated_from) VALUES ('acme', 'before', 'first', 'lan', '192.0.2.50', $1::text::macaddr, $2, '5 minutes', $3)`, macB, w.at(-3000), when(tt.stated))
			over := still + 200
			for m := 20.0; m < over; m += 20 {
				read(m, true, stale)
			}
			w.want(t, "while the first one lists it", bothMACs, macB+" active", macC+" active")
			w.exec(t, `INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ('acme', 'first', $1), ('acme', 'first', $2)`, w.at(over-5), w.at(over))
			w.exec(t, `UPDATE router_listings SET last_at = $1, end_at = $2 WHERE listing_id = 'before'`, w.at(over-5), w.at(over))
			w.exec(t, `UPDATE router_states SET told_until = $1, reached_at = CASE WHEN $2 THEN reached_at ELSE $1 END WHERE infrastructure_device_id = 'first'`, w.at(over), tt.nobody)
			read(over+20, true, stale)
			read(over+40, true, stale)
			w.want(t, "right after it has forgotten it", bothMACs, tt.want, macC+" active")
			for m := over + 60; m <= over+still+40; m += 20 {
				read(m, true, stale)
			}
			w.want(t, "a day later", bothMACs, macB+" stale", macC+" active")
		})
	}
}

// The only router of a network forgot a host for a moment and listed it again. That it had done so was taken for a sign
// of the host, as if another router had said so. The host may have left long ago.
func TestIntegrationTheOnlyRouterListsItAgain(t *testing.T) {
	t.Parallel()
	still := absence.StillThere.Minutes()
	w, _, r, read := onlyKnownToARouter(t, 4, 30)
	for m := 0.0; m < 600; m += 20 {
		read(m, true, stale)
	}
	delete(r.cache, "192.0.2.50")
	read(600, true, stale)
	r.cache["192.0.2.50"] = macB
	for m := 620.0; m < 620+still; m += 20 {
		read(m, true, stale)
	}
	w.want(t, "how often it was listed", `SELECT count(*) AS a FROM router_listings WHERE ip = '192.0.2.50'`, "2")
	w.want(t, "just before a day is over", bothMACs, macB+" active", macC+" active")
	w.want(t, "whether there was a sign of it", `SELECT (`+inventory.LastSign+`) IS NOT NULL AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+macB+`'`, "false")
	for m := 620 + still; m <= 680+still; m += 20 {
		read(m, true, stale)
	}
	w.want(t, "after it", bothMACs, macB+" stale", macC+" active")
	w.want(t, "whether nobody is told", `SELECT baseline AS a FROM events WHERE type = 'device.stale'`, "true")
}
