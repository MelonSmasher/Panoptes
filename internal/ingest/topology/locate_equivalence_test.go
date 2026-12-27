package topology

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

func checkLocateHistory(t *testing.T, label string, runs []Run, v site) {
	t.Helper()
	want, waiting := locate639(runs, v)
	got, waits := Locate(runs, v)
	if waits != waiting || !slices.Equal(got, want) {
		t.Fatalf("%s: got %+v, waiting %t; want %+v, waiting %t\nruns: %+v", label, got, waits, want, waiting, runs)
	}
}

// The switch may tell several short stays in one VLAN, or leave the VLAN unknown.
// Two physical ports share an edge. The uplinks point in both directions.
func TestPropertyLocateHistory(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 639))
		v := site{
			roles: map[Place]Role{{"a", "up"}: Uplink, {"b", "up"}: Uplink, {"c", "up"}: Uplink, {"c", "quiet"}: Unknown},
			leads: map[Place]string{{"a", "up"}: "b", {"b", "up"}: "a", {"c", "up"}: "b"},
			since: map[Place]time.Time{{"a", "up"}: at(39 + r.IntN(3))},
			lags:  map[Place]Place{{"a", "2"}: {"a", "1"}, {"b", "2"}: {"a", "1"}},
			hosts: map[Place]int{{"a", "1"}: 3, {"b", "1"}: r.IntN(8)},
		}
		var runs []Run
		for _, device := range []string{"a", "b", "c"} {
			for _, vlan := range []uint32{0, 10, 20} {
				last := 100 - []int{0, 0, 1, 59, 60, 61}[r.IntN(6)]
				for range r.IntN(9) {
					first := last - r.IntN(25)
					port := []string{"1", "2", "quiet", "up"}[r.IntN(4)]
					if seed%4 == 0 {
						port = "up"
					}
					runs = append(runs, seen(device, port, vlan, first, last))
					last = first - []int{1, 5, 59, 60, 61}[r.IntN(5)]
				}
			}
		}
		checkLocateHistory(t, fmt.Sprintf("seed %d", seed), shuffled(r, runs), v)
	}
}

func TestLocateHistoryGaps(t *testing.T) {
	t.Parallel()
	v := site{
		roles: map[Place]Role{{"b", "up"}: Uplink, {"b", "quiet"}: Unknown},
		lags:  map[Place]Place{{"a", "2"}: {"a", "1"}, {"b", "2"}: {"a", "1"}},
	}
	// More than two days of readings at one logical port. An edge in another table
	// breaks a stay only if it starts and ends strictly inside the gap.
	var runs []Run
	for i := range 300 {
		end := 100 - i*10
		runs = append(runs, seen("a", []string{"1", "2"}[i%2], 10, end-4, end))
	}
	checkLocateHistory(t, "uninterrupted", runs, v)
	for _, port := range []string{"1", "2", "up", "quiet"} {
		for _, gap := range [][2]int{{90, 95}, {91, 95}, {91, 96}, {91, 91}, {81, 85}, {-2409, -2405}} {
			x := seen("b", port, 20, gap[0], gap[1])
			checkLocateHistory(t, fmt.Sprintf("port %s, gap %v", port, gap), append(runs, x), v)
		}
	}
	// A move within one table has its own interruption rule, even on an uplink.
	v.roles[Place{"a", "up"}] = Uplink
	checkLocateHistory(t, "same table", append(runs, seen("a", "up", 10, 91, 95)), v)
}

func TestLocateHistoryBetweenSwitches(t *testing.T) {
	t.Parallel()
	v := site{
		roles:    map[Place]Role{{"p", "1"}: Uplink, {"q", "1"}: Uplink, {"c", "9"}: Uplink, {"c", "2"}: Unknown},
		leads:    map[Place]string{{"p", "1"}: "c", {"q", "1"}: "c", {"c", "9"}: "p"},
		lags:     map[Place]Place{{"q", "1"}: {"p", "1"}},
		partners: map[Place]string{{"p", "1"}: "q", {"q", "1"}: "p"},
	}
	for _, recent := range []bool{false, true} {
		v.unread = map[string]bool{"q": !recent}
		for _, last := range []int{39, 40, 41, 100} {
			runs := []Run{seen("p", "1", 10, 0, 100), seen("q", "1", 10, 0, last)}
			label := fmt.Sprintf("partner read %t, last %d", recent, last)
			checkLocateHistory(t, label, runs, v)
			for _, port := range []string{"9", "2", "3"} {
				checkLocateHistory(t, label+" return "+port, append(runs, seen("c", port, 10, 0, 100)), v)
			}
		}
	}

	// Only the older run can make the current stay long enough to count.
	// A gap of an hour still joins the two. A visit to an edge during that
	// hour separates them, even if its table now only knows an uplink.
	v.unread = map[string]bool{"q": true}
	for _, end := range []int{4, 5, 6} {
		runs := []Run{seen("p", "1", 10, 0, end), seen("p", "1", 10, 65, 100), seen("c", "9", 10, 70, 80)}
		checkLocateHistory(t, fmt.Sprintf("gap %d", 65-end), runs, v)
		checkLocateHistory(t, fmt.Sprintf("interrupted gap %d", 65-end), append(runs, seen("c", "3", 10, 15, 20)), v)
	}
}

// The direct history search in promote/639. Keep it independent of the
// optimized search, sharing only the unchanged rules for resolving candidates.
func locate639(runs []Run, view View) (found []Location, waiting bool) {
	perVLAN := map[uint32][]candidate{}
	var passing []candidate
	type table struct {
		device string
		vlan   uint32
	}
	tables := map[table][]Run{}
	var heard time.Time
	for _, r := range runs {
		if r.Last.After(heard) {
			heard = r.Last
		}
		k := table{r.Device, r.VLAN}
		tables[k] = append(tables[k], r)
	}
	for k, list := range tables {
		// A switch has an address on one port at a time, so only the newest run says anything
		// about now. If that's on an uplink, the address isn't here.
		newest := list[0]
		for _, r := range list[1:] {
			if r.newer(newest) {
				newest = r
			}
		}
		role := view.Role(newest.Device, newest.Port)
		if role == Unknown {
			waiting = true
			continue
		}
		c := candidate{
			Location: Location{VLAN: k.vlan, Place: view.Place(newest.Device, newest.Port), Since: newest.First, Last: newest.Last},
			current:  newest.Current, fresh: newest.Polled.Sub(newest.Last) <= Linger && heard.Sub(newest.Last) <= Linger,
		}
		c.Since = stayedSince639(list, runs, c.Location, view)
		if role == Uplink {
			c.on, c.port, c.to = newest.Device, newest.Port, view.LeadsTo(newest.Device, newest.Port)
			passing = append(passing, c)
			continue
		}
		perVLAN[k.vlan] = append(perVLAN[k.vlan], c)
	}

	best := map[uint32]candidate{}
	for vlan, list := range perVLAN {
		best[vlan] = pick(list, view)
	}
	if len(best) == 0 && !waiting {
		for _, c := range between(passing, runs, heard, view) {
			best[c.VLAN] = c
		}
	}
	return settle(best), waiting
}

func stayedSince639(table, all []Run, at Location, view View) time.Time {
	here := slices.DeleteFunc(slices.Clone(table), func(r Run) bool { return view.Place(r.Device, r.Port) != at.Place })
	slices.SortFunc(here, func(a, b Run) int { return cmp.Or(b.Last.Compare(a.Last), b.First.Compare(a.First)) })
	since := at.Since
	for _, r := range here {
		if since.Sub(r.Last) > Linger {
			break
		}
		elsewhere := func(o Run) bool { return view.Place(o.Device, o.Port) != at.Place }
		if slices.ContainsFunc(table, func(o Run) bool { return o.Last.After(r.Last) && o.First.Before(since) && elsewhere(o) }) ||
			slices.ContainsFunc(all, func(o Run) bool {
				return o.First.After(r.Last) && o.Last.Before(since) && elsewhere(o) && view.Role(o.Device, o.Port) == Edge
			}) {
			break
		}
		if r.First.Before(since) {
			since = r.First
		}
	}
	return since
}
