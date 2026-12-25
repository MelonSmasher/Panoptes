package topology

import (
	"fmt"
	"iter"
	"maps"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// The property tests run a fixed set of seeds by default. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 go test -run TestProperty ./internal/ingest/topology
//
// A failure prints its seed.
func seeds(t *testing.T, rounds uint64) iter.Seq[uint64] {
	t.Helper()
	first := uint64(0)
	for name, value := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*value = n
		}
	}
	return func(yield func(uint64) bool) {
		for i := range rounds {
			if !yield(first + i) {
				return
			}
		}
	}
}

func shuffled[T any](r *rand.Rand, list []T) []T {
	list = slices.Clone(list)
	r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	return list
}

// Property: a history is what the polls say, in whatever order they're added.
func TestPropertyHistoryDoesNotDependOnOrder(t *testing.T) {
	t.Parallel()
	type poll struct {
		at  time.Time
		has []Entry
	}
	for seed := range seeds(t, 300) {
		r := rand.New(rand.NewPCG(seed, 1))
		var polls []poll
		for i := range 1 + r.IntN(12) {
			p := poll{at: at(5 * i)}
			for m := range 3 {
				if r.IntN(2) == 0 {
					p.has = append(p.has, Entry{MAC: hw(m), VLAN: 30, Port: "p1"})
				}
			}
			polls = append(polls, p)
		}
		// Straight from the definition: a span is as many polls in a row as have the entry.
		want := map[Entry][]Span{}
		for m := range 3 {
			e := Entry{MAC: hw(m), VLAN: 30, Port: "p1"}
			before := false
			for _, p := range polls {
				has := slices.Contains(p.has, e)
				if has && before {
					want[e][len(want[e])-1].Last = p.at
				} else if has {
					want[e] = append(want[e], Span{p.at, p.at})
				}
				before = has
			}
		}
		var h History
		for _, p := range shuffled(r, append(slices.Clone(polls), polls[r.IntN(len(polls))])) {
			was := map[Entry][]Span{}
			for e, s := range h.Spans {
				was[e] = slices.Clone(s)
			}
			newest := func(h History) time.Time {
				if len(h.Polls) == 0 {
					return time.Time{}
				}
				return h.Polls[len(h.Polls)-1]
			}
			old := newest(h)
			changed := h.Add(p.at, shuffled(r, p.has))
			// Whatever isn't reported as changed is as it was, or only went on.
			for e, s := range h.Spans {
				if slices.Contains(changed, e) || reflect.DeepEqual(s, was[e]) {
					continue
				}
				last := len(s) - 1
				if len(was[e]) != len(s) || !was[e][last].Last.Equal(old) || !s[last].Last.Equal(newest(h)) || !s[last].First.Equal(was[e][last].First) {
					t.Fatalf("seed %d: %v went from %v to %v, and wasn't reported", seed, e, was[e], s)
				}
			}
		}
		if !reflect.DeepEqual(h.Spans, want) && len(h.Spans)+len(want) > 0 {
			t.Fatalf("seed %d: the history is\n  %v\nwant\n  %v", seed, h.Spans, want)
		}
	}
}

// world is a made-up network: a tree of switches with hosts on them. Some switches are polled,
// and some say who their neighbors are.
type world struct {
	parent []int // of each switch. The first one is the root.
	polled []bool
	speaks []bool // LLDP
	hosts  []int  // the switch of each host
	port   []int  // and its port there
}

func made(r *rand.Rand) *world {
	w := &world{}
	for i := range 2 + r.IntN(7) {
		w.parent = append(w.parent, max(0, r.IntN(max(i, 1))))
		w.polled = append(w.polled, r.IntN(4) > 0)
		w.speaks = append(w.speaks, r.IntN(4) > 0)
	}
	for range 4 + r.IntN(20) {
		w.hosts = append(w.hosts, r.IntN(len(w.parent)))
		w.port = append(w.port, r.IntN(4))
	}
	return w
}

func id(sw int) string { return fmt.Sprintf("s%d", sw) }

// link is the port of one switch that leads to its neighbor.
func link(to int) string { return fmt.Sprintf("to-%d", to) }

func hostPort(n int) string { return fmt.Sprintf("p%d", n) }

// path returns the switches from one to another, both included.
func (w *world) path(from, to int) []int {
	up := func(s int) (list []int) {
		for {
			list = append(list, s)
			if s == 0 {
				return list
			}
			s = w.parent[s]
		}
	}
	a, b := up(from), up(to)
	for len(a) > 1 && len(b) > 1 && a[len(a)-2] == b[len(b)-2] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	slices.Reverse(b)
	return append(a, b[1:]...)
}

// towards returns the port on which a switch hears something at another one.
func (w *world) towards(sw, at int, there string) string {
	if sw == at {
		return there
	}
	return link(w.path(sw, at)[1])
}

// look is what a poll of every switch gives: its roles' inputs, and the runs of every host.
// Switches hear each other's own address, and now and then an entry is missing.
//
// blind is how often a switch doesn't have another one's address: one time in that many, or
// never if it's 0.
func (w *world) look(r *rand.Rand, quiet, blind int) ([]Switch, map[identity.MAC][]Run, map[Place]int) {
	var switches []Switch
	runs, hosts := map[identity.MAC][]Run{}, map[Place]int{}
	for s := range w.parent {
		if !w.polled[s] {
			continue
		}
		x := Switch{Device: id(s), LinksRead: at(100), Forwards: ForwardsHosts, Carries: map[string][]string{}}
		for o := range w.parent {
			if w.parent[o] == s && o != 0 || s != 0 && w.parent[s] == o {
				x.Ports = append(x.Ports, Port{Name: link(o)})
				if w.speaks[o] {
					l := Link{Port: link(o), Last: at(100)}
					if w.polled[o] {
						l.Device = id(o)
					}
					x.Links = append(x.Links, l)
				}
			}
			if o != s && w.polled[o] && (blind == 0 || r.IntN(blind) > 0) {
				x.Carries[id(o)] = []string{w.towards(s, o, "")}
			}
		}
		for p := range 4 {
			x.Ports = append(x.Ports, Port{Name: hostPort(p)})
		}
		switches = append(switches, x)
		for h, at0 := range w.hosts {
			if quiet > 0 && r.IntN(quiet) == 0 {
				continue
			}
			first := r.IntN(100)
			port := w.towards(s, at0, hostPort(w.port[h]))
			run := seen(id(s), port, 30, first, 100)
			run.MAC = hw(h)
			runs[hw(h)] = append(runs[hw(h)], run)
			hosts[Place{id(s), port}]++
		}
	}
	return switches, runs, hosts
}

// Property: a host on a switch that's polled is found on its own port there, and nowhere else,
// whatever else is known. One that isn't found is one that its switch hasn't heard. The order
// of anything doesn't matter.
func TestPropertyHostsAreFoundWhereTheyAre(t *testing.T) {
	t.Parallel()
	found, missed, elsewhere := 0, 0, 0
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 2))
		w := made(r)
		quiet := []int{0, 5}[r.IntN(2)]
		switches, runs, hosts := w.look(r, quiet, 0)
		view := func(list []Switch) site {
			v := site{roles: map[Place]Role{}, hosts: hosts}
			for device, ports := range Assign(list) {
				for port, a := range ports {
					v.roles[Place{device, port}] = a.Role
				}
			}
			return v
		}
		one, other := view(switches), view(shuffled(r, switches))
		if !maps.Equal(one.roles, other.roles) {
			t.Fatalf("seed %d: the roles depend on the order: %v and %v", seed, one.roles, other.roles)
		}
		for h, sw := range w.hosts {
			list, waiting := Locate(runs[hw(h)], one)
			if again, _ := Locate(shuffled(r, runs[hw(h)]), other); !reflect.DeepEqual(list, again) {
				t.Fatalf("seed %d: host %d is at %v or at %v, depending on the order", seed, h, list, again)
			}
			if waiting || len(list) > 1 {
				t.Fatalf("seed %d: host %d is at %v (waiting: %v)", seed, h, list, waiting)
			}
			heard := slices.ContainsFunc(runs[hw(h)], func(x Run) bool { return x.Device == id(sw) })
			switch {
			case !w.polled[sw]:
				// Its switch says nothing, so it's at a port that leads there, if anywhere.
				if len(list) == 1 {
					elsewhere++
					var s int
					if _, err := fmt.Sscanf(list[0].Device, "s%d", &s); err != nil || list[0].Port != w.towards(s, sw, "") {
						t.Fatalf("seed %d: host %d on switch %d, which isn't polled, is at %v", seed, h, sw, list[0].Place)
					}
				}
			case len(list) == 1:
				found++
				if want := (Place{id(sw), hostPort(w.port[h])}); list[0].Place != want {
					t.Fatalf("seed %d: host %d is at %v, want %v\n%+v", seed, h, list[0].Place, want, w)
				}
			default:
				missed++
				if heard {
					t.Fatalf("seed %d: host %d isn't found, and its switch has it", seed, h)
				}
			}
		}
	}
	if found == 0 || missed == 0 || elsewhere == 0 {
		t.Errorf("%d hosts were found, %d missed and %d found behind another switch, want some of each", found, missed, elsewhere)
	}
}

// Property: if a switch isn't recognised as one, the hosts behind it are still found on their
// own ports, because there are fewer of them there. Only if there's nobody else behind it can
// a host seem to be on the way to itself.
func TestPropertyTheFewestHostsAreClosest(t *testing.T) {
	t.Parallel()
	helped := 0
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 4))
		w := made(r)
		for i := range w.speaks {
			w.speaks[i] = false
		}
		switches, runs, hosts := w.look(r, 0, 2)
		v := site{roles: map[Place]Role{}, hosts: hosts}
		for device, ports := range Assign(switches) {
			for port, a := range ports {
				v.roles[Place{device, port}] = a.Role
			}
		}
		for h, sw := range w.hosts {
			if !w.polled[sw] {
				continue
			}
			list, _ := Locate(runs[hw(h)], v)
			want := Place{id(sw), hostPort(w.port[h])}
			if len(list) != 1 || list[0].Place != want && hosts[list[0].Place] != hosts[want] {
				t.Fatalf("seed %d: host %d is at %v, want %v, with %v\n%+v", seed, h, list, want, hosts, w)
			}
			if list[0].Place == want && slices.ContainsFunc(runs[hw(h)], func(x Run) bool { return x.Device != id(sw) && v.Role(x.Device, x.Port) == Edge }) {
				helped++
			}
		}
	}
	if helped == 0 {
		t.Error("no seed had a switch that wasn't recognised")
	}
}

// Property: Changes never tells of a move to where the address already was, or from where it
// still is, and never tells the same thing twice.
func TestPropertyChangesMakeSense(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 500) {
		r := rand.New(rand.NewPCG(seed, 3))
		locations := func() []Location {
			byVLAN := map[uint32]Location{}
			for range r.IntN(4) {
				v := []uint32{0, 30, 40, 50}[r.IntN(4)]
				since := r.IntN(50)
				byVLAN[v] = Location{VLAN: v, Place: Place{id(r.IntN(2)), hostPort(r.IntN(2))}, Since: at(since), Last: at(since + r.IntN(50))}
			}
			var list []Location
			for _, v := range slices.Sorted(maps.Keys(byVLAN)) {
				list = append(list, byVLAN[v])
			}
			return list
		}
		was, now := locations(), locations()
		moves := map[[2]Place]bool{}
		for _, c := range Changes(was, now) {
			isAt := func(list []Location, p Place) bool {
				return slices.ContainsFunc(list, func(l Location) bool { return l.Place == p })
			}
			if !slices.Contains(was, c.From) || !slices.Contains(now, c.To) || !c.To.Since.After(c.From.Since) || !c.Moved && !c.VLANChanged {
				t.Fatalf("seed %d: from %v to %v: %+v", seed, was, now, c)
			}
			if c.Moved && (c.From.Place == c.To.Place || isAt(now, c.From.Place)) {
				t.Fatalf("seed %d: from %v to %v, it's told to have moved: %+v", seed, was, now, c)
			}
			if c.VLANChanged && (c.From.VLAN == c.To.VLAN || slices.ContainsFunc(now, func(l Location) bool { return l.VLAN == c.From.VLAN })) {
				t.Fatalf("seed %d: from %v to %v, it's told to have changed VLANs: %+v", seed, was, now, c)
			}
			if k := [2]Place{c.From.Place, c.To.Place}; c.Moved && !c.VLANChanged {
				if moves[k] {
					t.Fatalf("seed %d: from %v to %v, a move is told twice", seed, was, now)
				}
				moves[k] = true
			}
		}
	}
}
