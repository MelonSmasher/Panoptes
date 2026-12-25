package absence_test

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// poll reads the cache of a router that has these addresses, each with a MAC.
func (w *world) poll(minute int, has map[string]string) error {
	return w.pollReaching("router", minute, has)
}

// pollReaching is a poll that finds that the router has just reached some of these addresses.
func (w *world) pollReaching(router string, minute int, has map[string]string, reached ...string) error {
	p := identity.CachePoll{Table: identity.Table{Router: router}, StartedAt: at(minute), ReceivedAt: at(minute), Interval: 5 * time.Minute}
	for ip, hw := range has {
		p.Entries = append(p.Entries, identity.CacheEntry{Space: "s1", Site: "site1", IP: netip.MustParseAddr(ip), MAC: mac(hw), Reached: slices.Contains(reached, ip)})
	}
	for i := range p.Entries {
		p.Entries[i].Reached = p.Entries[i].Reached && (!w.constant && w.says[router] == "" || w.telling[router].Shown)
	}
	b := identity.Batch{Org: "org1", Now: at(minute), CachePolls: []identity.CachePoll{p}}
	st, err := w.eng.Load(context.Background(), w.Store, b)
	if err != nil {
		return err
	}
	ch, err := w.eng.Apply(st, b)
	if err != nil {
		return err
	}
	if w.telling == nil {
		w.telling, w.stated = map[string]absence.Telling{}, map[string]time.Time{}
	}
	// Besides those, there's always somebody that it hasn't just reached.
	said := absence.Said{Told: !w.mute, Reached: !w.mute && len(reached) > 0, Otherwise: !w.mute && !w.constant}
	switch w.says[router] {
	case "mute":
		said = absence.Said{}
	case "constant":
		said = absence.Said{Told: true, Reached: true}
	}
	w.telling[router] = w.telling[router].Read(at(minute), max(w.every, 5*time.Minute), said)
	if !w.outside && w.telling[router].Shown {
		w.NoteReached(p)
	}
	for ip := range has {
		if k := router + ip; !said.Told || w.outside {
			delete(w.stated, k)
		} else if w.stated[k].IsZero() {
			w.stated[k] = at(minute)
		}
	}
	return w.commit(ch)
}

func (l *lab) cached(minute int, has map[string]string) {
	l.Helper()
	if err := l.poll(minute, has); err != nil {
		l.Fatal(err)
	}
}

// Broken in use: a host was overheard and left again before any sweep. A router with Linux went on listing it, so it
// stayed for good.
func TestARoutersCacheIsNoSign(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		by   []identity.Observation // before the router had it
		run  func(started int) absence.Run
		want string // its binding after five hours
	}{
		{"it was overheard at that address", []identity.Observation{saw(identity.MethodARP, 2, ip1, macA)}, func(m int) absence.Run { return arpSweep(m) }, "closed at 90"},
		{"nobody sweeps there", []identity.Observation{saw(identity.MethodARP, 2, ip1, macA)}, nil, "open"},
		{"another eye sweeps there", []identity.Observation{saw(identity.MethodARP, 2, ip1, macA)}, func(m int) absence.Run { return arpSweep(m, by("eye2")) }, "open"},
		{"only a router knows it", nil, func(m int) absence.Run { return arpSweep(m) }, "open"},
		{"it was overheard at another address there", []identity.Observation{saw(identity.MethodARP, 2, ip2, macA)}, func(m int) absence.Run { return arpSweep(m) }, "closed at 90"},
		{"it was overheard in another network", []identity.Observation{saw(identity.MethodARP, 2, "198.51.100.7", macA)}, func(m int) absence.Run { return arpSweep(m) }, "open"},
		{"it only asked a DHCP server", []identity.Observation{saw(identity.MethodDHCP, 2, ip1, macA)}, func(m int) absence.Run { return arpSweep(m) }, "open"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.watches = append(l.watches, absence.Watch{Reporter: "router", From: at(0)}, absence.Watch{Reporter: "eye2", From: at(0)})
			if len(tt.by) > 0 {
				l.see(tt.by...)
			}
			for m := 5; m <= 300; m += 5 {
				l.cached(m, map[string]string{ip1: macA})
				if tt.run != nil && m%30 == 0 {
					l.miss(tt.run(m))
				}
				l.tick(m + 2)
			}
			l.want("the binding", l.binding(ip1), tt.want)
		})
	}
}

// It ends for the longer of an hour and two sweeps, and only while the eye is listening. Whoever is heard now and then,
// like a phone that sleeps, stays.
func TestHowLongARememberedHostStays(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		heard []int // when the eye overhears it
		every int   // how often it's swept
		away  [2]int
		want  string
	}{
		{"never again", []int{2}, 30, [2]int{}, "closed at 90"},
		{"heard every 50 minutes", []int{2, 52, 102, 152, 202, 252, 302}, 30, [2]int{}, "open"},
		{"swept every two hours", []int{2}, 120, [2]int{}, "closed at 241"},
		{"the eye is off for a while", []int{2}, 30, [2]int{20, 200}, "closed at 270"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}}
			if tt.away[1] > 0 {
				l.watches[1].Until = at(tt.away[0])
				l.watches = append(l.watches, absence.Watch{Reporter: "eye1", From: at(tt.away[1])})
			}
			for m := 1; m <= 330; m++ {
				if slices.Contains(tt.heard, m) {
					l.see(saw(identity.MethodARP, m, ip1, macA))
				}
				if m%5 == 0 {
					l.cached(m, map[string]string{ip1: macA})
				}
				if m%tt.every == 0 && (m < tt.away[0] || m >= tt.away[1]) {
					l.miss(arpSweep(m))
				}
				if m%5 == 2 {
					l.tick(m)
				}
			}
			l.want("the binding", l.binding(ip1), tt.want)
		})
	}
}

// Only an eye that sweeps a network can tell that it's quiet there. Another one may know the host as well, from its own network
// or because it has overheard it here.
func TestAnotherEyeDoesntListenHere(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		minute int
		ip     string
	}{"it knows the host from its own network": {300, "198.51.100.7"}, "it has overheard it here": {600, ip1}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.watches = []absence.Watch{
				{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0), Until: at(637)}, {Reporter: "eye1", From: at(800)}, {Reporter: "eye2", From: at(0)},
			}
			other := saw(identity.MethodARP, tt.minute, tt.ip, macA)
			other.Reporter = "eye2"
			l.see(saw(identity.MethodARP, 2, ip2, macA))
			l.see(other)
			for m := 600; m <= 900; m += 5 {
				l.cached(m, map[string]string{ip1: macA})
				if m%30 == 5 && (m < 637 || m >= 800) {
					l.miss(arpSweep(m))
				}
				if m%30 == 15 {
					x := arpSweep(m, by("eye2"))
					x.Range, x.Prefix = "range2", netip.MustParsePrefix("198.51.100.0/24")
					l.miss(x)
				}
				l.tick(m + 2)
				if want := map[bool]string{true: "open", false: "closed at 845"}[m < 845]; l.binding(ip1) != want {
					t.Fatalf("minute %d: the binding is %s, want %s", m, l.binding(ip1), want)
				}
			}
		})
	}
}

// A laptop leaves. No sweep asks for its IPv6 address, and a router remembers that too.
func TestAnIPv6AddressThatIsLeftBehind(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		answers bool // whether it had answered sweeps
		stays   bool
		only6   bool // whether nobody has ever seen an IPv4 address of it
		want    string
		status  identity.DeviceStatus
	}{
		"it was only overheard":     {want: "closed", status: identity.StatusStale},
		"it had answered":           {answers: true, want: "closed", status: identity.StatusStale},
		"it's there":                {answers: true, stays: true, want: "open", status: identity.StatusActive},
		"nobody knows where it was": {only6: true, want: "open", status: identity.StatusActive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}}
			l.see(saw(identity.MethodND, 2, v6a, macA))
			has := map[string]string{v6a: macA}
			if !tt.only6 {
				has[ip1] = macA
				l.see(saw(identity.MethodARP, 2, ip1, macA))
			}
			for m := 5; m <= 420; m += 5 {
				if m%30 == 0 && (tt.answers && m == 30 || tt.stays) {
					l.see(saw(identity.MethodARPSweep, m, ip1, macA))
				}
				l.cached(m, has)
				if m%30 == 0 {
					l.miss(arpSweep(m))
				}
				l.tick(m + 2)
			}
			b, _ := l.Holder(key(v6a))
			l.want("its IPv6 address", map[bool]string{true: "open", false: "closed"}[b.Open() && b.Device != ""], tt.want)
			l.want("the device", l.device(macA).Status, tt.status)
		})
	}
}

// A laptop comes back to another network, where it only has an IPv6 address, and the eye there goes off. Nobody can tell that it
// has left again. The eye of the network where it was before can't, whoever has heard the laptop meanwhile.
func TestAnIPv6AddressCanBeInAnotherNetwork(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		heard  identity.Method // by the eye there, right before it goes off
		ends   int             // once that eye has listened for an hour in all
		routed bool            // whether there's a network too that an eye can only ask from afar
	}{
		"only the router has noticed":   {ends: 455},
		"it was heard at that address":  {heard: identity.MethodND, ends: 460},
		"it has announced a service":    {heard: identity.MethodMDNS, ends: 460},
		"there's a routed network, too": {routed: true, ends: 455},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}, {Reporter: "eye2", From: at(0), Until: at(206)}, {Reporter: "eye2", From: at(400)}}
			eye := func(name, net string, attached bool) absence.Post {
				return absence.Post{Reporter: name, Space: "s1", Prefix: netip.MustParsePrefix(net), Swept: true, Attached: attached, From: at(0)}
			}
			l.posts = []absence.Post{eye("eye1", "192.0.2.0/24", true), eye("eye2", "198.51.100.0/24", true)}
			if tt.routed {
				l.posts = append(l.posts, eye("eye3", "203.0.113.0/24", false))
			}
			l.see(saw(identity.MethodARP, 2, ip1, macA))
			has := map[string]string{ip1: macA}
			for m := 5; m <= 480; m += 5 {
				if m == 200 {
					has[v6a] = macA
				}
				l.cached(m, has)
				if m == 205 && tt.heard != "" {
					o := saw(tt.heard, m, map[bool]string{true: v6a}[tt.heard == identity.MethodND], macA)
					o.Reporter = "eye2"
					l.see(o)
				}
				if m%30 == 0 {
					l.miss(arpSweep(m))
				}
				l.tick(m + 2)
				if b, held := l.Holder(key(v6a)); m >= 200 && (held && b.Open()) != (m < tt.ends) {
					t.Fatalf("minute %d: its IPv6 address is held: %t", m, held)
				}
			}
		})
	}
}

// That an eye has met this very IPv6 address says where the laptop is only if nobody has met it since, and only if that eye has
// been silent for long enough itself.
func TestWhoHasMetAnIPv6Address(t *testing.T) {
	t.Parallel()
	sweptBy := by
	by := func(eye string, o identity.Observation) identity.Observation { o.Reporter = eye; return o }
	for name, tt := range map[string]struct {
		seen   map[int][]identity.Observation
		sweeps []int // when eye2 sweeps the first network too
		off    int   // when it goes off, until 400
		ends   int
	}{
		"another eye has met it since": {
			seen: map[int][]identity.Observation{2: {saw(identity.MethodARP, 2, ip1, macA), saw(identity.MethodND, 2, v6a, macA)}, 50: {by("eye2", saw(identity.MethodND, 50, v6a, macA))}},
			off:  51, ends: 460,
		},
		"the eye that has met it went off too early": {
			seen:   map[int][]identity.Observation{2: {saw(identity.MethodARP, 2, ip1, macA), by("eye2", saw(identity.MethodARP, 2, ip1, macA))}, 50: {by("eye2", saw(identity.MethodND, 50, v6a, macA))}},
			sweeps: []int{55, 85}, off: 86, ends: 425,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}, {Reporter: "eye2", From: at(0), Until: at(tt.off)}, {Reporter: "eye2", From: at(400)}}
			for eye, net := range map[string]string{"eye1": "192.0.2.0/24", "eye2": "198.51.100.0/24"} {
				l.posts = append(l.posts, absence.Post{Reporter: eye, Space: "s1", Prefix: netip.MustParsePrefix(net), Swept: true, Attached: true, From: at(0)})
			}
			for m := 1; m <= 480; m++ {
				if o := tt.seen[m]; len(o) > 0 {
					l.see(o...)
				}
				if m%5 == 0 {
					l.cached(m, map[string]string{ip1: macA, v6a: macA})
				}
				if m%30 == 0 {
					l.miss(arpSweep(m))
				}
				if slices.Contains(tt.sweeps, m) {
					l.miss(arpSweep(m, sweptBy("eye2")))
				}
				if m%5 != 2 {
					continue
				}
				l.tick(m)
				if b, held := l.Holder(key(v6a)); m > 50 && (held && b.Open()) != (m < tt.ends) {
					t.Fatalf("minute %d: its IPv6 address is held: %t", m, held)
				}
			}
		})
	}
}

// An eye has overheard a laptop in one network, and sweeps another one, where hosts are kept from it. Its silence there says
// nothing, though both are in the same address space.
func TestAnIPv6AddressWhereNobodyWasSeen(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}}
	l.see(saw(identity.MethodARP, 2, "198.51.100.7", macA))
	has := map[string]string{}
	for m := 5; m <= 480; m += 5 {
		if m == 10 {
			has[ip1], has[v6a] = macA, macA
		}
		if m == 100 { // another one has its address now
			has[ip1] = macB
			l.see(saw(identity.MethodARPSweep, m, ip1, macB))
		}
		l.cached(m, has)
		if m%30 == 0 {
			l.miss(arpSweep(m))
		}
		l.tick(m + 2)
	}
	if b, held := l.Holder(key(v6a)); !held || b.MAC != mac(macA) {
		t.Error("its IPv6 address has ended, though no eye has ever seen it in that network")
	}
}

// What's left behind is looked at every two minutes. That mustn't take all that has happened since the laptop's last IPv4 address.
func TestWhatIsLeftBehindTakesNoMonthsOfRuns(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}, {Reporter: "eye2", From: at(0), Until: at(1)}}
	l.posts = []absence.Post{post("eye1", 0, 0), {Reporter: "eye2", Space: "s1", Prefix: netip.MustParsePrefix("198.51.100.0/24"), Swept: true, Attached: true, From: at(0)}}
	l.posts[0].Attached = true
	l.see(saw(identity.MethodARP, 2, ip1, macA))
	for m := 30; m <= 120; m += 30 {
		l.miss(arpSweep(m))
	}
	l.tick(125)
	l.want("its IPv4 address", l.binding(ip1), "closed at 62")
	for _, days := range []int{10, 20, 40} {
		l.cached(days*day, map[string]string{v6a: macA})
		l.cached(days*day+90, map[string]string{v6a: macA})
		l.asked = time.Time{}
		l.tick(days*day + 91)
		if back := at(days*day + 91).Sub(l.asked); l.asked.IsZero() || back > 8*24*time.Hour {
			t.Errorf("after %d days, it asks for all since %v ago", days, back)
		}
	}
}

// Who had left long before the rule changed isn't news. Who leaves afterwards is.
func TestWhoHadLeftBeforeTheUpdateIsNoNews(t *testing.T) {
	t.Parallel()
	const changed = 240
	for name, tt := range map[string]struct {
		heard int // for the last time
		news  bool
	}{"long before": {2, false}, "just before": {225, true}, "after it": {300, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.ruleSince = at(changed)
			l.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}}
			for m := 1; m <= 600; m++ {
				if m == 2 || m <= tt.heard && m%45 == 0 {
					l.see(saw(identity.MethodARP, m, ip1, macA))
				}
				if m%5 == 0 {
					l.cached(m, map[string]string{ip1: macA})
				}
				if m >= changed && m%30 == 0 { // the version before didn't end it
					l.miss(arpSweep(m))
					l.tick(m + 2)
				}
			}
			var news []bool
			for _, e := range l.events {
				if e.Type == identity.EventStale {
					news = append(news, !e.Baseline)
				}
			}
			l.want("whether it's news", news, []bool{tt.news})
		})
	}
}

// visit is one stay of a guest. It has a new IPv6 address each time, and the router may know that before the IPv4 one.
type visit struct {
	came, left int
	ip, v6     string
	later      int    // how long after it came it begins to use its IPv4 address
	eye        string // who overhears it, eye1 or eye2. Each sweeps one of the two networks, and hears the other one too
	first      int    // and when for the first time, after that
	shown      int    // when somebody saw it at its address for the first time, or 0
	unheard    int    // for how long its eye has been listening since it heard it, or since it began to use its address
	begun      int    // when its eye heard it for the first time, or 0. Before it uses IPv4, that's by its IPv6 address, or by mDNS
	lost       bool   // whether its eye has been off since then, while the other one swept its network and heard nothing
}

// guest is a host that comes and goes.
type guest struct {
	hw      string
	visits  []visit
	answers bool // sweeps
	every   int  // how long an eye listens at most until it overhears it
	// hidden says that the network keeps it from the eyes, though the one that sweeps there had seen it long before.
	hidden bool
	quiet  bool            // whether it doesn't use ARP again after the first time, but announces its services
	known  map[string]bool // the networks where the eye that sweeps there has seen it
}

func (g guest) at(minute int) *visit {
	for i := range g.visits {
		if v := &g.visits[i]; v.came <= minute && minute < v.left {
			return v
		}
	}
	return nil
}

// Property: a router never forgets anybody. Whoever has left where an eye sweeps is given up all the same, however short
// the visit was, and whoever is there never is, whether they answer sweeps or are only heard now and then. It doesn't matter
// who of the eyes hears them, or that they were there before. What an eye saw long ago says nothing.
func TestPropertyARouterKeepsNobody(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	nets, sweeps := []string{"192.0.2", "198.51.100"}, map[string]string{"eye1": "192.0.2", "eye2": "198.51.100"}
	happened := map[string]int{}
	for seed := range seeds(t, 25) {
		r := rand.New(rand.NewPCG(seed, 3))
		w, err := newWorld()
		if err != nil {
			t.Fatal(err)
		}
		w.PutCoverage(identity.Coverage{Space: "s1", Prefix: netip.MustParsePrefix("198.51.100.0/24"), Interval: interval, From: t0.Add(-time.Hour)})
		var guests []guest
		for n := range 5 {
			g := guest{hw: fmt.Sprintf("00:00:5e:00:53:2%d", n), answers: r.IntN(3) == 0, every: 10 + r.IntN(45), hidden: r.IntN(5) == 0, quiet: r.IntN(4) == 0, known: map[string]bool{}}
			came := r.IntN(day / 3)
			for k := range 1 + r.IntN(3) {
				v := visit{came: came, ip: fmt.Sprintf("%s.%d", pick(r, nets...), 20+10*n+r.IntN(2)), v6: fmt.Sprintf("2001:db8::%d%d", n+1, k), later: pick(r, 0, 0, 12, 40, 100, 1000), eye: pick(r, "eye1", "eye2"), first: 1 + r.IntN(20)}
				v.left = v.came + pick(r, 25, 70, 200, 500)
				if g.hidden {
					v.later, v.left, v.ip = 0, v.came+3*day, fmt.Sprintf("192.0.2.%d", 20+10*n)
				}
				g.visits, came = append(g.visits, v), v.left+pick(r, 20, 100, 300)
			}
			if g.hidden {
				g.answers, g.quiet = false, false
				w.long = append(w.long, absence.Glimpse{Space: "s1", IP: netip.MustParseAddr("192.0.2.99"), MAC: mac(g.hw), Reporter: "eye1", Last: at(-40 * day)})
				happened["hidden"]++
			}
			guests = append(guests, g)
		}
		w.watches = []absence.Watch{{Reporter: "router", From: at(0)}, {Reporter: "eye1", From: at(0)}, {Reporter: "eye2", From: at(0)}}
		watch := map[string]int{"eye1": 1, "eye2": 2}
		for _, eye := range []string{"eye1", "eye2"} {
			w.posts = append(w.posts, absence.Post{Reporter: eye, Space: "s1", Prefix: netip.MustParsePrefix(sweeps[eye] + ".0/24"), Swept: true, Attached: true, Every: interval, From: at(-60)})
		}
		up, cache := map[string]bool{"eye1": true, "eye2": true}, map[string]string{}
		fail := func(minute int, err error) {
			if err != nil {
				t.Fatalf("seed %d, minute %d; to run it alone: %s=%d %s=1\n%v", seed, minute, seedOffset, seed, seedRounds, err)
			}
		}
		story := func(g guest) string {
			out := []string{fmt.Sprintf("%+v", g)}
			d, _ := w.owner(g.hw)
			for _, b := range w.AllBindings() {
				if b.Device == d.ID {
					out = append(out, fmt.Sprintf("%v from %d to %d %s, %v", b.Addr.IP, minute(b.OpenedAt), minute(b.ClosedAt), b.CloseReason, b.Sources))
				}
			}
			return strings.Join(out, "\n")
		}
		for m := 0; m <= 3*day; m++ {
			settled := m > 2*day
			for n, eye := range []string{"eye1", "eye2"} {
				// It goes off right after a sweep and is back right before one. So it can have asked twice in vain by then, and
				// still not have listened for long enough.
				if up[eye] && m%60 == 34+11*n && !settled && r.IntN(8) == 0 || !up[eye] && m%30 == 11*n && r.IntN(4) == 0 || settled && !up[eye] {
					if up[eye] = !up[eye]; up[eye] {
						w.watches, watch[eye] = append(w.watches, absence.Watch{Reporter: eye, From: at(m)}), len(w.watches)
					} else {
						w.watches[watch[eye]].Until = at(m)
						happened["outage"]++
					}
				}
			}
			var heard []identity.Observation
			found := map[string][]identity.Observation{}
			for i := range guests {
				g := &guests[i]
				v := g.at(m)
				if v == nil {
					continue
				}
				uses := m-v.came >= v.later
				if m%5 == 1 {
					cache[v.v6] = g.hw
					if uses {
						cache[v.ip] = g.hw
					}
				}
				net := v.ip[:strings.LastIndex(v.ip, ".")]
				if !g.hidden && !up[v.eye] && sweeps[v.eye] != net {
					v.lost = true
				}
				if !g.hidden && up[v.eye] {
					v.unheard++
				}
				if v.begun < v.came+v.later && uses && v.shown == 0 && v.unheard < v.first {
					v.begun = 0 // it uses IPv4 from now on, and hasn't been heard with that
				}
				if v.begun == 0 && v.unheard >= v.first || v.unheard >= g.every {
					v.begun = m
					list := []identity.Observation{saw(identity.MethodARP, m, v.ip, g.hw), saw(identity.MethodND, m, v.v6, g.hw)}
					if v.unheard = 0; g.quiet && (v.shown > 0 || !uses) {
						list = []identity.Observation{saw(identity.MethodMDNS, m, "", g.hw)}
					} else if !uses {
						list = list[1:]
						happened["IPv6 first"]++
					} else {
						g.known[net], v.shown, v.lost = g.known[net] || sweeps[v.eye] == net, cmp.Or(v.shown, m), false
					}
					for _, o := range list {
						o.Reporter = v.eye
						heard = append(heard, o)
					}
				}
				if g.answers && uses {
					found[net] = append(found[net], saw(identity.MethodARPSweep, m, v.ip, g.hw))
				}
			}
			if len(heard) > 0 {
				fail(m, w.observe(at(m), nil, heard...))
			}
			if m%5 == 1 && len(cache) > 0 {
				fail(m, w.poll(m, cache))
			}
			for n, eye := range []string{"eye1", "eye2"} {
				if m%30 != 2+11*n || !up[eye] {
					continue
				}
				list := found[sweeps[eye]]
				for i := range list {
					list[i].Reporter = eye
				}
				for _, g := range guests {
					if slices.ContainsFunc(list, func(o identity.Observation) bool { return o.MAC == mac(g.hw) }) {
						g.known[sweeps[eye]] = true
						if v := g.at(m); v.shown == 0 {
							v.shown = m
						}
					}
				}
				x := arpSweep(m, by(eye))
				x.Range, x.Prefix = eye, netip.MustParsePrefix(sweeps[eye]+".0/24")
				x.FinishedAt = at(m).Add(20 * time.Second)
				done := x.FinishedAt
				fail(m, w.observe(done, []identity.Sweep{{ID: x.ID, Range: x.Range, Space: x.Space, Prefix: x.Prefix, StartedAt: x.StartedAt, FinishedAt: done, ReceivedFrom: done, ReceivedUntil: done}}, list...))
				_, err := w.decide(done, x)
				fail(m, err)
			}
			if m%5 == 4 {
				_, err := w.decide(at(m))
				fail(m, err)
			}
			for _, g := range guests {
				v := g.at(m)
				// Once it's lost, announcements say that it's there, but not where. It's back when its eye overhears ARP.
				if v == nil || v.lost {
					continue
				}
				if b, held := w.Holder(key(v.v6)); m-v.came > 6 && (!held || b.MAC != mac(g.hw)) {
					t.Fatalf("seed %d, minute %d: %s is there, but its IPv6 address isn't any more\n%s", seed, m, g.hw, story(g))
				}
				if b, held := w.Holder(key(v.ip)); (g.hidden || v.shown > 0) && m-max(v.came, v.shown) > 6 && (!held || b.MAC != mac(g.hw)) {
					t.Fatalf("seed %d, minute %d: %s is there, but its address isn't any more\n%s", seed, m, g.hw, story(g))
				}
			}
		}
		for _, g := range guests {
			// Where the eye that sweeps has never seen it, it stays.
			if g.hidden || slices.ContainsFunc(g.visits, func(v visit) bool { return !g.known[v.ip[:strings.LastIndex(v.ip, ".")]] }) {
				continue
			}
			happened["departure"]++
			if d, _ := w.owner(g.hw); d.Status != identity.StatusStale {
				t.Fatalf("seed %d: %s has left, and is still %s\n%s", seed, g.hw, d.Status, story(g))
			}
		}
	}
	for _, what := range []string{"outage", "departure", "hidden", "IPv6 first"} {
		if happened[what] == 0 && os.Getenv(seedRounds) == "" {
			t.Errorf("no seed had a %s", what)
		}
	}
}
