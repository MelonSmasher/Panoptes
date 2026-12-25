package absence_test

import (
	"fmt"
	"iter"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// The property tests run a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 go test -run TestProperty ./internal/absence
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

// seeds yields the seeds a property test should try: rounds of them from zero, unless the
// environment says otherwise.
func seeds(t *testing.T, rounds uint64) iter.Seq[uint64] {
	t.Helper()
	// Every train that changes this package waits for these, so it only gets a sample. The
	// nightly run tries more, and other ones each time.
	rounds = max(rounds/8, 5)
	first := uint64(0)
	for name, value := range map[string]*uint64{seedOffset: &first, seedRounds: &rounds} {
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

func pick[T any](r *rand.Rand, from ...T) T { return from[r.IntN(len(from))] }

// sight is one time that the host was seen, by one eye.
type sight struct {
	minute   int
	method   identity.Method
	reporter string
}

// names reports whether it was the host at its address that was seen: neither an answer without a
// MAC, nor a MAC without an address.
func (x sight) names() bool {
	return x.method != identity.MethodIPSweep && x.method != identity.MethodMDNS && x.method != identity.MethodSNMPFDB
}

// scene is one host at one address, and everything that eyes did or didn't do about it. All
// times are whole minutes.
type scene struct {
	sights  []sight
	runs    []absence.Run
	watches []absence.Watch
	gaps    []absence.Gap
	posts   []absence.Post
	probe   absence.Probe
	// found is an eye whose ARP sweeps found the host long before, somewhere else.
	found string
	// unclaimed is when the address last answered without anybody being able to tell who it was, or 0.
	unclaimed int
	now       int
}

func (s scene) String() string {
	var b strings.Builder
	for _, x := range s.sights {
		fmt.Fprintf(&b, "- %s by %s at %d\n", x.method, x.reporter, x.minute)
	}
	for _, r := range s.runs {
		fmt.Fprintf(&b, "- run %s from %d to %d, complete=%v, skipped=%v, silent=%d, ports=%v, blanket=%v\n",
			r.ID, minute(r.StartedAt), minute(r.FinishedAt), r.Complete, r.Skipped, len(r.Silent), r.TCPPorts, r.BlanketResponder)
	}
	for _, w := range s.watches {
		fmt.Fprintf(&b, "- %s %q listens from %d to %d, prefix %s\n", w.Reporter, w.Method, minute(w.From), minute(w.Until), w.Prefix)
	}
	for _, g := range s.gaps {
		fmt.Fprintf(&b, "- %s lost %d to %d, overheard=%v\n", g.Reporter, minute(g.From), minute(g.Until), g.Overheard)
	}
	for _, p := range s.posts {
		fmt.Fprintf(&b, "- %s is to look at %q %s from %d to %d, swept=%v, every %v\n", p.Reporter, p.Space, p.Prefix, minute(p.From), minute(p.Until), p.Swept, p.Every)
	}
	fmt.Fprintf(&b, "- it last answered on port %d; %q had found it before; somebody answered at %d; now it's %d\n", s.probe, s.found, s.unclaimed, s.now)
	return b.String()
}

func randomScene(r *rand.Rand) scene {
	s := scene{now: 150 + r.IntN(400), probe: pick(r, absence.ProbeICMP, 443, 8080)}
	eye := func() string { return pick(r, "eye1", "eye1", "eye1", "eye2") }
	looker := func() string { return pick(r, "eye1", "eye1", "eye1", "eye2", "eye3") } // the third never sees it
	// When its MAC was seen. An IP sweep's answers come at the same moments, so that they join.
	last := 20 + r.IntN(100)
	for range 1 + r.IntN(4) {
		m := r.IntN(last)
		s.sights = append(s.sights, sight{m, pick(r, identity.MethodARPSweep, identity.MethodARPRefresh, identity.MethodNeighborTable, identity.MethodARP), eye()})
		if r.IntN(3) == 0 {
			s.sights = append(s.sights, sight{m, identity.MethodIPSweep, eye()})
		}
	}
	if r.IntN(4) == 0 { // nothing has ever confirmed that it's there
		for i := range s.sights {
			s.sights[i].method = pick(r, identity.MethodNeighborTable, identity.MethodARP)
		}
	}
	if r.IntN(2) == 0 {
		s.found = eye()
	}
	if r.IntN(4) == 0 {
		s.unclaimed = 1 + r.IntN(s.now-1)
	}
	if r.IntN(3) == 0 {
		s.sights = append(s.sights, sight{r.IntN(200), identity.MethodMDNS, eye()}) // without an address
	}
	if r.IntN(4) == 0 {
		s.sights = append(s.sights, sight{r.IntN(200), identity.MethodSNMPFDB, "switch1"})
	}
	used := map[int]bool{}
	methods := []identity.Method{identity.MethodARPSweep, identity.MethodARPRefresh, identity.MethodIPSweep}
	methods = methods[:1+r.IntN(3)]
	for range r.IntN(16) {
		m := r.IntN(s.now-4) / 4 * 4 // so that no two overlap
		if used[m] {
			continue
		}
		used[m] = true
		opts := []option{by(looker()), ports(443), silent(ip2, macB)}
		if r.IntN(5) > 0 {
			opts = append(opts, silent(ip1, macA))
		}
		if r.IntN(6) == 0 {
			opts = append(opts, skipping("192.0.2.0/29"))
		}
		if r.IntN(6) == 0 {
			opts = append(opts, failed("path"))
		}
		if r.IntN(6) == 0 {
			opts = append(opts, blanket())
		}
		if r.IntN(8) == 0 {
			opts = append(opts, func(r *absence.Run) { r.Range = "range2" })
		}
		x := run(pick(r, methods...), m, opts...)
		x.FinishedAt = at(m + 1 + r.IntN(3))
		s.runs = append(s.runs, x)
	}
	for _, reporter := range []string{"eye1", "eye2", "eye3", "switch1"} {
		for m := -r.IntN(50); m < s.now; {
			w := absence.Watch{Reporter: reporter, From: at(m)}
			if m += 20 + r.IntN(400); m < s.now || r.IntN(2) == 0 {
				w.Until = at(m)
			}
			if r.IntN(6) == 0 {
				w.Method = pick(r, identity.MethodARP, identity.MethodNeighborTable, identity.MethodARPSweep)
			}
			if r.IntN(4) == 0 { // in some places only: around the host, or not
				w.Prefix = netip.MustParsePrefix(pick(r, "192.0.2.0/24", "192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"))
			}
			s.watches = append(s.watches, w)
			m += r.IntN(30) - 10 // they can overlap
		}
		if r.IntN(4) == 0 {
			m := r.IntN(s.now)
			s.gaps = append(s.gaps, absence.Gap{Reporter: reporter, From: at(m), Until: at(m + r.IntN(40)), Overheard: r.IntN(2) == 0})
		}
		if r.IntN(3) == 0 {
			continue // nobody says where it is to look
		}
		for range r.IntN(3) {
			p := post(reporter, r.IntN(60)-60, 0)
			if r.IntN(2) == 0 {
				p.Until = at(max(1, r.IntN(s.now+20)))
			}
			if r.IntN(4) == 0 {
				p.Prefix = netip.MustParsePrefix("198.51.100.0/24")
			}
			p.Swept, p.Every = r.IntN(2) == 0, time.Duration(pick(r, 0, 10, 30, 50))*time.Minute
			s.posts = append(s.posts, p)
		}
		if r.IntN(4) == 0 { // it left for good
			m := 1 + r.IntN(s.now)
			for i := range s.posts {
				if p := &s.posts[i]; p.Reporter == reporter && (p.Until.IsZero() || p.Until.After(at(m))) {
					p.Until = at(m)
				}
			}
			s.posts = append(s.posts, away(reporter, m))
		}
	}
	return s
}

// longBefore is when an eye's sweep had found the host somewhere else, if one ever did.
const longBefore = -1000

// enough is the freshness interval in minutes.
const enough = int(freshness / time.Minute)

// concerns is whether a gap can have taken what this method found.
func concerns(g absence.Gap, reporter string, m identity.Method) bool {
	return g.Reporter == reporter && (!g.Overheard || m == "" || m == identity.MethodARP || m == identity.MethodMDNS)
}

// listens reports whether an eye's collector was listening all through a minute.
func (s scene) listens(x sight, m int) bool {
	for _, g := range s.gaps {
		if concerns(g, x.reporter, x.method) && minute(g.From) <= m && minute(g.Until) > m {
			return false
		}
	}
	return s.onPost(x.reporter, m) && slices.ContainsFunc(s.watches, func(w absence.Watch) bool {
		return w.Reporter == x.reporter && (w.Method == "" || x.method == "" || w.Method == x.method) && (!w.Prefix.IsValid() || w.Prefix.Contains(netip.MustParseAddr(ip1))) && minute(w.From) <= m &&
			(w.Until.IsZero() || minute(w.Until) > m)
	})
}

// here returns the posts of somebody at the host's address.
func (s scene) here(reporter string) (out []absence.Post) {
	for _, p := range s.posts {
		if p.Reporter == reporter && (p.Space == "" || p.Prefix.Contains(netip.MustParseAddr(ip1))) {
			out = append(out, p)
		}
	}
	return out
}

// onPost reports whether somebody was to look there in a minute. If nobody says so, they may have
// been.
func (s scene) onPost(reporter string, m int) bool {
	posts := s.here(reporter)
	return len(posts) == 0 || slices.ContainsFunc(posts, func(p absence.Post) bool {
		return minute(p.From) <= m && (p.Until.IsZero() || minute(p.Until) > m || minute(p.Until) > s.now)
	})
}

// leaves returns when somebody stopped looking there for good, or -1.
func (s scene) leaves(reporter string) int {
	at := -1
	for _, p := range s.here(reporter) {
		if p.Until.IsZero() || minute(p.Until) > s.now {
			return -1
		}
		at = max(at, minute(p.Until))
	}
	return at
}

// count goes through the minutes since a time, one by one, until somebody has listened for long
// enough with all of these. What was lost may have been the host, so that starts it over.
func (s scene) count(with []sight, since, enough int, hears func(m int) bool) int {
	heard := 0
	for m := since; m < s.now; m++ {
		if slices.ContainsFunc(s.gaps, func(g absence.Gap) bool {
			return slices.ContainsFunc(with, func(x sight) bool { return concerns(g, x.reporter, x.method) }) && minute(g.From) <= m && m <= minute(g.Until)
		}) {
			heard = 0
		}
		if hears(m) {
			heard++
		}
		if heard == enough {
			return m + 1
		}
	}
	return -1
}

// verdict is what becomes of something last observed in a minute, if nobody misses it in a sweep:
// when it's over, or -1, and whether that's for want of anybody to look. sights is everyone who
// has seen it. hears says whether one of their collectors was listening in a minute, and searched
// whether somebody was searching the network then, in runs since another minute.
func (s scene) verdict(last int, sights []sight, hears func(x sight, m int) bool, searched func(eye string, since, m int) bool) (int, bool) {
	// Who saw it around that time, and with what.
	saw := map[string][]sight{}
	latest := map[sight]int{}
	for _, x := range sights {
		k := sight{0, x.method, x.reporter}
		if m, twice := latest[k]; !twice || x.minute > m {
			latest[k] = x.minute
		}
	}
	eyes := false
	for k, m := range latest {
		eyes = eyes || (m >= last-enough && k.method != identity.MethodSNMPFDB)
	}
	for k, m := range latest {
		if m >= last-enough && (k.method != identity.MethodSNMPFDB || !eyes) {
			saw[k.reporter] = append(saw[k.reporter], k)
		}
	}
	first := -1
	ends := func(at int) {
		if at >= 0 && (first < 0 || at < first) {
			first = at
		}
	}
	all := func(with []sight) func(int) bool {
		return func(m int) bool { return !slices.ContainsFunc(with, func(x sight) bool { return !hears(x, m) }) }
	}
	for _, with := range saw {
		ends(s.count(with, last, enough, all(with)))
	}
	if first >= 0 {
		return first, false
	}
	from := last
	for eye := range saw {
		at := s.leaves(eye)
		if at < 0 {
			return -1, false // it may still see it
		}
		from = max(from, at)
	}
	// Whoever else is to look there, or has seen it before.
	left := false
	for _, eye := range []string{"eye1", "eye2", "eye3", "switch1"} {
		if saw[eye] != nil || s.leaves(eye) >= 0 {
			continue
		}
		posts := 0
		for _, p := range s.here(eye) {
			if !p.Until.IsZero() && minute(p.Until) <= s.now {
				continue
			}
			posts, left = posts+1, true
			// Its sweeps may leave the address out.
			var newest *absence.Run
			for i, r := range s.runs {
				if r.Reporter == eye && r.Complete && minute(r.StartedAt) > from && (newest == nil || r.StartedAt.After(newest.StartedAt)) {
					newest = &s.runs[i]
				}
			}
			swept := p.Swept && searched != nil && (newest == nil || len(newest.Skipped) == 0)
			ends(s.count([]sight{{0, "", eye}}, from, max(enough, 2*int(p.Every/time.Minute)), func(m int) bool {
				return s.listens(sight{0, "", eye}, m) && (!swept || searched(eye, from, m))
			}))
		}
		var with []sight
		for k := range latest {
			if k.reporter == eye {
				with = append(with, k)
			}
		}
		if posts == 0 && len(with) > 0 {
			left = true
			ends(s.count(with, from, enough, all(with)))
		}
	}
	if left {
		return first, false
	}
	if from+enough > s.now {
		return -1, false
	}
	return from + enough, true
}

// looked reports whether a run looked for the host in a way that would have found it.
func (s scene) looked(r absence.Run) bool {
	switch {
	case !r.Complete || len(r.Skipped) > 0:
		return false
	case r.Method == identity.MethodARPRefresh:
		return len(r.Silent) == 2
	case r.Method == identity.MethodIPSweep && r.BlanketResponder:
		// If only TCP answers are in doubt, one that has answered ICMP isn't.
		return s.probe == absence.ProbeICMP && slices.ContainsFunc(s.sights, func(x sight) bool { return x.method == identity.MethodIPSweep })
	}
	return true
}

// answered reports whether an IP sweep, or a later one, got an answer from the address. That's only
// known of one that has answered them before, by the host itself.
func (s scene) answered(r absence.Run) bool {
	last := -1
	for _, x := range s.sights {
		if x.method == identity.MethodIPSweep {
			last = max(last, x.minute, s.unclaimed)
		}
	}
	return r.Method == identity.MethodIPSweep && last >= minute(r.StartedAt)
}

// neighbours returns the pairs of runs of one kind that satisfy a condition and began after a
// time, with no other such run in between.
func (s scene) neighbours(after int, ok func(absence.Run) bool) (out [][2]absence.Run) {
	list := slices.DeleteFunc(slices.Clone(s.runs), func(r absence.Run) bool { return minute(r.StartedAt) <= after || !ok(r) })
	slices.SortFunc(list, func(a, b absence.Run) int { return a.StartedAt.Compare(b.StartedAt) })
	for i, a := range list {
		for _, b := range list[i+1:] {
			if a.Method == b.Method && a.Reporter == b.Reporter && a.Range == b.Range {
				out = append(out, [2]absence.Run{a, b})
				break
			}
		}
	}
	return out
}

// expected works out what became of the host by the words of the design, apart from the
// code: "open", or when its binding closed, and "active", or when it went stale.
func (s scene) expected() (binding, device string) {
	binding, device = "open", "active"
	confirmed, observed, heard := -1, -1, -1
	var bound, macs []sight
	swept, opened := false, s.now
	if s.found != "" {
		macs = append(macs, sight{longBefore, identity.MethodARPSweep, s.found})
	}
	for _, x := range s.sights {
		if x.method != identity.MethodIPSweep {
			macs, heard = append(macs, x), max(heard, x.minute)
		}
		if x.method == identity.MethodMDNS || x.method == identity.MethodSNMPFDB {
			continue
		}
		bound, observed, opened = append(bound, x), max(observed, x.minute), min(opened, x.minute)
		if x.method.ConfirmsAlive() {
			confirmed = max(confirmed, x.minute)
		}
		swept = swept || x.method == identity.MethodIPSweep
	}

	missed := -1
	// Two misses in a row, with nothing lost in between.
	misses := func(r absence.Run) bool {
		if confirmed < 0 { // only an eye that knows it to answer can miss it
			return s.looked(r) && r.Method == identity.MethodARPSweep && r.Reporter == s.found
		}
		return confirmed >= 0 && s.looked(r) && !s.answered(r) && (r.Method != identity.MethodIPSweep || (swept && s.probe != 8080))
	}
	since := confirmed
	if confirmed < 0 {
		since = opened
	}
	for _, p := range s.neighbours(since, misses) {
		lost := slices.ContainsFunc(s.gaps, func(g absence.Gap) bool {
			return concerns(g, p[0].Reporter, p[0].Method) && !g.From.After(p[1].FinishedAt) && !g.Until.Before(p[0].StartedAt)
		})
		if end := minute(p[1].FinishedAt); !lost && (missed < 0 || end < missed) {
			missed = end
		}
	}
	// Or long enough without any evidence. In runs, that's from one that found nothing to the next.
	inVain := func(eye string, method identity.Method, since, m int) bool {
		mine := func(r absence.Run) bool {
			return (method == "" || r.Method == method) && r.Reporter == eye && len(r.Skipped) == 0
		}
		return slices.ContainsFunc(s.neighbours(since, func(r absence.Run) bool { return mine(r) && s.looked(r) && !s.answered(r) }), func(p [2]absence.Run) bool {
			broken := slices.ContainsFunc(s.runs, func(r absence.Run) bool {
				return mine(r) && !r.Complete && r.Method == p[0].Method && r.Range == p[0].Range && r.StartedAt.After(p[0].StartedAt) && r.StartedAt.Before(p[1].StartedAt)
			})
			return !broken && minute(p[0].StartedAt) <= m && minute(p[1].FinishedAt) > m
		})
	}
	over, unwatched := s.verdict(observed, bound, func(x sight, m int) bool {
		runs := x.method == identity.MethodARPSweep || x.method == identity.MethodARPRefresh || x.method == identity.MethodIPSweep
		return s.listens(x, m) && (!runs || inVain(x.reporter, x.method, observed, m))
	}, func(eye string, since, m int) bool { return inVain(eye, "", since, m) })
	if missed >= 0 && (over < 0 || missed <= over) {
		over, unwatched = missed, false
	}
	if over < 0 {
		return binding, device
	}
	end := func(what string, at int, unwatched bool) string {
		if unwatched {
			what += " unwatched"
		}
		return fmt.Sprintf("%s at %d", what, at)
	}
	over = max(over, observed)
	binding = end("closed", over, unwatched)
	if gone, unwatched := s.verdict(heard, macs, s.listens, nil); gone >= 0 {
		device = end("stale", max(gone, over), unwatched)
	}
	return binding, device
}

// play builds the scene, applies the rules once for the runs and once on the timer, and
// checks what became of the host.
func (s scene) play(r *rand.Rand) (binding, device string, err error) {
	w, err := newWorld()
	if err != nil {
		return "", "", err
	}
	var obs []identity.Observation
	for _, x := range s.sights {
		ip, hw := ip1, macA
		switch x.method {
		case identity.MethodIPSweep:
			hw = ""
			w.answers[key(ip1)] = absence.Answer{Addr: key(ip1), Probe: s.probe, At: at(max(x.minute, s.unclaimed, minute(w.answers[key(ip1)].At)))}
		case identity.MethodMDNS, identity.MethodSNMPFDB:
			ip = ""
		}
		o := saw(x.method, x.minute, ip, hw)
		o.Reporter = x.reporter
		obs = append(obs, o)
	}
	if err := w.observe(at(s.now), nil, obs...); err != nil {
		return "", "", err
	}
	if d, ok := w.owner(macA); ok && s.found != "" {
		x := identity.Source{Method: identity.MethodARPSweep, Reporter: s.found, First: at(longBefore), Last: at(longBefore)}
		p := &d.MACs[0].Presence[0]
		if i := slices.IndexFunc(p.Sources, func(o identity.Source) bool { return o.Method == x.Method && o.Reporter == x.Reporter }); i >= 0 {
			p.Sources[i].First = x.First
		} else {
			p.Sources = append(p.Sources, x)
		}
		w.PutDevice(d)
	}
	w.watches, w.gaps, w.posts = s.watches, s.gaps, s.posts
	// The runs arrive in any order, some of them twice, in one batch or in several. What's
	// decided on the way depends on that, so all of them are stored first.
	runs := slices.Clone(s.runs)
	r.Shuffle(len(runs), func(i, j int) { runs[i], runs[j] = runs[j], runs[i] })
	w.runs = slices.Clone(runs)
	for len(runs) > 0 {
		n := 1 + r.IntN(len(runs))
		if _, err := w.decide(at(s.now), append(runs[:n:n], runs[0])...); err != nil {
			return "", "", err
		}
		runs = runs[n:]
	}
	if _, err := w.decide(at(s.now)); err != nil {
		return "", "", err
	}
	l := &lab{nil, w}
	devices := w.AllDevices()
	if len(devices) != 1 {
		return "", "", fmt.Errorf("%d devices", len(devices))
	}
	binding = "open"
	for _, b := range w.AllBindings() {
		if !b.Open() {
			binding = fmt.Sprintf("closed at %d", minute(b.ClosedAt))
			if b.CloseReason == identity.CloseUnwatched {
				binding = fmt.Sprintf("closed unwatched at %d", minute(b.ClosedAt))
			}
		}
	}
	device = l.status(devices[0])
	if len(l.unwatched(devices[0])) > 0 {
		device = strings.Replace(device, "stale", "stale unwatched", 1)
	}
	return binding, device, nil
}

// smaller yields the scene without each of its parts, in turn.
func (s scene) smaller() iter.Seq[scene] {
	return func(yield func(scene) bool) {
		for i := range s.sights {
			x := s
			if x.sights = slices.Delete(slices.Clone(s.sights), i, i+1); !yield(x) {
				return
			}
		}
		for i := range s.runs {
			x := s
			if x.runs = slices.Delete(slices.Clone(s.runs), i, i+1); !yield(x) {
				return
			}
		}
		for i := range s.watches {
			x := s
			if x.watches = slices.Delete(slices.Clone(s.watches), i, i+1); !yield(x) {
				return
			}
		}
		for i := range s.posts {
			x := s
			if x.posts = slices.Delete(slices.Clone(s.posts), i, i+1); !yield(x) {
				return
			}
		}
		if s.found != "" {
			x := s
			if x.found = ""; !yield(x) {
				return
			}
		}
		if s.unclaimed != 0 {
			x := s
			if x.unclaimed = 0; !yield(x) {
				return
			}
		}
		for i := range s.gaps {
			x := s
			if x.gaps = slices.Delete(slices.Clone(s.gaps), i, i+1); !yield(x) {
				return
			}
		}
	}
}

// check returns what's wrong with a scene, or an empty string.
func (s scene) check(seed uint64) string {
	if !slices.ContainsFunc(s.sights, func(x sight) bool { return x.names() }) {
		return "" // while shrinking: nobody to ask about
	}
	for _, x := range s.sights {
		if x.method == identity.MethodIPSweep && !slices.ContainsFunc(s.sights, func(o sight) bool {
			return o.minute == x.minute && o.names()
		}) {
			return ""
		}
	}
	wantBinding, wantDevice := s.expected()
	binding, device, err := s.play(rand.New(rand.NewPCG(seed, 99)))
	switch {
	case err != nil:
		return err.Error()
	case binding != wantBinding:
		return fmt.Sprintf("the binding is %s, want %s", binding, wantBinding)
	case device != wantDevice:
		return fmt.Sprintf("the device is %s, want %s", device, wantDevice)
	}
	return ""
}

// Property: what the rules decide is what the design's words come down to, whatever mix of
// runs, failures, outages and gaps there was, and whatever order the runs came in.
func TestPropertyTheRulesFollowTheDesign(t *testing.T) {
	t.Parallel()
	happened := map[string]int{}
	for seed := range seeds(t, 1500) {
		s := randomScene(rand.New(rand.NewPCG(seed, 1)))
		if wrong := s.check(seed); wrong != "" {
			for again := true; again; {
				again = false
				for x := range s.smaller() {
					if x.check(seed) != "" {
						s, again = x, true
						break
					}
				}
			}
			t.Fatalf("seed %d fails; to run it alone: %s=%d %s=1\n%s\nThe smallest scene that fails:\n%v%s",
				seed, seedOffset, seed, seedRounds, wrong, s, s.check(seed))
		}
		binding, device := s.expected()
		what := func(s string) string { return strings.TrimSpace(strings.Split(s, " at ")[0]) }
		happened[what(binding)+" and "+what(device)]++
	}
	if os.Getenv(seedRounds) == "" {
		for _, kind := range []string{
			"open and active", "closed and active", "closed and stale", "closed unwatched and active", "closed unwatched and stale unwatched",
		} {
			if happened[kind] == 0 {
				t.Errorf("no scene ended %s", kind)
			}
		}
	}
}

// parcel is what an eye sends at one time.
type parcel struct {
	started int
	obs     []identity.Observation
	run     *absence.Run
	gap     *absence.Gap
}

// host is there from one minute to another.
type host struct {
	hw, ip, v6 string
	came, left int
}

func (h host) there(minute int) bool { return h.came <= minute && minute < h.left }

// Property: whatever happens to an eye, a host that's there and answers is never given up,
// and one that has left always is. The eye goes down, goes offline and catches up later, has
// runs that fail, loses evidence, and can have a fast clock. The hosts come and go, take over
// each other's addresses, and sometimes use one together.
func TestPropertyNobodyPresentIsGivenUp(t *testing.T) {
	t.Parallel()
	const steps, settling = 60, 6 // sweeps, half an hour apart
	happened := map[string]int{}
	for seed := range seeds(t, 100) {
		r := rand.New(rand.NewPCG(seed, 2))
		if err := lifeOfASegment(r, steps, settling, happened); err != nil {
			t.Fatalf("seed %d fails; to run it alone: %s=%d %s=1\n%v", seed, seedOffset, seed, seedRounds, err)
		}
	}
	if os.Getenv(seedRounds) == "" {
		for _, what := range []string{"outage", "loss", "failed run", "contest", "departure"} {
			if happened[what] == 0 {
				t.Errorf("no seed had a %s", what)
			}
		}
	}
}

func lifeOfASegment(r *rand.Rand, steps, settling int, happened map[string]int) error {
	w, err := newWorld()
	if err != nil {
		return err
	}
	var hosts []host
	for i := range 5 {
		h := host{
			hw: fmt.Sprintf("00:00:5e:00:53:1%d", i), ip: fmt.Sprintf("192.0.2.%d", 10+r.IntN(4)), v6: fmt.Sprintf("2001:db8::%d", 10+i),
			left: 1 << 30,
		}
		if r.IntN(2) == 0 {
			h.came = 30 * r.IntN(steps/2)
		}
		if r.IntN(2) == 0 {
			h.left = h.came + 30*r.IntN(steps)
			happened["departure"]++
		}
		hosts = append(hosts, h)
	}
	skew := time.Duration(pick(r, 0, 0, 1, 90)) * time.Minute
	swept := -1 // when the last complete sweep that has arrived began
	deliver := func(p parcel, now int) error {
		received := at(now)
		if p.gap != nil {
			w.gaps = append(w.gaps, w.rules.RecordGap(*p.gap, received))
			return nil
		}
		for i := range p.obs {
			p.obs[i].ReceivedAt = received
		}
		p.run.ReceivedFrom, p.run.ReceivedUntil = received, received
		var sweeps []identity.Sweep
		if x := *p.run; x.Complete {
			swept = p.started
			sweeps = append(sweeps, identity.Sweep{
				ID: x.ID, Range: x.Range, Space: x.Space, Prefix: x.Prefix, StartedAt: x.StartedAt, FinishedAt: x.FinishedAt,
				ReceivedFrom: received, ReceivedUntil: received,
			})
		}
		if err := w.observe(received, sweeps, p.obs...); err != nil {
			return err
		}
		_, err := w.decide(received, w.rules.Record(*p.run, received))
		return err
	}
	var waiting []parcel
	up, online := true, true
	for n := range steps {
		start := 30 * n
		// At the end, everything works for long enough to notice who has left.
		settled := n >= steps-settling
		up, online = up != (r.IntN(12) == 0) || settled, online != (r.IntN(12) == 0) || settled
		last := len(w.watches) - 1
		listening, was := up && online, last >= 0 && w.watches[last].Until.IsZero()
		switch {
		case listening && !was:
			w.watches = append(w.watches, absence.Watch{Reporter: "eye1", From: at(start)})
		case was && !listening:
			w.watches[last].Until = at(start)
			happened["outage"]++
		}
		if up {
			waiting = append(waiting, sweepSegment(r, hosts, start, skew, settled, happened))
		}
		if online {
			for _, p := range waiting {
				if err := deliver(p, start+3); err != nil {
					return fmt.Errorf("minute %d: %w", start+3, err)
				}
			}
			// Known limit: when an eye with a fast clock catches up, all it sends is clamped to one
			// moment. Who came after whom is lost, until the next sweep.
			if len(waiting) > 1 && skew > time.Minute {
				swept = -1
			}
			waiting = nil
		}
		if _, err := w.decide(at(start + 5)); err != nil {
			return fmt.Errorf("minute %d: %w", start+5, err)
		}
		if err := nobodyIsMissing(w, hosts, start, swept); err != nil {
			return fmt.Errorf("minute %d: %w", start+5, err)
		}
	}
	for _, e := range w.events {
		if e.Type == identity.EventIPConflict {
			happened["contest"]++
		}
	}
	for _, h := range hosts {
		// Known limit: if the holder leaves while two others keep conflicting, it stays the holder
		// until they stop. Nothing about it can be decided before that.
		if h.left >= 30*(steps-settling) || w.Address(key(h.ip)).Contested() {
			continue
		}
		if d, seen := w.owner(h.hw); seen && d.Status != identity.StatusStale {
			return fmt.Errorf("%s left at %d, but it's still %s", h.hw, h.left, d.Status)
		}
		if b, held := w.Holder(key(h.ip)); held && !slices.ContainsFunc(hosts, func(o host) bool { return o.ip == h.ip && o.left > 30*(steps-settling) }) {
			return fmt.Errorf("everyone at %s has left, but %s still holds it", h.ip, b.MAC)
		}
	}
	return nil
}

// sweepSegment is what the eye collects in one sweep, by its own clock.
func sweepSegment(r *rand.Rand, hosts []host, start int, skew time.Duration, settled bool, happened map[string]int) parcel {
	p := parcel{started: start}
	partial := !settled && r.IntN(8) == 0
	for _, h := range hosts {
		if !h.there(start) {
			continue
		}
		if !partial || r.IntN(2) == 0 {
			p.obs = append(p.obs, saw(identity.MethodARPSweep, start+r.IntN(2), h.ip, h.hw))
		}
		p.obs = append(p.obs, saw(identity.MethodND, start+2, h.v6, h.hw))
	}
	for i := range p.obs {
		p.obs[i].ObservedAt = p.obs[i].ObservedAt.Add(skew)
	}
	x := arpSweep(start)
	x.StartedAt, x.FinishedAt, x.Complete = x.StartedAt.Add(skew), at(start+2).Add(skew), !partial
	p.run = &x
	if partial {
		happened["failed run"]++
	}
	if !settled && r.IntN(15) == 0 {
		// The marker comes ahead of what was collected after it.
		happened["loss"]++
		return parcel{gap: &absence.Gap{Reporter: "eye1", From: x.StartedAt, Until: x.FinishedAt}}
	}
	return p
}

// nobodyIsMissing checks that whoever is there, and has been found by a complete sweep since it
// came, still has an address and an active device.
func nobodyIsMissing(w *world, hosts []host, start, swept int) error {
	for _, h := range hosts {
		if !h.there(start) || swept < h.came {
			continue
		}
		for _, ip := range []string{h.ip, h.v6} {
			if _, held := w.Holder(identity.AddrKey{Space: "s1", IP: netip.MustParseAddr(ip)}); !held {
				return fmt.Errorf("%s was given up, but %s is there", ip, h.hw)
			}
		}
		if d, _ := w.owner(h.hw); d.Status != identity.StatusActive {
			return fmt.Errorf("%s is %s, but it's there", h.hw, d.Status)
		}
	}
	return nil
}
