package identity_test

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
)

// facts is the part of an inventory that the design promises doesn't depend on the order
// evidence arrives in, in a form that leaves out generated IDs.
type facts struct {
	Holders  map[string]holderFacts   // by address
	Bindings map[string]*bindingFacts // by address and MAC
	Devices  map[string]*deviceFacts  // by MAC
	Records  map[string][]string      // unclaimed answers, by address
	Claims   map[string]bool          // addresses with a pending claim
}

type holderFacts struct {
	MAC  string
	Last time.Time
}

type bindingFacts struct {
	Bound, Observed, Alive time.Time
	Seen                   []identity.Span
}

type deviceFacts struct {
	First, Last, Alive time.Time
	Site               identity.SiteID
	Randomized         bool
	Conflict           []identity.SpaceID
	Days               []time.Time // on which it was seen
}

func newFacts() *facts {
	return &facts{
		map[string]holderFacts{}, map[string]*bindingFacts{}, map[string]*deviceFacts{},
		map[string][]string{}, map[string]bool{},
	}
}

func (f *facts) diff(got *facts) string {
	if reflect.DeepEqual(f, got) { // much faster than cmp, for the many times they're equal
		return ""
	}
	return cmp.Diff(f, got, cmpopts.EquateEmpty())
}

func addrName(k identity.AddrKey) string { return fmt.Sprintf("%s/%s", k.Space, k.IP) }

func entry[T any](m map[string]*T, k string) *T {
	if m[k] == nil {
		m[k] = new(T)
	}
	return m[k]
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// union merges spans that touch, and returns them in order.
func union(spans []identity.Span) []identity.Span {
	spans = slices.Clone(spans)
	slices.SortFunc(spans, func(a, b identity.Span) int { return a.From.Compare(b.From) })
	var out []identity.Span
	for _, s := range spans {
		if n := len(out); n > 0 && !out[n-1].Until.Before(s.From) {
			last := &out[n-1]
			last.Last, last.Until = latest(last.Last, s.Last), latest(last.Until, s.Until)
			if s.First.Before(last.First) {
				last.First = s.First
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

func recordName(at time.Time, reporter string) string {
	return fmt.Sprintf("%s by %s", at.Format("15:04"), reporter)
}

// expected works out the facts from the whole set of evidence at once, straight from the
// design's words. Where there are answers without a MAC, each address may only ever have
// had one MAC.
func expected(all []identity.Observation) *facts {
	f := newFacts()
	siteAt := map[string]time.Time{}
	credit := func(hw string, o identity.Observation, alive time.Time) {
		d := entry(f.Devices, hw)
		if d.First.IsZero() || o.ObservedAt.Before(d.First) {
			d.First = o.ObservedAt
		}
		d.Last, d.Alive = latest(d.Last, o.ObservedAt), latest(d.Alive, alive)
		if day := o.ObservedAt.Truncate(24 * time.Hour); !slices.Contains(d.Days, day) {
			d.Days = append(d.Days, day)
			slices.SortFunc(d.Days, time.Time.Compare)
		}
		d.Randomized = hw == phone
		if at := siteAt[hw]; at.IsZero() || o.ObservedAt.After(at) || (o.ObservedAt.Equal(at) && o.Site < d.Site) {
			d.Site, siteAt[hw] = o.Site, o.ObservedAt
		}
	}
	var answers []identity.Observation
	heard := map[string]map[identity.SpaceID][]identity.Span{}
	for _, o := range all {
		if o.MAC.IsZero() {
			answers = append(answers, o)
			continue
		}
		hw, alive := o.MAC.String(), time.Time{}
		if o.Method.ConfirmsAlive() {
			alive = o.ObservedAt
		}
		if o.IP.IsValid() {
			name := addrName(identity.AddrKey{Space: o.Space, IP: o.IP})
			// The newest observation holds the address.
			h, ok := f.Holders[name]
			if !ok || o.ObservedAt.After(h.Last) || (o.ObservedAt.Equal(h.Last) && hw < h.MAC) {
				f.Holders[name] = holderFacts{MAC: hw, Last: o.ObservedAt}
			}
			b := entry(f.Bindings, name+" "+hw)
			b.Bound, b.Observed, b.Alive = latest(b.Bound, o.ObservedAt), latest(b.Observed, o.ObservedAt), latest(b.Alive, alive)
			b.Seen = append(b.Seen, identity.Span{
				First: o.ObservedAt, Last: o.ObservedAt,
				From: o.ObservedAt.Add(-o.Interval), Until: o.ObservedAt.Add(o.Interval),
			})
		}
		if hw == vrrp {
			continue
		}
		credit(hw, o, alive)
		if o.Method == identity.MethodARPSweep || o.Method == identity.MethodARP {
			if heard[hw] == nil {
				heard[hw] = map[identity.SpaceID][]identity.Span{}
			}
			heard[hw][o.Space] = append(heard[hw][o.Space], identity.Span{
				First: o.ObservedAt, Last: o.ObservedAt,
				From: o.ObservedAt.Add(-o.Interval), Until: o.ObservedAt.Add(o.Interval),
			})
		}
	}
	for _, b := range f.Bindings {
		b.Seen = union(b.Seen)
	}
	// A MAC heard in two address spaces at the same time is in conflict. Then nothing says
	// which site it's at.
	for hw, spaces := range heard {
		for _, x := range union(spaces["s1"]) {
			for _, y := range union(spaces["s2"]) {
				if x.First.Before(y.Last) && y.First.Before(x.Last) {
					f.Devices[hw].Conflict, f.Devices[hw].Site = []identity.SpaceID{"s1", "s2"}, ""
				}
			}
		}
	}
	for _, o := range answers {
		name := addrName(identity.AddrKey{Space: o.Space, IP: o.IP})
		h, held := f.Holders[name]
		b := f.Bindings[name+" "+h.MAC]
		// An answer joins the MAC's device if the binding was observed around that time.
		if held && slices.ContainsFunc(b.Seen, func(s identity.Span) bool {
			return !o.ObservedAt.Before(s.From) && !o.ObservedAt.After(s.Until)
		}) {
			b.Observed, b.Alive = latest(b.Observed, o.ObservedAt), latest(b.Alive, o.ObservedAt)
			credit(h.MAC, o, o.ObservedAt)
			continue
		}
		// Otherwise it stays on the address's record, and it's a pending claim unless a newer
		// binding is known.
		if r := recordName(o.ObservedAt, o.Reporter); !slices.Contains(f.Records[name], r) {
			f.Records[name] = append(f.Records[name], r)
			slices.Sort(f.Records[name])
		}
		if o.ObservedAt.After(h.Last) {
			f.Claims[name] = true
		}
	}
	return f
}

// actual reads the same facts back from an inventory.
func actual(s *identitytest.Store) *facts {
	f := newFacts()
	for _, row := range s.AllBindings() {
		name := addrName(row.Addr)
		if row.Open() {
			f.Holders[name] = holderFacts{MAC: row.MAC.String(), Last: row.LastBound}
		}
		b := entry(f.Bindings, name+" "+row.MAC.String())
		b.Bound, b.Observed, b.Alive = latest(b.Bound, row.LastBound), latest(b.Observed, row.LastObserved), latest(b.Alive, row.LastConfirmedAlive)
		b.Seen = append(b.Seen, row.Seen...)
	}
	for _, b := range f.Bindings {
		b.Seen = union(b.Seen)
	}
	for _, a := range s.AllAddresses() {
		name := addrName(a.Key)
		for _, r := range s.Record(a.Key) {
			f.Records[name] = append(f.Records[name], recordName(r.At, r.Reporter))
		}
		slices.Sort(f.Records[name])
		if a.Claim != nil {
			f.Claims[name] = true
		}
	}
	for _, d := range s.AllDevices() {
		facts := &deviceFacts{d.FirstSeen, d.LastSeen, d.LastConfirmedAlive, d.Site, d.Randomized, nil, s.SeenOn(d.ID)}
		if len(d.Conflicts) > 0 {
			facts.Conflict, facts.Site = d.Conflicts[0].Spaces, ""
		}
		f.Devices[d.MACs[0].MAC.String()] = facts
	}
	return f
}

func pick[T any](r *rand.Rand, from ...T) T { return from[r.IntN(len(from))] }

// randomEvidence makes MAC-bearing evidence about a few MACs competing for a few addresses,
// all received long after it happened, so that any order of delivery is possible.
func randomEvidence(r *rand.Rand) []identity.Observation {
	out := make([]identity.Observation, 2+r.IntN(12))
	for i := range out {
		out[i] = saw(
			pick(r, identity.MethodARPSweep, identity.MethodNeighborTable, identity.MethodARP),
			r.IntN(200), pick(r, ip1, ip1, ip2, v6a), pick(r, macA, macB, phone, vrrp),
			inSpace(pick[identity.SpaceID](r, "s1", "s1", "s2")),
			atSite(pick[identity.SiteID](r, "north", "south")),
			by(pick(r, "eye1", "eye2")),
			every(pick(r, 5*time.Minute, 30*time.Minute)),
			receivedAt(300),
		)
		if out[i].MAC != mac(vrrp) && r.IntN(6) == 0 {
			out[i].IP, out[i].Method = saw("", 0, "", "").IP, identity.MethodSNMPFDB
		}
	}
	return out
}

func observed(list []identity.Observation) []item {
	out := make([]item, len(list))
	for i := range list {
		out[i].obs = &list[i]
	}
	return out
}

func observations(items []item) []identity.Observation {
	var out []identity.Observation
	for _, it := range items {
		if it.obs != nil {
			out = append(out, *it.obs)
		}
	}
	return out
}

// matchesTheDesign checks that an inventory holds exactly what the evidence so far comes
// down to, whatever order it arrived in.
func matchesTheDesign() func(*world, []item) error {
	return func(w *world, applied []item) error {
		want, got := expected(observations(applied)), actual(w.store)
		for k := range w.disputed {
			for _, f := range []*facts{want, got} {
				delete(f.Holders, addrName(k))
				maps.DeleteFunc(f.Bindings, func(name string, _ *bindingFacts) bool { return strings.HasPrefix(name, addrName(k)+" ") })
			}
		}
		if d := want.diff(got); d != "" {
			return fmt.Errorf("(-want +got):\n%s", d)
		}
		// Each device is announced once, whatever the order.
		if n := w.count(identity.EventNew); n != len(want.Devices) {
			return fmt.Errorf("%d devices were announced as new, want %d", n, len(want.Devices))
		}
		return nil
	}
}

// Property: the same evidence in any order, and any split into batches, gives the same
// state, which is the one where the newest observation wins.
func TestPropertyOrderDoesNotMatter(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 200) {
		r := rand.New(rand.NewPCG(seed, 1))
		evidence := randomEvidence(r)
		for range 3 {
			s := planned(r, observed(evidence), nil)
			s.check = matchesTheDesign
			s.explore(t, seed)
		}
	}
}

// Property: answers without a MAC end up in the same place in any order too, as long as
// each address only ever had one MAC and no claim's hold runs out.
func TestPropertyAnswersJoinInAnyOrder(t *testing.T) {
	t.Parallel()
	owner := map[string]string{ip1: macA, ip2: macB, ip3: phone}
	for seed := range seeds(t, 200) {
		r := rand.New(rand.NewPCG(seed, 3))
		evidence := make([]identity.Observation, 2+r.IntN(12))
		for i := range evidence {
			eye := pick(r, "eye1", "eye2")
			opts := []option{
				by(eye), atSite(identity.SiteID("site-of-" + eye)), receivedAt(400),
				every(pick(r, 5*time.Minute, 30*time.Minute, 2*time.Hour)),
			}
			ip := pick(r, ip1, ip2, ip3)
			if r.IntN(2) == 0 {
				evidence[i] = answer(r.IntN(300), ip, opts...)
			} else {
				evidence[i] = arp(r.IntN(300), ip, owner[ip], opts...)
			}
		}
		for range 3 {
			s := planned(r, observed(evidence), nil)
			s.check = matchesTheDesign
			s.explore(t, seed)
		}
	}
}

// Property: older evidence never overwrites newer.
func TestPropertyStateNeverGoesBack(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 200) {
		r := rand.New(rand.NewPCG(seed, 2))
		s := planned(r, observed(randomEvidence(r)), nil)
		s.check = func() func(*world, []item) error {
			held, generation := map[identity.AddrKey]time.Time{}, map[identity.AddrKey]int64{}
			seen := map[identity.DeviceID]time.Time{}
			return func(w *world, _ []item) error {
				for _, b := range w.store.AllBindings() {
					if !b.Open() {
						continue
					}
					if b.LastBound.Before(held[b.Addr]) || b.Generation < generation[b.Addr] {
						return fmt.Errorf("%v went back to %v, generation %d", b.Addr, b.LastBound, b.Generation)
					}
					held[b.Addr], generation[b.Addr] = b.LastBound, b.Generation
				}
				for _, d := range w.store.AllDevices() {
					if d.LastSeen.Before(seen[d.ID]) {
						return fmt.Errorf("device %s was last seen earlier than before", d.ID)
					}
					seen[d.ID] = d.LastSeen
				}
				return nil
			}
		}
		s.explore(t, seed)
	}
}

// tenure is a stretch of time in which one host really had an address.
type tenure struct {
	ip, mac    string
	start, end int
}

// randomTenures hands two addresses from host to host, always with a gap in between that's
// longer than any claim or window can bridge.
func randomTenures(r *rand.Rand) []tenure {
	var out []tenure
	for _, ip := range []string{ip1, ip2} {
		minute := r.IntN(50)
		for range 2 + r.IntN(2) {
			t := tenure{ip: ip, mac: pick(r, macA, macB, macC, phone), start: minute}
			t.end = t.start + 10 + r.IntN(150)
			out = append(out, t)
			minute = t.end + 61 + r.IntN(100)
		}
	}
	return out
}

// ownerAt returns the MAC of the host that had an address.
func ownerAt(tenures []tenure, ip string, when time.Time) string {
	for _, h := range tenures {
		if h.ip == ip && !when.Before(at(h.start)) && !when.After(at(h.end)) {
			return h.mac
		}
	}
	return "nobody"
}

// keepsOwnersApart checks what an inventory did against who really had each address.
func keepsOwnersApart(tenures []tenure) func() func(*world, []item) error {
	return func() func(*world, []item) error {
		return func(w *world, _ []item) error {
			found := map[identity.DeviceID]string{} // whose answers each device was made from
			for _, ev := range w.events {
				owner := ownerAt(tenures, ev.IP.String(), ev.At)
				switch ev.Type {
				case identity.EventNew:
					found[ev.Device] = owner
				case identity.EventUpdated:
					if owner != found[ev.Device] {
						return fmt.Errorf("a device made from %s's answers became %s", found[ev.Device], owner)
					}
				case identity.EventMerged:
					if d, _ := w.store.Device(w.store.Resolve(ev.Merged)); d.MACs[0].MAC.String() != found[ev.Merged] {
						return fmt.Errorf("a device made from %s's answers was merged into %v's", found[ev.Merged], d.MACs[0].MAC)
					}
				}
			}
			for _, d := range w.store.AllDevices() {
				if d.Kind != identity.KindMAC {
					continue
				}
				first, last := time.Time{}, time.Time{}
				for _, h := range tenures {
					if h.mac == d.MACs[0].MAC.String() {
						if first.IsZero() || at(h.start).Before(first) {
							first = at(h.start)
						}
						last = latest(last, at(h.end))
					}
				}
				if d.FirstSeen.Before(first) || d.LastSeen.After(last) {
					return fmt.Errorf("%v was there %v to %v, but its device was seen %v to %v", d.MACs[0].MAC, first, last, d.FirstSeen, d.LastSeen)
				}
			}
			return nil
		}
	}
}

// Property: a merge never crosses owners, whatever arrives when. A provisional device only
// ever becomes the device of the host whose answers it was made from, and no device gets
// evidence from a time its host wasn't there.
func TestPropertyMergesNeverCrossOwners(t *testing.T) {
	t.Parallel()
	happened := map[identity.EventType]int{}
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 4))
		tenures := randomTenures(r)
		var items []item
		for _, h := range tenures {
			during := func() int { return h.start + r.IntN(h.end-h.start+1) }
			var evidence []identity.Observation
			for range 1 + r.IntN(4) {
				o := answer(during(), h.ip, receivedAt(1000))
				o.NoBindingSource = r.IntN(2) == 0
				evidence = append(evidence, o)
			}
			for range r.IntN(3) {
				evidence = append(evidence, arp(during(), h.ip, h.mac, receivedAt(1000)))
			}
			items = append(items, observed(evidence)...)
		}
		for range r.IntN(4) {
			items = append(items, fullCycle(r.IntN(999)))
		}
		s := planned(r, items, func() step { return step{absent: pick(r, ip1, ip2)} })
		s.check = func() func(*world, []item) error {
			check := keepsOwnersApart(tenures)()
			return func(w *world, applied []item) error {
				if len(applied) == len(items) {
					for _, ev := range w.events {
						happened[ev.Type]++
					}
				}
				return check(w, applied)
			}
		}
		s.explore(t, seed)
	}
	if os.Getenv(seedRounds) == "" {
		for _, typ := range []identity.EventType{identity.EventUpdated, identity.EventMerged, identity.EventRetired, identity.EventReturned} {
			if happened[typ] == 0 {
				t.Errorf("no seed led to a %s event", typ)
			}
		}
	}
}

// Property: names end up the same in any order.
func TestPropertyNamesInAnyOrder(t *testing.T) {
	t.Parallel()
	sources := []identity.NameSource{identity.NameDHCP, identity.NameMDNS, identity.NameNetBIOS}
	for seed := range seeds(t, 200) {
		r := rand.New(rand.NewPCG(seed, 5))
		first := arp(0, ip1, macA)
		items := []item{{obs: &first}}
		for range 1 + r.IntN(10) {
			n := named(pick(r, sources...), r.IntN(30), pick(r, macA, ip1), pick(r, "alpha", "beta", "gamma"))
			n.ReceivedAt = at(60)
			items = append(items, item{name: &n})
		}
		s := planned(r, items, nil)
		s.steps = append([]step{{deliver: []int{0}}}, s.steps...)
		s.check = func() func(*world, []item) error {
			return func(w *world, applied []item) error {
				best := map[identity.NameSource]identity.NameObservation{}
				for _, it := range applied {
					if it.name == nil {
						continue
					}
					n := *it.name
					have, ok := best[n.Source]
					if !ok || n.ObservedAt.After(have.ObservedAt) || (n.ObservedAt.Equal(have.ObservedAt) && n.Name < have.Name) {
						best[n.Source] = n
					}
				}
				d, _ := w.store.Device(w.owner(macA))
				if len(d.Names) != len(best) {
					return fmt.Errorf("names from %d sources, want %d", len(d.Names), len(best))
				}
				for _, n := range d.Names {
					if n.Name != best[n.Source].Name {
						return fmt.Errorf("the %s name is %q, want %q", n.Source, n.Name, best[n.Source].Name)
					}
				}
				for _, src := range sources {
					if n, ok := best[src]; ok {
						if got := d.PrimaryName().Name; got != n.Name {
							return fmt.Errorf("the primary name is %q, want %q", got, n.Name)
						}
						break
					}
				}
				return nil
			}
		}
		s.explore(t, seed)
	}
}
