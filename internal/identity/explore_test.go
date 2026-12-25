package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"math/rand/v2"
	"net/netip"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
)

// The property tests run a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 go test -run TestProperty ./internal/identity
//
// A failure prints its seed, and the smallest schedule that still fails.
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

// item is one thing the bus delivers.
type item struct {
	obs   *identity.Observation
	name  *identity.NameObservation
	sweep *identity.Sweep
	look  *identity.LookupObservation
	poll  *identity.CachePoll
}

func (it item) String() string {
	minute := func(t time.Time) int { return int(t.Sub(t0).Minutes()) }
	switch {
	case it.obs != nil:
		o := it.obs
		s := fmt.Sprintf("%s at %d by %s, window %v", o.Method, minute(o.ObservedAt), o.Reporter, o.Interval)
		if o.IP.IsValid() {
			s += fmt.Sprintf(", %s/%s", o.Space, o.IP)
		}
		if !o.MAC.IsZero() {
			s += fmt.Sprintf(" is %s", o.MAC)
		}
		if o.NoBindingSource {
			s += ", no binding source"
		}
		return s
	case it.name != nil:
		return fmt.Sprintf("name %q (%s) at %d for %v%v", it.name.Name, it.name.Source, minute(it.name.ObservedAt), it.name.IP, it.name.MAC)
	case it.poll != nil:
		s := fmt.Sprintf("poll of %s at %d:", it.poll.Table.Router, minute(it.poll.StartedAt))
		for _, x := range it.poll.Entries {
			s += fmt.Sprintf(" %s is %s", x.IP, x.MAC)
			if x.Reached {
				s += " (reached)"
			}
		}
		return s
	case it.look != nil:
		return fmt.Sprintf("lookup of %v at %d by %s: %v", it.look.IP, minute(it.look.LookedUpAt), it.look.Reporter, it.look.Names)
	default:
		return fmt.Sprintf("sweep of %v from %d to %d", it.sweep.Prefix, minute(it.sweep.StartedAt), minute(it.sweep.FinishedAt))
	}
}

// step is one thing that happens to an inventory. Evidence is named by its position in the
// schedule's items.
type step struct {
	// deliver is evidence that arrives for the first time, as one batch, and again is
	// evidence that arrived before, mixed into the same batch.
	deliver, again []int
	// Otherwise, something other than evidence happens: the absence rules close an address,
	// a user merges two MACs' devices, or what answers at an address into a MAC's, or splits a MAC off,
	// everywhere or in one space, or takes the last of that back, or the expiry job runs.
	absent string
	// closed is the minute at which it closes, if it isn't to follow from when the address was last observed.
	closed int
	undo   bool
	merge  [2]string
	split  string
	space  identity.SpaceID
	expire bool
}

// schedule is a complete run: what is delivered, and when.
type schedule struct {
	items []item
	steps []step
	// hold is how long claims wait for a cycle. Each batch of new evidence comes ten minutes
	// after the one before.
	hold time.Duration
	// horizon is Config.Horizon, if it isn't the default.
	horizon time.Duration
	// router makes ip2 one of a polled router's own addresses.
	router bool
	// coverage is what's swept with ARP, and so what can be contested.
	coverage []identity.Coverage
	// check looks at the inventory after each batch, given everything applied so far. It's
	// made anew for each run, so it can remember what it saw.
	check func() func(w *world, applied []item) error
	// once says that check changes the inventory, so there's nothing to compare it with.
	once bool
}

func (s schedule) String() string {
	var b strings.Builder
	for _, c := range s.coverage {
		if !c.Until.IsZero() {
			fmt.Fprintf(&b, "- the sweeps stop at %v\n", int(c.Until.Sub(t0).Minutes()))
		}
	}
	for _, st := range s.steps {
		switch {
		case st.absent != "":
			fmt.Fprintf(&b, "- nobody answers at %s any more\n", st.absent)
		case st.merge[0] != "":
			fmt.Fprintf(&b, "- a user merges %s into %s\n", st.merge[0], st.merge[1])
		case st.split != "":
			fmt.Fprintf(&b, "- a user splits off %s %s\n", st.split, st.space)
		case st.undo:
			b.WriteString("- the user takes that back\n")
		case st.expire:
			b.WriteString("- the expiry job runs\n")
		default:
			b.WriteString("- a batch\n")
			for _, i := range st.deliver {
				fmt.Fprintf(&b, "    %v\n", s.items[i])
			}
			for _, i := range st.again {
				fmt.Fprintf(&b, "    again: %v\n", s.items[i])
			}
		}
	}
	return b.String()
}

// world is an engine with an inventory, whose failures are values rather than test
// failures, so that a schedule can be run again and again while it's shrunk.
type world struct {
	eng    *identity.Engine
	store  *identitytest.Store
	events []identity.Event
	enrich []identity.EnrichRequest
	ids    int
	now    time.Time
	// disputed are the addresses about which reporters contradict each other. Who has one of those
	// depends on the order: that's the one exception.
	disputed map[identity.AddrKey]bool
	// visited says that somebody has been at the router's own address who may be the router.
	visited bool
	// decisions are what the user has done and not taken back.
	decisions []decision
}

// decision is that old became a part of another device, with what it had, or that made was split off from id.
type decision struct {
	old, id, made identity.DeviceID
	off           identity.SplitOff
	was           identity.Past
}

func (s schedule) world() (*world, error) {
	w := &world{store: identitytest.New(), now: at(1000), disputed: map[identity.AddrKey]bool{}}
	w.store.AddInfrastructureMAC(mac(macC))
	if s.router {
		w.store.PutDevice(identity.Device{
			ID: "router", Org: "org1", Version: 1, Kind: identity.KindInfrastructure, Status: identity.StatusActive,
			FirstSeen: at(0), LastSeen: at(0),
		})
		w.store.PutAddress(identity.Address{Key: key(ip2), Router: "router", Answered: at(2000)})
	}
	for _, c := range s.coverage {
		w.store.PutCoverage(c)
	}
	eng, err := identity.New(identity.Config{
		NewID: func() string {
			w.ids++
			return fmt.Sprintf("id%04d", w.ids)
		},
		MaxHold: s.hold, Horizon: s.horizon,
		// Short, so that the expiry job finds something to do.
		Expiry: 13 * time.Hour, RandomizedExpiry: 12 * time.Hour,
	})
	w.eng = eng
	return w, err
}

func (w *world) apply(items []item) (*identity.Changes, error) {
	w.visited = w.visited || slices.ContainsFunc(items, w.visits)
	b := identity.Batch{Org: "org1", Now: w.now}
	for _, it := range items {
		switch {
		case it.obs != nil:
			b.Observations = append(b.Observations, *it.obs)
		case it.name != nil:
			b.Names = append(b.Names, *it.name)
		case it.look != nil:
			b.Lookups = append(b.Lookups, *it.look)
		case it.poll != nil:
			b.CachePolls = append(b.CachePolls, *it.poll)
		default:
			b.Sweeps = append(b.Sweeps, *it.sweep)
		}
	}
	st, err := w.eng.Load(context.Background(), w.store, b)
	if err != nil {
		return nil, err
	}
	ch, err := w.eng.Apply(st, b)
	if err != nil {
		return nil, err
	}
	return ch, w.commit(ch)
}

func (w *world) commit(ch *identity.Changes) error {
	w.events, w.enrich = append(w.events, ch.Events...), append(w.enrich, ch.Enrich...)
	for _, d := range ch.Disputes {
		// A contest between two reporters is one like any other.
		if !slices.ContainsFunc(ch.Events, func(e identity.Event) bool { return e.Disputed && e.Space == d.Addr.Space && e.IP == d.Addr.IP }) {
			w.disputed[d.Addr] = true
		}
	}
	return errors.Join(w.store.Commit(ch), w.store.Check())
}

// inDispute reports whether evidence is about something that reporters contradict each other about: an
// address, or some device's name.
func (w *world) inDispute(it item) bool {
	for k := range w.disputed {
		if it.obs != nil && it.obs.Space == k.Space && it.obs.IP == k.IP || it.name != nil && k == (identity.AddrKey{}) {
			return true
		}
	}
	return false
}

// visits reports whether evidence is about somebody at the router's own address, which ip2 is, who may be
// the router. That one counts as the router until the router is seen there itself, or a gateway is. So if
// it comes again after that, it's judged otherwise. TestPropertyPolledAddresses is about those.
func (w *world) visits(it item) bool {
	if it.obs == nil || it.obs.MAC.IsZero() || it.obs.MAC == mac(macC) || it.obs.IP != key(ip2).IP || it.obs.Space != "s1" {
		return false
	}
	_, gateway := identity.ParseVirtualGateway(it.obs.MAC)
	return !gateway
}

// atRouter reports whether evidence is about who's at the router's own address, be it the router. If somebody else
// was taken for it before, that's judged otherwise the next time as well.
func atRouter(it item) bool {
	return it.obs != nil && !it.obs.MAC.IsZero() && it.obs.IP == key(ip2).IP && it.obs.Space == "s1"
}

func (w *world) owner(hw string) identity.DeviceID {
	for _, d := range w.store.AllDevices() {
		for _, m := range d.MACs {
			if m.MAC == mac(hw) {
				return d.ID
			}
		}
	}
	return ""
}

// absent closes an address the way the absence rules do, once whoever had it has been
// silent for two sweeps, and marks the device stale if that was its last address.
func (w *world) absent(ip string, closed int) error {
	b, ok := w.store.Holder(key(ip))
	if !ok {
		return nil
	}
	end := b.LastObserved.Add(2 * window)
	if closed > 0 {
		end = at(closed)
	}
	a := identity.Absence{Org: "org1", Closed: []identity.Closure{{Binding: b.ID, Addr: b.Addr, At: end}}}
	elsewhere := func(o identity.Binding) bool { return o.Device == b.Device && o.Open() && o.ID != b.ID }
	if b.Device != "" && !b.Contested && !slices.ContainsFunc(w.store.AllBindings(), elsewhere) {
		a.Stale = []identity.Staleness{{Device: b.Device, At: end}}
	}
	return w.applyAbsence(a)
}

// applyAbsence carries out what the absence rules decided.
func (w *world) applyAbsence(a identity.Absence) error {
	st, err := w.eng.LoadAbsence(context.Background(), w.store, a)
	if err != nil {
		return err
	}
	ch, err := w.eng.ApplyAbsence(st, a, w.now)
	if err != nil {
		return err
	}
	return w.commit(ch)
}

// operate carries out a user's merge or split, if it's possible, or takes one back.
func (w *world) operate(s step) error {
	if s.undo {
		return w.undo()
	}
	hw, into := s.split, identity.DeviceID("")
	if hw == "" {
		hw, into = s.merge[0], w.owner(s.merge[1])
		if into == "" {
			return nil
		}
	}
	var id identity.DeviceID
	if ip, err := netip.ParseAddr(hw); err == nil {
		id = w.store.Address(identity.AddrKey{Space: "s1", IP: ip}).Provisional
	} else {
		id = w.owner(hw)
	}
	if id == "" || id == into {
		return nil
	}
	d := decision{old: id, id: id}
	var err error
	if into != "" {
		stays, _ := w.store.Device(into)
		goes, _ := w.store.Device(id)
		d.off, d.was = w.has(id), w.past(&stays, &goes)
		err = w.change(func(st *identity.State) (*identity.Changes, error) { return w.eng.Merge(st, id, into, w.now) }, id, into)
	} else {
		d.old = ""
		err = w.change(func(st *identity.State) (ch *identity.Changes, err error) {
			d.made, ch, err = w.eng.Split(st, id, part(hw, s.space), w.now)
			return ch, err
		}, id)
	}
	if err == nil {
		w.decisions = append(w.decisions, d)
	}
	return possible(err)
}

// past is what a merge of two devices has to remember.
func (w *world) past(stays, goes *identity.Device) identity.Past {
	p := stays.Past(goes)
	p.Record = w.store.MergeRecord(stays.ID, goes.ID)
	return p
}

// possible leaves out the errors that say that something can't be done.
func possible(err error) error {
	for _, refused := range []error{identity.ErrLastMAC, identity.ErrNotOwned, identity.ErrNotSeen, identity.ErrNothingSeen, identity.ErrInfrastructure} {
		if errors.Is(err, refused) {
			return nil
		}
	}
	return err
}

// has returns what a device would take along, also the addresses that it had last.
func (w *world) has(id identity.DeviceID) (off identity.SplitOff) {
	d, _ := w.store.Device(id)
	for _, m := range d.MACs {
		off.MACs = append(off.MACs, identity.OwnedMAC{MAC: m.MAC, Space: m.Space})
	}
	for _, b := range w.store.AllBindings() {
		if b.Device == id && b.MAC.IsZero() && !slices.Contains(off.Addrs, b.Addr) {
			off.Addrs = append(off.Addrs, b.Addr)
		}
	}
	return off
}

func (w *world) change(f func(*identity.State) (*identity.Changes, error), ids ...identity.DeviceID) error {
	st, err := w.eng.LoadDevices(context.Background(), w.store, "org1", ids...)
	if err != nil {
		return err
	}
	ch, err := f(st)
	if err != nil {
		return err
	}
	return w.commit(ch)
}

func (w *world) undo() error {
	if len(w.decisions) == 0 {
		return nil
	}
	d := w.decisions[len(w.decisions)-1]
	w.decisions = w.decisions[:len(w.decisions)-1]
	if d.old == "" {
		from, into := w.store.Resolve(d.made), w.store.Resolve(d.id)
		if from == into {
			return nil
		}
		return possible(w.change(func(st *identity.State) (*identity.Changes, error) { return w.eng.Merge(st, from, into, w.now) }, from, into))
	}
	if x, _ := w.store.Device(d.old); x.Status != identity.StatusMerged {
		return nil
	}
	d.off = d.off.Left(w.has(w.store.Resolve(d.old)).MACs)
	x, _ := w.store.Device(d.old)
	st, err := w.eng.LoadUnmerge(context.Background(), w.store, "org1", w.store.Resolve(d.old), d.old, d.was.Record, x.StatusAt)
	if err != nil {
		return err
	}
	ch, err := w.eng.Unmerge(st, d.old, d.off, d.was, w.now)
	if err != nil {
		return possible(err)
	}
	return w.commit(ch)
}

func (w *world) count(typ identity.EventType) (n int) {
	for _, ev := range w.events {
		if ev.Type == typ {
			n++
		}
	}
	return n
}

// dump writes the whole inventory down, one row per line, with everything announced and
// requested so far.
func (w *world) dump() string {
	var b strings.Builder
	row := func(kind string, v any) {
		j, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(&b, "%s %s\n", kind, j)
	}
	for _, d := range w.store.AllDevices() {
		row("device", d)
	}
	for _, x := range w.store.AllBindings() {
		row("binding", x)
	}
	for _, a := range w.store.AllAddresses() {
		row("address", a)
		for _, r := range w.store.Record(a.Key) {
			row("answer", r)
		}
		for _, l := range w.store.AllListings(a.Key) {
			row("listing", l)
		}
	}
	unsettled, _ := w.store.Unsettled(context.Background(), "org1", nil, true)
	for _, u := range unsettled {
		row("unsettled", u)
	}
	for _, e := range w.events {
		row("event", e)
	}
	for _, e := range w.enrich {
		row("enrich", e)
	}
	return b.String()
}

// run plays a schedule, and checks what at-least-once delivery needs: evidence that was
// already applied never changes anything, no matter how much of it comes back, in what
// order, how much later, or together with what.
func (s schedule) run() (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
	}()
	// ref sees everything once.
	ref, err := s.world()
	if err != nil {
		return err
	}
	w, err := s.world()
	if err != nil {
		return err
	}
	check := func(*world, []item) error { return nil }
	if s.check != nil {
		check = s.check()
	}
	var applied []int
	for n, st := range s.steps {
		if len(st.deliver)+len(st.again) == 0 {
			if err := errors.Join(ref.other(st), w.other(st)); err != nil {
				return fmt.Errorf("step %d: %w", n+1, err)
			}
			continue
		}
		fresh := slices.DeleteFunc(slices.Clone(st.deliver), func(i int) bool { return slices.Contains(applied, i) })
		again := slices.DeleteFunc(slices.Clone(st.again), func(i int) bool { return !slices.Contains(applied, i) })
		used, err := s.deliver(ref, w, fresh, again)
		if err != nil {
			return fmt.Errorf("step %d: %w", n+1, err)
		}
		applied = append(applied, used...)
		if err := check(w, s.pick(applied)); err != nil {
			return fmt.Errorf("step %d: %w", n+1, err)
		}
	}
	return nil
}

func (s schedule) pick(list []int) []item {
	out := make([]item, len(list))
	for i, n := range list {
		out[i] = s.items[n]
	}
	return out
}

// deliver applies one batch: the new evidence to ref, and that mixed with old evidence to
// w. It returns the new evidence that was put to use. A name whose device isn't known is
// reported as dropped, so it wasn't: if it comes again, it may well find its device.
func (s schedule) deliver(ref, w *world, fresh, again []int) (used []int, err error) {
	idle := len(fresh) == 0
	if len(fresh) > 0 {
		ref.now, w.now = ref.now.Add(10*time.Minute), w.now.Add(10*time.Minute)
		ch, err := ref.apply(s.pick(fresh))
		if err != nil {
			return nil, err
		}
		names := slices.DeleteFunc(slices.Clone(fresh), func(i int) bool { return s.items[i].name == nil })
		for _, d := range ch.DroppedNames {
			fresh = slices.DeleteFunc(slices.Clone(fresh), func(i int) bool { return i == names[d.Index] })
		}
	}
	// What was refused at a disputed address may be believed when it comes again, after others have said
	// something else about it. That's the order again.
	again = slices.DeleteFunc(slices.Clone(again), func(i int) bool {
		return ref.inDispute(s.items[i]) || s.router && (ref.visits(s.items[i]) || ref.visited && atRouter(s.items[i]))
	})
	mixed := s.pick(slices.Concat(again, fresh))
	if idle && len(mixed) == 0 {
		return fresh, nil // an empty batch is the timer's, and ref didn't get one either
	}
	if _, err := w.apply(mixed); err != nil {
		return nil, err
	}
	if once, twice := ref.dump(), w.dump(); once != twice && !s.once {
		return nil, fmt.Errorf("evidence that was applied before changed something (-once +again):\n%s",
			cmp.Diff(strings.Split(once, "\n"), strings.Split(twice, "\n")))
	}
	if s.router && slices.ContainsFunc(mixed, atRouter) {
		// Two strangers at the router's own address, or one and then the router, only disagree about who
		// counts as the router. The second time, that's settled.
		if _, err := w.apply(mixed); err != nil {
			return nil, err
		}
		if len(fresh) > 0 {
			if _, err := ref.apply(s.pick(fresh)); err != nil {
				return nil, err
			}
		}
	}
	ch, err := w.apply(mixed)
	if err == nil && !ch.Empty() {
		err = fmt.Errorf("applying the same batch twice changed something: %s", show(ch))
	}
	return fresh, err
}

// other carries out a step that isn't evidence.
func (w *world) other(s step) error {
	switch {
	case s.absent != "":
		return w.absent(s.absent, s.closed)
	case !s.expire:
		return w.operate(s)
	}
	var ids []identity.DeviceID
	for _, d := range w.store.AllDevices() {
		ids = append(ids, d.ID)
	}
	st, err := w.eng.LoadDevices(context.Background(), w.store, "org1", ids...)
	if err != nil {
		return err
	}
	ch, err := w.eng.Expire(st, w.now)
	if err != nil {
		return err
	}
	return w.commit(ch)
}

// shrink returns the smallest schedule it can find that still fails.
func (s schedule) shrink() schedule {
	for again := true; again; {
		again = false
		for steps := range s.smaller() {
			small := s
			if small.steps = steps; small.run() != nil {
				s, again = small, true
				break
			}
		}
	}
	return s
}

// smaller yields the steps without each step, and without each delivery, in turn.
func (s schedule) smaller() iter.Seq[[]step] {
	return func(yield func([]step) bool) {
		for i, st := range s.steps {
			if !yield(slices.Concat(s.steps[:i], s.steps[i+1:])) {
				return
			}
			for _, list := range []func(*step) *[]int{
				func(x *step) *[]int { return &x.deliver }, func(x *step) *[]int { return &x.again },
			} {
				if len(st.deliver)+len(st.again) < 2 {
					continue
				}
				for j := range *list(&st) {
					less := st
					*list(&less) = slices.Delete(slices.Clone(*list(&st)), j, j+1)
					steps := slices.Clone(s.steps)
					steps[i] = less
					if !yield(steps) {
						return
					}
				}
			}
		}
	}
}

// explore runs one seed's schedule, and reports a failure in its smallest form.
func (s schedule) explore(t *testing.T, seed uint64) {
	t.Helper()
	err := s.run()
	if err == nil {
		return
	}
	small := s.shrink()
	t.Fatalf("seed %d fails; to run it alone: %s=%d %s=1\n%v\nThe smallest schedule that fails:\n%v\n%v",
		seed, seedOffset, seed, seedRounds, err, small, small.run())
}

// exploreOnce is explore for a check that takes something back which isn't gone without a trace.
func (s schedule) exploreOnce(t *testing.T, seed uint64) {
	t.Helper()
	for i := range s.steps {
		s.steps[i].again = nil
	}
	s.steps = slices.DeleteFunc(s.steps, func(st step) bool { return reflect.DeepEqual(st, step{}) })
	s.once = true
	s.explore(t, seed)
}

// planned splits evidence into batches, in a random order, and delivers some of it again
// later: with new evidence or on its own, and never in the batches it first came in.
func planned(r *rand.Rand, items []item, others func() step) schedule {
	s := schedule{items: items, hold: 24 * time.Hour}
	left := r.Perm(len(items))
	var done []int
	repeat := func() []int {
		if len(done) == 0 {
			return nil
		}
		again := make([]int, 1+r.IntN(min(4, len(done))))
		for i := range again {
			again[i] = pick(r, done...)
		}
		return again
	}
	for len(left) > 0 {
		n := 1 + r.IntN(min(4, len(left)))
		st := step{deliver: left[:n:n]}
		if r.IntN(3) == 0 {
			st.again = repeat()
		}
		s.steps = append(s.steps, st)
		done, left = append(done, left[:n]...), left[n:]
		if r.IntN(3) == 0 {
			s.steps = append(s.steps, step{again: repeat()})
		}
		if others != nil && r.IntN(4) == 0 {
			s.steps = append(s.steps, others())
			if r.IntN(4) == 0 {
				s.steps = append(s.steps, others())
			}
		}
	}
	return s
}

// covered is an ARP sweep of the test network every half hour, scheduled from one minute to
// another, or if that's zero, for good.
func covered(from, until int) identity.Coverage {
	c := identity.Coverage{Space: "s1", Prefix: prefix("192.0.2.0/24"), Interval: window, From: at(from)}
	if until > 0 {
		c.Until = at(until)
	}
	return c
}

// anything makes evidence of every kind about a few MACs and addresses, with no story
// behind it.
func anything(r *rand.Rand) schedule {
	items := make([]item, 2+r.IntN(12))
	for i := range items {
		ip, hw, minute := pick(r, ip1, ip1, ip2), pick(r, macA, macA, macB, macB, phone, vrrp, macC), r.IntN(300)
		opts := []option{
			by(pick(r, "eye1", "eye2")), receivedAt(990), every(pick(r, 5*time.Minute, window, 2*time.Hour)),
			atSite(pick[identity.SiteID](r, "north", "south")),
		}
		var o identity.Observation
		if r.IntN(4) == 0 {
			p := identity.CachePoll{
				Table: identity.Table{Router: pick(r, "r1", "r2")}, StartedAt: at(minute), ReceivedAt: at(990), Interval: pollEvery, Baseline: r.IntN(4) == 0,
			}
			if r.IntN(4) > 0 {
				p.Entries = append(p.Entries, identity.CacheEntry{Space: "s1", Site: "north", IP: netip.MustParseAddr(ip), MAC: mac(hw)})
			}
			items[i].poll = &p
			continue
		}
		switch r.IntN(8) {
		case 0, 1, 2:
			o = saw(pick(r, identity.MethodARPSweep, identity.MethodARP, identity.MethodNeighborTable), minute, ip, hw, opts...)
			o.Space = pick[identity.SpaceID](r, "s1", "s1", "s1", "s2")
		case 3, 4, 5:
			o = answer(minute, ip, opts...)
			o.NoBindingSource, o.Baseline = r.IntN(2) == 0, r.IntN(4) == 0
		case 6:
			n := named(pick(r, identity.NameDHCP, identity.NameMDNS), minute, pick(r, ip, macA, macB), pick(r, "alpha", "beta"))
			n.ReceivedAt = at(990)
			items[i].name = &n
			continue
		default:
			if r.IntN(2) == 0 {
				if items[i] = fullCycle(minute); r.IntN(3) == 0 {
					l := looked(minute, ip, pick(r, []string{"a.example"}, []string{"b.example"}, nil)...)
					l.Reporter, l.ReceivedAt = pick(r, "eye1", "eye2"), at(990)
					items[i] = item{look: &l}
				}
				continue
			}
			o = saw(identity.MethodSNMPFDB, minute, "", pick(r, macA, macB, phone), opts...)
		}
		if r.IntN(10) == 0 {
			o.ReceivedAt = o.ObservedAt.Add(-time.Duration(r.IntN(60)) * time.Minute) // a fast clock
		}
		items[i].obs = &o
	}
	s := planned(r, items, func() step {
		switch r.IntN(9) {
		case 0:
			return step{expire: true}
		case 7:
			return step{merge: [2]string{pick(r, ip1, ip2), pick(r, macA, macB, phone)}}
		case 8:
			return step{undo: true}
		case 1:
			return step{split: pick(r, macA, macB), space: "s2"}
		case 2:
			return step{merge: pick(r, [2]string{macA, macB}, [2]string{macB, macA}, [2]string{phone, macA})}
		case 3:
			return step{split: pick(r, macA, macB, phone)}
		default:
			return step{absent: pick(r, ip1, ip2)}
		}
	})
	s.hold = 30 * time.Minute // from 16:30, so it runs out between batches
	s.router = r.IntN(8) == 0
	if r.IntN(3) > 0 {
		s.coverage = []identity.Coverage{covered(0, 0)}
		if r.IntN(3) == 0 {
			s.coverage = []identity.Coverage{covered(0, 100+r.IntN(200))}
		}
	}
	return s
}

// Property: evidence of any kind, once applied, never changes anything again, whatever
// happened to the inventory since.
func TestPropertyRedeliveryChangesNothing(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 400) {
		r := rand.New(rand.NewPCG(seed, 6))
		anything(r).explore(t, seed)
	}
}
