package identity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Keys names the rows a batch touches.
type Keys struct {
	Org OrgID
	// Addrs are the addresses the batch mentions, and MACs the MAC addresses.
	Addrs []AddrKey
	MACs  []MAC
	// Earliest is the time of the batch's earliest evidence, and Since how far before that
	// other evidence matters to it.
	Earliest, Since time.Time
	// Horizon is Config.Horizon.
	Horizon time.Duration
	// Sweeps, DueBy and Timer select addresses that something is due at, although the batch
	// doesn't mention them.
	Sweeps []Sweep
	DueBy  time.Time
	Timer  bool
	// Chances say which ranges' routers have been polled, and Tables which tables were.
	Chances []Chance
	Tables  []TableSince
}

// Selects reports whether an address belongs in the result of Loader.Addresses although the
// batch doesn't mention it: a pending claim's hold is over, or one of the sweeps or polls may
// be the end of a claim or a contest. A timer batch selects every contested address.
func (k Keys) Selects(a Address) bool {
	return a.Claim != nil && !a.Claim.HoldUntil.After(k.DueBy) || k.Timer && a.Contested() ||
		slices.ContainsFunc(k.Sweeps, func(s Sweep) bool {
			return s.probed(a.Key) && (a.Claim != nil || a.contestedSince(s.StartedAt))
		}) ||
		slices.ContainsFunc(k.Chances, func(c Chance) bool { return a.Claim != nil && c.settles(a.Key, *a.Claim) })
}

// AddrSince is an address, and how far back to look there.
type AddrSince struct {
	Addr  AddrKey
	Since time.Time
	// Newest also asks Loader.Sightings for the newest ones from before that. Several can be from the same moment.
	Newest bool
}

// Loader reads the rows a batch touches. Every method is one set-based query, and all of
// them must run in the transaction that the changes are written in. A row that doesn't
// exist is left out of the result.
//
// Device rows carry a version to detect concurrent changes, but addresses don't. If two
// transactions can touch the same address, Addresses has to lock what it returns.
type Loader interface {
	// Addresses returns the address records for keys.Addrs, plus every one that keys.Selects.
	Addresses(ctx context.Context, keys Keys) ([]Address, error)
	// Coverage returns the arp_sweep coverage in these address spaces that lasted until since
	// or later.
	Coverage(ctx context.Context, org OrgID, spaces []SpaceID, since time.Time) ([]Coverage, error)
	// Sweeps returns the sweeps in these address spaces that finished at since or later, plus
	// the one of each range that started last.
	Sweeps(ctx context.Context, org OrgID, spaces []SpaceID, since time.Time) ([]Sweep, error)
	// BindingsAt returns the bindings at each address that are open, or whose RelevantUntil is
	// at its since or later, plus the one that held the address last: among those that closed
	// for any reason but CloseContested or CloseMerged, the one with the latest ClosedAt, or of
	// several the one with the lowest ID.
	BindingsAt(ctx context.Context, addrs []AddrSince) ([]Binding, error)
	// Sightings returns each address's sightings from its since on.
	Sightings(ctx context.Context, addrs []AddrSince) ([]Sighting, error)
	// Answers returns the answers on each address's record from its since on, and in any case
	// from the start of its pending claim on.
	Answers(ctx context.Context, addrs []AddrSince) ([]Answer, error)
	// Devices returns the devices that own one of the MACs, in any address space, or have
	// one of the IDs, whatever their status.
	Devices(ctx context.Context, org OrgID, macs []MAC, ids []DeviceID) ([]Device, error)
	// CurrentBindings returns each device's open bindings, plus its last known one among those
	// that closed for any reason but CloseContested, in each address space, for IPv4 and IPv6
	// separately: the one with the newest LastHeld, or of several the one with the lowest ID.
	CurrentBindings(ctx context.Context, ids []DeviceID) ([]Binding, error)
	// InfrastructureMACs returns the MACs that belong to a polled device's own interfaces. Those that a user
	// has merged into it (see DeviceMAC.ByHand) aren't among them: the device may not know their addresses.
	InfrastructureMACs(ctx context.Context, org OrgID, macs []MAC) ([]MAC, error)
}

// ErrNotLoaded means the state is missing a row the batch needs.
var ErrNotLoaded = errors.New("identity: row not loaded")

func notLoaded(what string, key any) error {
	return fmt.Errorf("%w: %s %v", ErrNotLoaded, what, key)
}

// State is the part of an organization's inventory that one batch touches.
type State struct {
	org     OrgID
	used    bool
	horizon time.Duration

	addrs    map[AddrKey]*Address
	bindings map[BindingID]*Binding
	devices  map[DeviceID]*Device
	infra    map[MAC]bool
	answers  map[AddrKey][]Answer // in time order
	// sightings holds each address's, by time and then by MAC. sweeps are by when they started.
	sightings map[AddrKey][]Sighting
	sweeps    []Sweep
	// logSince says from when on an address's sightings are complete, if there may be older ones that weren't
	// loaded although they belong to one of its contests (see recentLog).
	logSince map[AddrKey]time.Time
	// coverage is all there was since coveredSince.
	coverage     []Coverage
	coveredSince time.Time
	// routers reads what routers said, if anything is kept of it. listings holds each loaded
	// address's, and polled when each table that's being polled was polled around then.
	routers  RouterLoader
	listings map[AddrKey][]*Listing
	// glimpses are where eyes have seen the hosts themselves that a router reached after nobody was found.
	glimpses map[MAC][]Glimpse
	// firsts has when MACs that nobody has were first seen at the address of a polled device, as far as that matters (see
	// loadNewcomers). It's zero if none was.
	firsts    map[Visit]time.Time
	polled    map[Table][]time.Time
	unsettled map[AddrKey]*Unsettled
	// aging holds the tables that are known to forget hosts, as far as that matters.
	aging map[Table]bool
	// lookBack says that one of those tables was never polled before.
	lookBack bool

	// at holds the timeline of each loaded address.
	at    map[AddrKey][]*Binding
	macs  map[macKey]DeviceID
	holds map[DeviceID][]*Binding
	// archived are the loaded bindings that are in the history by now.
	archived map[BindingID]bool

	// The rows as they were loaded.
	baseAddrs     map[AddrKey]*Address
	baseUnsettled map[AddrKey]*Unsettled
	baseBindings  map[BindingID]*Binding
	baseDevices   map[DeviceID]*Device
	baseAnswers   map[AddrKey][]Answer
	baseListings  map[ListingID]*Listing
}

// macKey is what a device owns: a MAC, everywhere or in one address space.
type macKey struct {
	mac   MAC
	space SpaceID
}

func newState(org OrgID) *State {
	return &State{
		org:           org,
		addrs:         map[AddrKey]*Address{},
		bindings:      map[BindingID]*Binding{},
		devices:       map[DeviceID]*Device{},
		infra:         map[MAC]bool{},
		answers:       map[AddrKey][]Answer{},
		sightings:     map[AddrKey][]Sighting{},
		logSince:      map[AddrKey]time.Time{},
		listings:      map[AddrKey][]*Listing{},
		glimpses:      map[MAC][]Glimpse{},
		firsts:        map[Visit]time.Time{},
		polled:        map[Table][]time.Time{},
		unsettled:     map[AddrKey]*Unsettled{},
		aging:         map[Table]bool{},
		baseUnsettled: map[AddrKey]*Unsettled{},
		at:            map[AddrKey][]*Binding{},
		macs:          map[macKey]DeviceID{},
		holds:         map[DeviceID][]*Binding{},
		archived:      map[BindingID]bool{},
		baseAddrs:     map[AddrKey]*Address{},
		baseBindings:  map[BindingID]*Binding{},
		baseDevices:   map[DeviceID]*Device{},
		baseAnswers:   map[AddrKey][]Answer{},
		baseListings:  map[ListingID]*Listing{},
	}
}

// Keys returns what Load asks for on behalf of a batch.
func (e *Engine) Keys(b Batch) Keys {
	list, _, _ := e.sightings(b)
	addrs, macs := map[AddrKey]bool{}, map[MAC]bool{}
	since, window := stamp(b.Now), e.cfg.Window
	for _, s := range list {
		if s.hasAddr() {
			addrs[s.key] = true
		}
		if !s.mac.IsZero() {
			macs[s.mac] = true
		}
		since, window = earliest(since, s.at), max(window, s.window)
	}
	for _, n := range b.Names {
		key, mac, at, reason := e.nameSubject(n, stamp(b.Now))
		switch {
		case reason != "":
			continue
		case !mac.IsZero():
			macs[mac] = true
		default:
			addrs[key] = true
		}
		since = earliest(since, at)
	}
	for _, l := range b.Lookups {
		if key, at, drop := e.lookupSubject(l, stamp(b.Now)); drop == "" && l.Outcome != LookupFailed {
			addrs[key] = true
			since = earliest(since, at)
		}
	}
	var runs []Sweep
	for _, s := range b.Sweeps {
		s = e.clampSweep(s, stamp(b.Now))
		runs = append(runs, s)
		since = earliest(since, s.StartedAt)
	}
	polls, _ := e.polls(b)
	for _, p := range polls {
		for k, x := range e.entries(p) {
			addrs[k], macs[x.MAC] = true, true
		}
		since, window = earliest(since, p.StartedAt), max(window, p.Interval)
	}
	return Keys{
		Org:      b.Org,
		Addrs:    slices.SortedFunc(maps.Keys(addrs), AddrKey.Compare),
		MACs:     slices.SortedFunc(maps.Keys(macs), MAC.Compare),
		Earliest: since,
		Since:    since.Add(-2 * window),
		Horizon:  e.cfg.Horizon,

		Sweeps: runs,
		DueBy:  stamp(b.Now),
		Timer:  b.timer(),

		Chances: b.Chances,
		Tables:  tables(polls),
	}
}

// Load reads the rows a batch touches, and nothing else.
func (e *Engine) Load(ctx context.Context, l Loader, b Batch) (*State, error) {
	st, err := load(ctx, l, e.Keys(b))
	if err != nil {
		return nil, err
	}
	reached, earliestPoll := map[AddrKey][]CacheEntry{}, stamp(b.Now)
	polls, _ := e.polls(b)
	for _, p := range polls {
		earliestPoll = earliest(earliestPoll, p.StartedAt)
		for k, x := range e.entries(p) {
			if x.Reached {
				reached[k] = append(reached[k], x)
			}
		}
	}
	if err := st.loadGlimpses(ctx, reached, earliestPoll); err != nil {
		return nil, err
	}
	return st, e.loadNewcomers(ctx, st, l, b)
}

// Visit is a MAC at an address.
type Visit struct {
	Addr AddrKey
	MAC  MAC
}

// VisitLoader is what a Loader implements too, if it can tell when a MAC was first seen at an address. Without it, a MAC that
// nobody has always counts as the polled device whose address it's at (see State.newcomer).
type VisitLoader interface {
	// FirstSeen returns when each MAC was first seen at its address, by all sightings that are kept. Those that never were
	// are left out.
	FirstSeen(ctx context.Context, org OrgID, visits []Visit) (map[Visit]time.Time, error)
}

// loadNewcomers loads what it takes to tell whether a MAC that nobody has is a newcomer at a polled device's own address. That's
// only asked where the device is silent or somebody else has the address. If it is one, everything that was seen since it
// came goes with it (see outOf), so that's loaded as well.
func (e *Engine) loadNewcomers(ctx context.Context, st *State, l Loader, b Batch) error {
	from, ok := l.(VisitLoader)
	open := map[AddrKey]bool{}
	for k, a := range st.addrs {
		held := st.openAt(k)
		if a.Router != "" && k.IP.Is4() && (a.Polled && a.Failed.After(a.Answered) || held != nil && !held.MAC.IsZero() && st.holder(held) != idOf(st.device(a.Router))) {
			open[k] = true
		}
	}
	if !ok || len(open) == 0 {
		return nil
	}
	list, _, _ := e.sightings(b)
	list = slices.DeleteFunc(list, func(s sighting) bool { return !open[s.key] || s.mac.IsZero() || st.owner(s.mac, s.space) != nil })
	for _, s := range list {
		st.firsts[Visit{s.key, s.mac}] = time.Time{}
	}
	if len(list) == 0 {
		return nil
	}
	visits := slices.SortedFunc(maps.Keys(st.firsts), func(a, b Visit) int { return cmp.Or(a.Addr.Compare(b.Addr), a.MAC.Compare(b.MAC)) })
	seen, err := from.FirstSeen(ctx, st.org, visits)
	if err != nil {
		return fmt.Errorf("identity: load when MACs came to addresses: %w", err)
	}
	for v, at := range seen {
		st.firsts[v] = stamp(at)
	}
	since := map[AddrKey]time.Time{}
	for _, s := range list {
		if a := st.addrs[s.key]; st.newcomer(a, s) {
			came, _ := st.cameThere(s)
			since[s.key] = earliest(since[s.key], came)
		}
	}
	if len(since) == 0 {
		return nil
	}
	var logs []AddrSince
	for _, k := range slices.SortedFunc(maps.Keys(since), AddrKey.Compare) {
		logs = append(logs, AddrSince{Addr: k, Since: since[k]})
	}
	rows, err := l.Sightings(ctx, logs)
	if err != nil {
		return fmt.Errorf("identity: load what was seen of newcomers: %w", err)
	}
	for _, x := range rows {
		x.At = stamp(x.At)
		st.addSighting(x)
	}
	return nil
}

func load(ctx context.Context, l Loader, keys Keys) (*State, error) {
	st := newState(keys.Org)
	st.horizon = keys.Horizon
	if err := st.loadTables(ctx, l, &keys); err != nil {
		return nil, err
	}
	if err := st.loadAddresses(ctx, l, keys); err != nil {
		return nil, err
	}
	if err := st.loadDevices(ctx, l, keys); err != nil {
		return nil, err
	}
	if len(st.devices) > 0 {
		rows, err := l.CurrentBindings(ctx, slices.Sorted(maps.Keys(st.devices)))
		if err != nil {
			return nil, fmt.Errorf("identity: load the devices' bindings: %w", err)
		}
		st.putBindings(rows, false)
	}
	if err := st.loadUnsettled(ctx); err != nil {
		return nil, err
	}
	if len(keys.MACs) > 0 {
		infra, err := l.InfrastructureMACs(ctx, keys.Org, keys.MACs)
		if err != nil {
			return nil, fmt.Errorf("identity: load infrastructure MACs: %w", err)
		}
		for _, m := range infra {
			st.infra[m] = true
		}
	}
	return st, st.check()
}

// fetchAddresses loads address records, with a blank one for each address that has none.
func (st *State) fetchAddresses(ctx context.Context, l Loader, keys Keys) error {
	rows, err := l.Addresses(ctx, keys)
	if err != nil {
		return fmt.Errorf("identity: load addresses: %w", err)
	}
	for i := range rows {
		a := rows[i].clone()
		a.normalize()
		st.addrs[a.Key] = a
		st.baseAddrs[a.Key] = a.clone()
	}
	for _, k := range keys.Addrs {
		if st.addrs[k] == nil {
			st.addrs[k] = &Address{Key: k}
			st.baseAddrs[k] = &Address{Key: k}
		}
	}
	return nil
}

func (st *State) loadAddresses(ctx context.Context, l Loader, keys Keys) error {
	if err := st.fetchAddresses(ctx, l, keys); err != nil {
		return err
	}
	if err := st.loadListings(ctx); err != nil {
		return err
	}
	spaces := map[SpaceID]bool{}
	for k := range st.addrs {
		spaces[k.Space] = true
	}
	for _, s := range keys.Sweeps {
		spaces[s.Space] = true
	}
	if len(spaces) == 0 {
		return nil
	}
	in := slices.Sorted(maps.Keys(spaces))
	since := keys.Since
	for _, a := range st.addrs {
		for _, c := range a.Contests {
			since = earliest(since, c.First)
		}
	}
	if !keys.DueBy.IsZero() {
		since = earliest(since, keys.DueBy.Add(-keys.Horizon))
	}
	var err error
	st.coveredSince = since
	if st.coverage, err = l.Coverage(ctx, st.org, in, since); err != nil {
		return fmt.Errorf("identity: load coverage: %w", err)
	}
	st.coverage = slices.Clone(st.coverage)

	// Whether an address is contested depends on what was seen there up to three windows
	// before, and for one that is, on everything since it started.
	var addrs []AddrSince
	margins := map[AddrKey]time.Duration{}
	since = keys.Since
	for _, a := range st.sortedAddresses() {
		margin := 3 * minContestWindow
		for _, c := range st.coverage {
			if sweeps(c.Space, c.Prefix, nil, a.Key) {
				margin = max(margin, 3*c.Interval)
			}
		}
		from := earliest(keys.Since, keys.Earliest.Add(-margin))
		for _, c := range a.Contests {
			if c.Until.IsZero() || !c.Until.Before(keys.Earliest) {
				from = earliest(from, c.Last.Add(-margin))
			}
		}
		addrs = append(addrs, AddrSince{Addr: a.Key, Since: from})
		margins[a.Key], since = margin, earliest(since, from)
	}
	runs, err := l.Sweeps(ctx, st.org, in, since)
	if err != nil {
		return fmt.Errorf("identity: load sweeps: %w", err)
	}
	for _, s := range runs {
		st.addSweep(s)
	}
	if len(addrs) == 0 {
		return nil
	}
	bindings, err := l.BindingsAt(ctx, st.sinceListed(addrs, keys.Horizon))
	if err != nil {
		return fmt.Errorf("identity: load bindings: %w", err)
	}
	st.putBindings(bindings, true)
	logs := slices.Clone(addrs)
	for i, a := range logs {
		from, ok := st.recentLog(st.addrs[a.Addr], keys)
		if !ok {
			continue
		}
		// If the timer has nothing to judge there, the newest one will do.
		if !keys.Timer || from.Before(keys.Earliest) {
			from = earliest(keys.Since, from.Add(-margins[a.Addr]))
		}
		logs[i].Since, logs[i].Newest = from, true
		st.logSince[a.Addr] = from
	}
	seen, err := l.Sightings(ctx, logs)
	if err != nil {
		return fmt.Errorf("identity: load sightings: %w", err)
	}
	for _, s := range seen {
		s.At = stamp(s.At)
		st.addSighting(s)
	}
	answers, err := l.Answers(ctx, st.sinceFree(addrs, keys.Earliest.Sub(keys.Since)))
	if err != nil {
		return fmt.Errorf("identity: load answers: %w", err)
	}
	for _, a := range answers {
		a.At, a.HoldUntil = stamp(a.At), stamp(a.HoldUntil)
		st.addAnswer(a)
	}
	for k, list := range st.answers {
		st.baseAnswers[k] = slices.Clone(list)
	}
	return st.loadAging(ctx, keys.DueBy)
}

// recentLog returns from when on the sightings at an address matter to a batch that comes in the middle of a contest.
// The contest can go on for as long as it likes, and everything that was seen since it started would be
// far too much to load each time. If the contest is on record, and everything new is from after it
// started, only its end is left to be found. That takes what was seen since the first sweeps that could end it
// now, because the ones before those were judged when they came in.
//
// It returns false if everything matters, as it does at a polled device's own address: there it depends on what
// else was seen around the start of a contest whether it is one (see sides).
func (st *State) recentLog(a *Address, keys Keys) (from time.Time, ok bool) {
	if a.Router != "" {
		return time.Time{}, false
	}
	from = keys.Earliest
	for _, c := range a.Contests {
		if !c.Until.IsZero() && c.Until.Before(keys.Earliest) {
			continue
		}
		// The event names everybody who was there. One that seemed to be over before it was announced can turn out to
		// have gone on.
		if !c.Last.Before(keys.Earliest) || !c.Announced {
			return time.Time{}, false
		}
		ok, from = true, earliest(from, st.undecided(a.Key, c, keys))
		if t := st.uncoveredFrom(a.Key, c.Last); !t.IsZero() {
			from = earliest(from, t)
		}
	}
	return from, ok
}

// undecided returns the start of the first three sweeps in a row that could end a contest because of a batch: some
// of them are new, or they finished no earlier than what's new began.
func (st *State) undecided(k AddrKey, c Contest, keys Keys) time.Time {
	if keys.Timer {
		return keys.Earliest // nothing is new
	}
	var after []*Sweep
	for i := range st.sweeps {
		if s := &st.sweeps[i]; s.probed(k) && s.StartedAt.After(c.Last) {
			after = append(after, s)
		}
	}
	for i, s := range after {
		if i+2 >= len(after) {
			if len(keys.Sweeps) > 0 {
				return s.StartedAt
			}
			break
		}
		if !latest(latest(s.FinishedAt, after[i+1].FinishedAt), after[i+2].FinishedAt).Before(keys.Earliest) {
			return s.StartedAt
		}
	}
	return keys.Earliest
}

// loadDevices loads the devices behind the MACs, the loaded addresses and their bindings.
func (st *State) loadDevices(ctx context.Context, l Loader, keys Keys) error {
	want := map[DeviceID]bool{}
	for _, b := range st.bindings {
		want[b.Device] = true
	}
	for _, a := range st.addrs {
		want[a.Router], want[a.Provisional] = true, true
	}
	// Whether two MACs count as one takes the devices of everyone seen there.
	macs := map[MAC]bool{}
	for _, m := range keys.MACs {
		macs[m] = true
	}
	for _, list := range st.sightings {
		for _, s := range list {
			macs[s.MAC] = true
		}
	}
	for _, a := range st.addrs {
		for _, c := range a.Contests {
			macs[c.MACs[0]], macs[c.MACs[1]] = true, true
		}
	}
	for _, list := range st.listings {
		for _, x := range list {
			macs[x.MAC] = true
		}
	}
	// So does whose the MACs are that were taken for a polled device (see run.outOf).
	for k, list := range st.at {
		if a := st.addrs[k]; a == nil || a.Router == "" {
			continue
		}
		for _, b := range list {
			for _, m := range append(slices.Clone(b.Earlier), b.MAC) {
				if !m.IsZero() {
					macs[m] = true
				}
			}
		}
	}
	return st.fetchDevices(ctx, l, slices.SortedFunc(maps.Keys(macs), MAC.Compare), want)
}

// fetchDevices loads devices by MAC and by ID, and follows merged devices to the ones that
// replaced them.
func (st *State) fetchDevices(ctx context.Context, l Loader, macs []MAC, want map[DeviceID]bool) error {
	delete(want, "")
	for len(macs) > 0 || len(want) > 0 {
		ids := slices.Sorted(maps.Keys(want))
		rows, err := l.Devices(ctx, st.org, macs, ids)
		if err != nil {
			return fmt.Errorf("identity: load devices: %w", err)
		}
		for i := range rows {
			if rows[i].Org != st.org {
				return fmt.Errorf("identity: device %s belongs to organization %q, not %q", rows[i].ID, rows[i].Org, st.org)
			}
			d := rows[i].clone()
			d.normalize()
			st.devices[d.ID] = d
			st.baseDevices[d.ID] = d.clone()
		}
		for _, id := range ids {
			if st.devices[id] == nil {
				return notLoaded("device", id)
			}
		}
		clear(want)
		macs = nil
		for _, d := range st.devices {
			if d.MergedInto != "" && st.devices[d.MergedInto] == nil {
				want[d.MergedInto] = true
			}
		}
	}
	return nil
}

// putBindings adds loaded bindings. Those that were loaded as part of their address's
// timeline go into it. A device's other bindings don't: without their neighbours, nothing
// can be said about where they begin and end.
func (st *State) putBindings(rows []Binding, timeline bool) {
	for i := range rows {
		if st.bindings[rows[i].ID] != nil {
			continue
		}
		b := rows[i].clone()
		b.normalize()
		st.baseBindings[b.ID] = b.clone()
		st.bindings[b.ID] = b
		if timeline {
			st.addToTimeline(b)
		}
		if b.Device != "" {
			st.holds[b.Device] = append(st.holds[b.Device], b)
		}
	}
}

// check indexes the devices by MAC, and refuses rows that contradict each other.
func (st *State) check() error {
	for _, id := range slices.Sorted(maps.Keys(st.devices)) {
		d := st.devices[id]
		for _, m := range d.MACs {
			k := macKey{m.MAC, m.Space}
			if other, ok := st.macs[k]; ok {
				return fmt.Errorf("identity: MAC %s belongs to both %s and %s", m.MAC, other, id)
			}
			st.macs[k] = id
		}
	}
	for key, rows := range st.at {
		open := 0
		for _, b := range rows {
			if b.Open() {
				open++
			}
		}
		if open > 1 {
			return fmt.Errorf("identity: %d open bindings at %v", open, key)
		}
	}
	return nil
}

func (st *State) addDevice(d *Device) {
	st.devices[d.ID] = d
	for _, m := range d.MACs {
		st.macs[macKey{m.MAC, m.Space}] = d.ID
	}
}

func (st *State) addBinding(b *Binding) {
	st.bindings[b.ID] = b
	st.addToTimeline(b)
	if b.Device != "" {
		st.holds[b.Device] = append(st.holds[b.Device], b)
	}
}

func (st *State) addToTimeline(b *Binding) {
	st.at[b.Addr] = append(st.at[b.Addr], b)
	slices.SortFunc(st.at[b.Addr], func(a, b *Binding) int {
		return cmp.Or(a.OpenedAt.Compare(b.OpenedAt), cmp.Compare(a.ID, b.ID))
	})
}

// addSweep keeps a sweep. It returns false if it's known already.
func (st *State) addSweep(s Sweep) bool {
	if slices.ContainsFunc(st.sweeps, func(o Sweep) bool { return o.ID == s.ID }) {
		return false
	}
	s.StartedAt, s.FinishedAt, s.Skipped = stamp(s.StartedAt), stamp(s.FinishedAt), nilIfEmpty(slices.Clone(s.Skipped))
	st.sweeps = append(st.sweeps, s)
	slices.SortFunc(st.sweeps, func(a, b Sweep) int {
		return cmp.Or(a.StartedAt.Compare(b.StartedAt), a.FinishedAt.Compare(b.FinishedAt), cmp.Compare(a.ID, b.ID))
	})
	return true
}

func (st *State) sortedAddresses() []*Address {
	out := make([]*Address, 0, len(st.addrs))
	for _, k := range slices.SortedFunc(maps.Keys(st.addrs), AddrKey.Compare) {
		out = append(out, st.addrs[k])
	}
	return out
}

// addAnswer puts an answer on its address's record. It returns false if the answer was
// already there.
func (st *State) addAnswer(a Answer) bool {
	list := st.answers[a.Addr]
	if slices.ContainsFunc(list, a.same) {
		return false
	}
	list = append(list, a)
	slices.SortFunc(list, func(a, b Answer) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Method, b.Method), cmp.Compare(a.Reporter, b.Reporter))
	})
	st.answers[a.Addr] = list
	return true
}

// device returns the device behind an ID, following merges.
func (st *State) device(id DeviceID) *Device {
	d := st.devices[id]
	for n := 0; d != nil && d.Status == StatusMerged && n < len(st.devices); n++ {
		d = st.devices[d.MergedInto]
	}
	return d
}

func (st *State) sortedDevices() []*Device {
	out := make([]*Device, 0, len(st.devices))
	for _, id := range slices.Sorted(maps.Keys(st.devices)) {
		out = append(out, st.devices[id])
	}
	return out
}

// owner returns the device that owns a MAC in an address space.
func (st *State) owner(m MAC, space SpaceID) *Device {
	if id, ok := st.macs[macKey{m, space}]; ok {
		return st.devices[id]
	}
	return st.devices[st.macs[macKey{m, ""}]]
}

// openAt returns the address's current binding, or nil.
func (st *State) openAt(key AddrKey) *Binding {
	for _, b := range st.at[key] {
		if b.Open() {
			return b
		}
	}
	return nil
}

// held returns a device's open bindings in an address space, in address order.
func (st *State) held(id DeviceID, space SpaceID) []*Binding {
	var out []*Binding
	for _, b := range st.holds[id] {
		if b.Open() && b.Addr.Space == space {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b *Binding) int { return a.Addr.Compare(b.Addr) })
	return out
}
