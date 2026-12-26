package identity

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"
)

// Config holds the engine's settings. Zero values mean the defaults.
type Config struct {
	// NewID returns a new unique identifier for a device or a binding. It's required.
	NewID func() string
	// Rules classify and filter MAC addresses.
	Rules *MACRules

	// ClockTolerance is how far ahead of its arrival evidence may claim to be. Anything
	// later is clamped to that, so a fast clock can't win merges. Default 60 s.
	ClockTolerance time.Duration
	// Window is the freshness window of evidence that doesn't state its own interval.
	// Default 30 min.
	Window time.Duration
	// Horizon is how long to remember when a binding was observed. Evidence that arrives
	// later than that can no longer join it. Default 7 days.
	Horizon time.Duration
	// MaxHold is how long a pending claim waits for a binding source that never completes a
	// sweep, for example because its eye is down. Default 24 h.
	MaxHold time.Duration
	// Expiry is how long an unnamed, untagged device stays after it was last seen. Default
	// 90 days. RandomizedExpiry is the same for randomized MACs. Default 30 days, so that a
	// vacation doesn't take somebody's phone from the lists.
	//
	// UnconfirmedExpiry is for a randomized MAC that never answered anyone, and has no address.
	// Default 1 day.
	//
	// VisitorExpiry is for visitors, whatever their MACs are. Default 1 day.
	Expiry            time.Duration
	RandomizedExpiry  time.Duration
	UnconfirmedExpiry time.Duration
	VisitorExpiry     time.Duration
	// Unsure is how long nobody is told of a new device that could be a visitor. Default 15 minutes: by then, whoever
	// is there has an address, or a switch has been read again.
	Unsure time.Duration
	// Places says which networks are for visitors. Without it, all are ordinary, unless a row says otherwise.
	Places Places
	// SearchDomains are dropped from the end of names before comparing them, as .local and
	// .home.arpa always are.
	SearchDomains []string
	// LastSeenStep is how far a device's last_seen must advance to be worth an index trigger
	// on its own. Default 15 min. The first time on a new day (UTC) always is: everything else goes by
	// the days on which devices were seen, and the search shouldn't say yesterday.
	LastSeenStep time.Duration
}

// Engine applies the identity rules. It has no state of its own, and is safe for
// concurrent use if NewID is.
type Engine struct{ cfg Config }

// New returns an engine.
func New(cfg Config) (*Engine, error) {
	if cfg.NewID == nil {
		return nil, errors.New("identity: Config.NewID is required")
	}
	if cfg.Rules == nil {
		cfg.Rules = NewMACRules()
	}
	for _, d := range []struct {
		name  string
		value *time.Duration
		def   time.Duration
	}{
		{"ClockTolerance", &cfg.ClockTolerance, time.Minute},
		{"Window", &cfg.Window, 30 * time.Minute},
		{"Horizon", &cfg.Horizon, 7 * 24 * time.Hour},
		{"MaxHold", &cfg.MaxHold, 24 * time.Hour},
		{"Expiry", &cfg.Expiry, 90 * 24 * time.Hour},
		{"RandomizedExpiry", &cfg.RandomizedExpiry, 30 * 24 * time.Hour},
		{"UnconfirmedExpiry", &cfg.UnconfirmedExpiry, 24 * time.Hour},
		{"VisitorExpiry", &cfg.VisitorExpiry, 24 * time.Hour},
		{"Unsure", &cfg.Unsure, 15 * time.Minute},
		{"LastSeenStep", &cfg.LastSeenStep, 15 * time.Minute},
	} {
		if *d.value < 0 {
			return nil, fmt.Errorf("identity: Config.%s is negative", d.name)
		}
		if *d.value == 0 {
			*d.value = d.def
		}
	}
	return &Engine{cfg: cfg}, nil
}

// With returns an engine that goes by other rules for MAC addresses. Each organization can have its own.
func (e *Engine) With(rules *MACRules) *Engine {
	cfg := e.cfg
	cfg.Rules = rules
	return &Engine{cfg: cfg}
}

// sighting is an Observation, checked and normalized.
type sighting struct {
	index    int
	key      AddrKey // zero unless the row names an address that can be bound
	mac      MAC
	space    SpaceID
	site     SiteID
	method   Method
	reporter string
	at       time.Time
	received time.Time
	window   time.Duration
	baseline bool
	noWait   bool // nothing here can supply a MAC
	place    Place
}

func (s sighting) hasAddr() bool { return s.key != AddrKey{} }

// sight normalizes one row. ahead is how far its clock was ahead of the server's, if that
// was more than the tolerance.
func (e *Engine) sight(o Observation, now time.Time) (s sighting, ahead time.Duration, drop DropReason) {
	s = sighting{
		mac: o.MAC, space: o.Space, site: o.Site, method: o.Method, reporter: o.Reporter,
		at: stamp(o.ObservedAt), window: o.Interval, baseline: o.Baseline,
		noWait: o.NoBindingSource, received: stamp(o.ReceivedAt), place: o.Place,
	}
	if s.at.IsZero() {
		return s, 0, DropNoTime
	}
	if s.received.IsZero() {
		s.received = now
	}
	if limit := s.received.Add(e.cfg.ClockTolerance); s.at.After(limit) {
		ahead = s.at.Sub(s.received)
		s.at = limit
	}
	if s.window <= 0 {
		s.window = e.cfg.Window
	}
	// An address that can't be bound (link-local, or an ARP probe's 0.0.0.0) still leaves
	// evidence for the MAC.
	if key, err := ScopeAddr(o.Space, o.Link, o.IP); err == nil && key.Bindable() {
		s.key = key
	}
	if s.method == MethodSNMPNeighbors {
		return s, ahead, DropRouterCache
	}
	if !s.mac.IsZero() && !s.method.showsUse() {
		s.key = AddrKey{} // it says that the MAC is there, not what address it uses
	}
	if _, ok := ParseVirtualGateway(s.mac); ok {
		if !s.hasAddr() {
			return s, ahead, DropGatewayMAC
		}
		return s, ahead, ""
	}
	if s.mac.IsZero() && s.method == MethodIPSweep {
		if !s.hasAddr() {
			return s, ahead, DropNoAddress
		}
		return s, ahead, ""
	}
	drop, _ = e.cfg.Rules.Filter(s.mac, o.IP)
	return s, ahead, drop
}

// clampSweep normalizes a run's times, so that every reply in it is between them.
func (e *Engine) clampSweep(s Sweep, now time.Time) Sweep {
	clamp := func(t, received time.Time) time.Time {
		if t, received = stamp(t), stamp(received); received.IsZero() {
			received = now
		}
		if limit := received.Add(e.cfg.ClockTolerance); t.After(limit) {
			return limit
		}
		return t
	}
	s.StartedAt, s.FinishedAt = clamp(s.StartedAt, s.ReceivedFrom), clamp(s.FinishedAt, s.ReceivedUntil)
	s.FinishedAt = latest(s.StartedAt, s.FinishedAt)
	s.ReceivedFrom, s.ReceivedUntil = time.Time{}, time.Time{}
	return s
}

// sightings normalizes a batch, in the order things happened rather than the order they
// were listed.
func (e *Engine) sightings(b Batch) (list []sighting, skewed []Skew, dropped []Drop) {
	now := stamp(b.Now)
	ahead := map[string]time.Duration{}
	for i, o := range b.Observations {
		s, a, drop := e.sight(o, now)
		if a > 0 {
			ahead[o.Reporter] = max(ahead[o.Reporter], a)
		}
		if drop != "" {
			dropped = append(dropped, Drop{Index: i, Reason: drop})
			continue
		}
		s.index = i
		list = append(list, s)
	}
	slices.SortStableFunc(list, func(a, b sighting) int { return a.at.Compare(b.at) })
	for _, r := range slices.Sorted(maps.Keys(ahead)) {
		skewed = append(skewed, Skew{Reporter: r, Ahead: ahead[r]})
	}
	return list, skewed, dropped
}

// Apply works out what a batch changes. st must have been loaded for this batch, and can
// only be used once, whether Apply succeeds or not. After that it holds the new state, so
// DeviceAt can still attribute other evidence from the same batch.
//
// Evidence counts once. Applying it again never changes anything, however much of it comes
// back, in whatever order, and whatever was applied since, so at-least-once delivery is
// safe. Two kinds of evidence aren't covered: rows that were reported as dropped, which may
// be of use the next time, and rows older than Config.Horizon.
//
// As long as no binding was closed and no device went stale in between, the order in which
// MAC-bearing evidence arrives doesn't affect who holds each address, when each MAC was
// seen where, which MACs are in conflict, a device's names, or its first_seen, last_seen
// and last_confirmed_alive. The design doesn't promise the same for:
//   - who has an address, or what a device is called, while two reporters contradict each other
//   - events: a change is announced as it's noticed, and one noticed late isn't announced
//   - generation numbers, which count the handovers that were noticed
//   - the exact boundaries of past bindings, when two MACs were taking turns on an address
//   - who holds a contested address while the contest runs. What the contest's bounds are, and
//     who has the address afterwards, doesn't depend on the order, unless a third host or the
//     absence rules had the address by the time the contest was found
//   - which device an answer without a MAC joins, when several MACs held the address around
//     that time, or when a claim's hold ran out first. It's decided once, with what's known
//     by then. IP-only evidence can't tell hosts apart, so the freshness window only limits
//     how much of it can go to the wrong one.
func (e *Engine) Apply(st *State, b Batch) (*Changes, error) {
	if b.Org != st.org {
		return nil, fmt.Errorf("identity: batch for organization %q, state for %q", b.Org, st.org)
	}
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	r := e.start(st, b.Now)
	list, skewed, dropped := e.sightings(b)
	r.out.Skewed, r.out.Dropped = skewed, dropped
	polls, dropped := e.polls(b)
	r.out.DroppedPolls, r.chances = dropped, b.Chances
	r.learn(list, b.Sweeps, b.timer())
	for _, s := range list {
		if err := r.observe(s); err != nil {
			return nil, err
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(r.judged), AddrKey.Compare) {
		r.succeed(st.addrs[key])
	}
	if err := r.followRouters(polls, b.timer()); err != nil {
		return nil, err
	}
	for _, key := range slices.SortedFunc(maps.Keys(r.news), AddrKey.Compare) {
		if err := r.resettle(st.addrs[key]); err != nil {
			return nil, err
		}
	}
	if err := r.settle(); err != nil {
		return nil, err
	}
	for i, l := range b.Lookups {
		if reason := r.lookup(l); reason != "" {
			r.out.DroppedLookups = append(r.out.DroppedLookups, Drop{Index: i, Reason: reason})
		}
	}
	for i, n := range b.Names {
		if reason := r.name(n); reason != "" {
			r.out.DroppedNames = append(r.out.DroppedNames, Drop{Index: i, Reason: reason})
		}
	}
	r.finishContests()
	r.withhold()
	r.collect()
	return &r.out, nil
}

type enrichKey struct {
	device DeviceID
	space  SpaceID
}

// wish is a reason to enrich a device: something that happened at an address.
type wish struct {
	enrichKey
	addr   AddrKey
	reason EnrichReason
}

func (r *run) wantEnrichment(id DeviceID, k AddrKey, reason EnrichReason) {
	r.wishes = append(r.wishes, wish{enrichKey{id, k.Space}, k, reason})
}

// run is one Apply in progress.
type run struct {
	*Engine
	st  *State
	now time.Time
	out Changes
	// was is the past of a device that a merge is undone for, and merged is when that was. since is when the
	// one that was merged had first been seen.
	was           Past
	merged, since time.Time
	// back is a device that a merge gave back, if none of its addresses is loaded. It keeps the reverse
	// DNS name that it had.
	back DeviceID
	// joined is a device that another one was merged into. The days on which that one was seen stay its own, so that
	// they're still told apart if somebody undoes it.
	joined DeviceID
	// byUser is set for operations rather than evidence.
	byUser bool
	// cause is what's being worked in, if somebody is to pay for what follows. replaced is the
	// binding that it has just ended, and housed are the new devices that have an address already.
	cause    *cause
	replaced *Binding
	housed   map[DeviceID]bool
	// came is when new devices came to a polled device's address, for those that are newcomers there.
	came map[DeviceID]time.Time
	// turned has, for each address, the table that has just learned or forgotten something about it.
	turned map[AddrKey]Table

	// reindex holds the devices whose index document changed in a way that comparing device
	// rows doesn't show.
	reindex map[DeviceID]bool
	wishes  []wish
	// news holds, for each address the batch says something new about, the times around which
	// that could decide whose an unclaimed answer is.
	news map[AddrKey][]Span
	// arrived holds the answers that weren't known before.
	arrived map[AddrKey][]Answer
	// judged holds the addresses whose contests were judged again, with the earliest time that
	// something new was learned about, and baseline those that were sighted in new coverage's
	// first cycle.
	judged   map[AddrKey]time.Time
	baseline map[AddrKey]bool
	chances  []Chance
	days     map[DeviceDay]bool
}

func (e *Engine) start(st *State, now time.Time) *run {
	st.used = true
	return &run{
		Engine: e, st: st, now: stamp(now),
		reindex: map[DeviceID]bool{}, baseline: map[AddrKey]bool{}, news: map[AddrKey][]Span{}, arrived: map[AddrKey][]Answer{},
		days: map[DeviceDay]bool{}, housed: map[DeviceID]bool{}, came: map[DeviceID]time.Time{}, turned: map[AddrKey]Table{},
	}
}

func (r *run) drop(s sighting, reason DropReason) {
	r.out.Dropped = append(r.out.Dropped, Drop{Index: s.index, Reason: reason})
}

// observe applies one sighting.
func (r *run) observe(s sighting) error {
	var addr *Address
	if s.hasAddr() {
		if addr = r.st.addrs[s.key]; addr == nil {
			return notLoaded("address", s.key)
		}
	}
	if s.mac.IsZero() {
		return r.answer(addr, s)
	}
	r.causedBy(&cause{index: s.index, reporter: s.reporter, method: s.method, at: s.at})
	defer r.causedBy(nil)
	// Gateway addresses aren't devices. Virtual MACs and a router's own addresses are
	// resolved first, before the filter drops infrastructure MACs.
	var dev *Device
	_, gateway := ParseVirtualGateway(s.mac)
	switch {
	case gateway:
	case addr != nil && addr.Router != "" && r.st.atHome(addr, s):
		if dev = r.st.device(addr.Router); dev == nil {
			return notLoaded("device", addr.Router)
		}
		if _, behind := ParseVirtualGateway(r.st.gatewayAt(s.key, s.at)); behind {
			r.touch(dev, s) // it's the gateway's address, and not the device's
			return nil
		}
	case r.st.infra[s.mac] && (!r.st.otherGear(addr, s.mac) || addr.Router == "" && s.method == MethodSNMPAddresses):
		r.drop(s, DropInfrastructureMAC)
		return nil
	default:
		if dev = r.st.owner(s.mac, s.space); dev == nil {
			dev = r.promote(addr, s)
		}
		if dev == nil {
			// The answers a claim was waiting with found this device first.
			if addr != nil && addr.Claim != nil && !s.at.Add(s.window).Before(addr.Claim.Since) &&
				!s.at.Add(-s.window).After(addr.Claim.Last) {
				s.baseline = s.baseline || addr.Claim.Baseline
			}
			var came time.Time
			if r.st.newcomer(addr, s) {
				came, _ = r.st.cameThere(s)
			}
			dev = r.newDevice(s)
			r.came[dev.ID] = came
		}
	}
	if dev != nil {
		r.touch(dev, s)
	}
	if !gateway && r.st.otherGear(addr, s.mac) {
		if _, behind := ParseVirtualGateway(r.st.gatewayAt(s.key, s.at)); behind {
			return nil // it's the gateway's address, whichever of the routers behind it that is
		}
	}
	// A sighting inside what's already known of this MAC at this address can't change who
	// had it when. That was decided with the sightings around it.
	if addr != nil && addr.Router != "" && !gateway && idOf(dev) != idOf(r.st.device(addr.Router)) {
		if !r.st.hasLeft(addr, dev, s) {
			r.intrude(addr, dev, s)
			return nil
		}
		r.outOf(addr, dev, s) // and from here on, it has the address like anybody else
	}
	if addr != nil && addr.Router != "" && !gateway && idOf(dev) == idOf(r.st.device(addr.Router)) {
		r.unmask(addr, s) // before it's bound: what goes to somebody else can't take this one along
	}
	if addr != nil && !r.st.known(s) {
		r.bind(addr, dev, s)
		r.news[addr.Key] = append(r.news[addr.Key], around(s))
	}
	return nil
}

// emit announces something about a device. dev is nil if it's only about virtual gateways.
func (r *run) emit(ev Event, dev *Device) {
	if dev != nil {
		ev.Device, ev.Randomized, ev.Visitor = dev.ID, dev.Randomized, dev.Visitor()
	}
	r.out.Events = append(r.out.Events, ev)
}

// collect compares every loaded row with what was loaded, and reports the differences.
func (r *run) collect() {
	for _, id := range slices.Sorted(maps.Keys(r.st.devices)) {
		d, base := r.st.devices[id], r.st.baseDevices[id]
		if d.Status != StatusMerged && id != r.back {
			r.reverseName(d)
		}
		d.normalize()
		if d.Status != StatusMerged && id != r.joined {
			r.seenOn(d, d.LastSeen) // also if it has that from another device, or a MAC
		}
		r.announceName(base, d)
		if base != nil && !r.reindex[id] && reflect.DeepEqual(base, d) {
			continue
		}
		ch := DeviceChange{Reindex: base == nil || r.reindex[id] ||
			!reflect.DeepEqual(indexed(base), indexed(d)) ||
			d.LastSeen.Sub(d.IndexedLastSeen) >= r.cfg.LastSeenStep || !dayOf(d.LastSeen).Equal(dayOf(d.IndexedLastSeen))}
		if base != nil {
			ch.BaseVersion = base.Version
		}
		if ch.Reindex {
			d.Version++
			d.IndexedLastSeen = d.LastSeen
		}
		ch.Device = *d.clone()
		r.out.Devices = append(r.out.Devices, ch)
	}
	for _, key := range slices.SortedFunc(maps.Keys(r.st.addrs), AddrKey.Compare) {
		a := r.st.addrs[key]
		a.normalize()
		if !reflect.DeepEqual(r.st.baseAddrs[key], a) {
			r.out.Addresses = append(r.out.Addresses, *a.clone())
		}
		now, base := r.st.answers[key], r.st.baseAnswers[key]
		r.out.AddAnswers = append(r.out.AddAnswers, without(now, base)...)
		r.out.RemoveAnswers = append(r.out.RemoveAnswers, without(base, now)...)
	}
	for _, id := range slices.Sorted(maps.Keys(r.st.bindings)) {
		b := r.st.bindings[id]
		b.normalize()
		switch {
		case reflect.DeepEqual(r.st.baseBindings[id], b):
		case r.st.archived[id]:
			r.out.Archived = append(r.out.Archived, *b.clone())
		default:
			r.out.Bindings = append(r.out.Bindings, *b.clone())
		}
	}
	r.out.Days = slices.SortedFunc(maps.Keys(r.days), func(a, b DeviceDay) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), a.Day.Compare(b.Day))
	})
	r.collectListings()
	r.collectEnrich()
	slices.SortStableFunc(r.out.Dropped, func(a, b Drop) int { return cmp.Compare(a.Index, b.Index) })
}

// without returns the answers in list that aren't in other.
func without(list, other []Answer) []Answer {
	var out []Answer
	for _, a := range list {
		if !slices.ContainsFunc(other, a.same) {
			out = append(out, a)
		}
	}
	return out
}

// collectEnrich lists each device's targets as they stand at the end of the batch. A
// device without an address yet has nothing to enrich. A contested or unsettled address is
// left out, because any of its hosts could answer, and by itself it's no reason for a job.
func (r *run) collectEnrich() {
	reasons := map[enrichKey]EnrichReason{}
	for _, w := range r.wishes {
		if reasons[w.enrichKey] == "" && (w.reason == EnrichNewDevice || (!r.st.addrs[w.addr].contestedNow() && r.st.unsettled[w.addr] == nil)) {
			reasons[w.enrichKey] = w.reason
		}
	}
	keys := slices.SortedFunc(maps.Keys(reasons), func(a, b enrichKey) int {
		return cmp.Or(cmp.Compare(a.device, b.device), cmp.Compare(a.space, b.space))
	})
	for _, k := range keys {
		req := EnrichRequest{Device: k.device, Space: k.space, Reason: reasons[k]}
		for _, b := range r.st.held(k.device, k.space) {
			if !b.Contested && r.st.unsettled[b.Addr] == nil {
				req.Targets = append(req.Targets, Target{IP: b.Addr.IP, Generation: b.Generation})
			}
		}
		if len(req.Targets) > 0 {
			r.out.Enrich = append(r.out.Enrich, req)
		}
	}
}

// indexed strips the fields that don't, on their own, call for an index trigger.
func indexed(d *Device) Device {
	v := *d
	v.Version, v.StatusAt, v.SiteAt, v.ClaimBroken, v.Unplaced, v.Untold = 0, time.Time{}, time.Time{}, false, false, false
	if v.Visitor() {
		v.VisitorSince = time.Unix(0, 0) // only that it is one
	}
	v.MACs, v.Names = nil, nil
	for _, m := range d.MACs {
		v.MACs = append(v.MACs, DeviceMAC{MAC: m.MAC, Space: m.Space})
	}
	for _, n := range d.Names {
		v.Names = append(v.Names, Name{Source: n.Source, Name: n.Name})
	}
	v.LastSeen, v.LastConfirmedAlive, v.IndexedLastSeen = time.Time{}, time.Time{}, time.Time{}
	return v
}
