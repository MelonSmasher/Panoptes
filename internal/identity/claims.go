package identity

import (
	"slices"
	"time"
)

// answer applies a sighting without a MAC: an address that answered an IP sweep. It goes
// on the address's record, and resettle finds out whose it was once all of the batch's
// bindings are known.
func (r *run) answer(addr *Address, s sighting) error {
	if addr.Router != "" {
		// A router's own address isn't a device, so an answer from it never claims anything. It
		// shows that the router is alive, not which of its MACs answered.
		dev := r.st.device(addr.Router)
		if dev == nil {
			return notLoaded("device", addr.Router)
		}
		r.touch(dev, s)
		return nil
	}
	// Whose an answer is gets decided once: when it arrives, or when a binding around that
	// time does. Until then it's on the record, and after that its binding accounts for it.
	if r.st.credited(addr.Key, s.method, s.reporter, s.at) != nil {
		return nil
	}
	hold := s.received
	if !s.noWait {
		hold = hold.Add(r.cfg.MaxHold)
	}
	a := Answer{
		Addr: addr.Key, At: s.at, Method: s.method, Reporter: s.reporter,
		Site: s.site, Interval: s.window, Baseline: s.baseline, HoldUntil: hold,
	}
	if !r.st.addAnswer(a) {
		return nil
	}
	r.arrived[addr.Key] = append(r.arrived[addr.Key], a)
	r.news[addr.Key] = append(r.news[addr.Key], around(s))

	// Everything resolves to a MAC when it can. Otherwise, a provisional device that has the
	// address already gets the answer too.
	if r.st.attribute(addr.Key, s.at) != nil {
		return nil
	}
	open := r.st.openAt(addr.Key)
	switch {
	case open != nil && open.MAC.IsZero():
		return r.answerClaimed(open, s)
	case addr.Provisional != "" && s.at.After(r.st.settledUntil(addr.Key)):
		return r.returnProvisional(addr, s)
	}
	return nil
}

// credited returns the binding that evidence without a MAC has already joined, if any. When a
// router listed a binding's host can still change with a poll that arrives late, so for those
// it's enough that the time is among those of the evidence that joined.
func (st *State) credited(key AddrKey, m Method, reporter string, at time.Time) *Binding {
	for _, b := range st.at[key] {
		_, gateway := b.Gateway()
		if !b.MAC.IsZero() && b.accounts(m, reporter, at) && (gateway || !b.lastListed().IsZero() || covers(b.Seen, at)) {
			return b
		}
	}
	return nil
}

// attribute returns the binding that evidence without a MAC joins: one that was open and
// recently observed at that time. If there's none, the next one to open will do if that was
// soon afterwards, because a host can answer a moment before its MAC is first seen. Whatever
// answers at a gateway's address is the gateway, however long ago its virtual MAC was seen.
// Inside a contest, it could have been any of the hosts, so it joins none.
func (st *State) attribute(key AddrKey, at time.Time) *Binding {
	if st.addrs[key].contestAt(at) != nil {
		return nil
	}
	var during, next *Binding
	for _, b := range st.at[key] {
		if b.CloseReason == CloseContested {
			continue
		}
		_, gateway := b.Gateway()
		switch {
		case at.Before(b.OpenedAt):
			if !b.MAC.IsZero() && (next == nil || b.OpenedAt.Before(next.OpenedAt)) {
				next = b
			}
		case !st.observed(b, at) && (!gateway || !b.Open()):
		case b.Open() || at.Before(b.ClosedAt):
			if during == nil || b.OpenedAt.After(during.OpenedAt) {
				during = b
			}
		}
	}
	if during != nil {
		return during
	}
	// Only the very next one: whoever came after that isn't who answered. If a contest started
	// in between, others had the address first.
	if next == nil || !st.observed(next, at) || slices.ContainsFunc(st.addrs[key].contests(), func(c Contest) bool {
		return c.From.After(at) && !c.From.After(next.OpenedAt)
	}) {
		return nil
	}
	return next
}

// settledUntil returns the time up to which the bindings already say what happened at an
// address. Answers from before that never start a claim. A binding that another one ended
// only speaks for itself until its own last sighting.
func (st *State) settledUntil(key AddrKey) time.Time { return st.settled(key, true) }

// boundUntil returns the same for sightings of a MAC. To them it makes no difference that a
// provisional device answered after the MAC that it had to give the address to.
func (st *State) boundUntil(key AddrKey) time.Time { return st.settled(key, false) }

func (st *State) settled(key AddrKey, displaced bool) time.Time {
	var t time.Time
	for _, b := range st.at[key] {
		t = latest(t, b.LastBound)
		if displaced {
			t = latest(t, b.lastListed())
		}
		switch b.CloseReason {
		case CloseAbsent, CloseUnwatched, CloseMerged:
			t = latest(t, b.ClosedAt)
		case CloseRetired:
			if displaced || !b.MAC.IsZero() || b.ClosedAt.After(b.OpenedAt) {
				t = latest(t, b.ClosedAt)
			}
		}
	}
	return t
}

// lastListed returns when a router last listed the binding's host at the address.
func (b *Binding) lastListed() time.Time {
	var t time.Time
	for _, s := range b.Sources {
		if s.Method == MethodSNMPNeighbors && !b.MAC.IsZero() {
			t = latest(t, s.Last)
		}
	}
	return t
}

// vacatedUntil returns the last time that an address was found free, or that a host which
// had it was given up. No sighting from before that opens a binding.
func (st *State) vacatedUntil(key AddrKey) time.Time {
	var t time.Time
	for _, b := range st.at[key] {
		if b.CloseReason.absent() || (b.CloseReason == CloseRetired && !b.MAC.IsZero()) {
			t = latest(t, b.ClosedAt)
		}
	}
	return t
}

// lastHolding returns the binding that held an address last, among those that ended. Ones
// that merely answered for a device that was found later don't count.
func (st *State) lastHolding(key AddrKey) *Binding {
	var last *Binding
	for _, b := range st.at[key] {
		if b.Open() || b.CloseReason == CloseContested || b.CloseReason == CloseMerged {
			continue
		}
		if last == nil || b.ClosedAt.After(last.ClosedAt) || (b.ClosedAt.Equal(last.ClosedAt) && b.ID < last.ID) {
			last = b
		}
	}
	return last
}

// join credits an answer to a binding and its device. It says nothing about who holds the
// address, so it never makes the binding count as recently observed.
func (r *run) join(b *Binding, s sighting) error {
	r.note(b, s)
	if l := r.st.listing(b, s.at); l != nil && !covers(b.Seen, s.at) {
		// That's why it's the binding's, and the listing can still change.
		b.Sources = addSource(b.Sources, MethodSNMPNeighbors, l.Table.Router, earliest(latest(s.at, l.First), l.Last))
	}
	s.mac = b.MAC
	if b.Device == "" {
		return nil
	}
	dev := r.st.device(b.Device)
	if dev == nil {
		return notLoaded("device", b.Device)
	}
	r.touch(dev, s)
	return nil
}

// quiet is how long an address may go without an answer before a different host could be
// the one that answers next: two of the source's intervals, which is two misses.
func quiet(interval time.Duration) time.Duration { return 2 * interval }

// answerClaimed applies an answer at an address held without a MAC.
func (r *run) answerClaimed(b *Binding, s sighting) error {
	dev := r.st.device(b.Device)
	if dev == nil {
		return notLoaded("device", b.Device)
	}
	if !s.at.Before(b.OpenedAt) {
		if s.at.After(b.LastObserved.Add(quiet(max(b.Interval, s.window)))) && dev.Kind == KindProvisional {
			dev.ClaimBroken = true
		}
		r.note(b, s)
		r.touch(dev, s)
		return nil
	}
	if b.OpenedAt.Sub(s.at) > quiet(max(b.Interval, s.window)) || !s.at.After(r.st.settledUntil(b.Addr)) {
		return nil // too long before the claim to be part of it
	}
	b.OpenedAt = s.at
	r.startsAt(b)
	r.note(b, s)
	r.touch(dev, s)
	return nil
}

// returnProvisional brings back a provisional device whose address answers again. It's
// still the same claim on the address, but it may well be another host.
func (r *run) returnProvisional(addr *Address, s sighting) error {
	dev := r.st.device(addr.Provisional)
	if dev == nil {
		return notLoaded("device", addr.Provisional)
	}
	dev.ClaimBroken = true
	r.touch(dev, s)
	if dev.Status == StatusActive {
		r.open(addr, dev, s)
	}
	return nil
}

// reclaim brings a pending claim up to date with the answers on the address's record. It's
// the latest unbroken run of them since the last thing the bindings know about.
//
// Whether an answer is part of the claim is decided when it arrives. One that's history by
// then stays history, even if a later answer would have connected it. One that's in the
// claim stays in it until its MAC turns up, or a MAC is seen there later than that. A
// binding that closes for absence says nothing about who answered before that.
func (r *run) reclaim(addr *Address) {
	open := r.st.openAt(addr.Key)
	if addr.Provisional != "" || (open != nil && open.MAC.IsZero()) {
		addr.Claim = nil // it's a device now
		return
	}
	if last := r.st.lastHolding(addr.Key); open == nil && last != nil && !last.MAC.IsZero() && !last.namesHost() {
		addr.Claim = nil // a gateway's address, even while no router answers for it
		return
	}
	var bound time.Time
	for _, b := range r.st.at[addr.Key] {
		bound = latest(bound, latest(b.LastBound, b.lastListed()))
	}
	settled := r.st.settledUntil(addr.Key)
	var run []Answer
	for _, a := range slices.Backward(r.st.answers[addr.Key]) {
		if addr.contestAt(a.At) != nil {
			continue
		}
		if slices.ContainsFunc(r.arrived[addr.Key], a.same) {
			if !a.At.After(settled) {
				continue
			}
		} else if addr.Claim == nil || !within(a.At, addr.Claim.Since, addr.Claim.Last) || !a.At.After(bound) {
			continue
		}
		if len(run) > 0 {
			if after := run[len(run)-1]; after.At.Sub(a.At) > quiet(max(after.Interval, a.Interval)) {
				break
			}
		}
		run = append(run, a)
	}
	if len(run) == 0 {
		addr.Claim = nil
		return
	}
	first := run[len(run)-1]
	c := Claim{Since: first.At, Last: run[0].At, Baseline: first.Baseline}
	for _, a := range run {
		c.HoldUntil = earliest(c.HoldUntil, a.HoldUntil)
	}
	addr.Claim = &c
}

// resettle goes through the answers on an address's record, after a batch changed what's
// known there. The ones observed within a binding's window go with it, on every path: for
// a pending claim, a promotion, a merge, or a binding that only arrives late. The rest stay
// on the record, and may start or extend a claim.
//
// Only answers from around the batch's news are looked at. Others may or may not have been
// loaded, and nothing new is known about them.
func (r *run) resettle(addr *Address) error {
	var left []Answer
	for _, a := range r.st.answers[addr.Key] {
		var b *Binding
		if covers(r.news[addr.Key], a.At) {
			b = r.st.attribute(addr.Key, a.At)
		}
		if b == nil {
			left = append(left, a)
			continue
		}
		if err := r.join(b, a.sighting()); err != nil {
			return err
		}
	}
	r.st.answers[addr.Key] = left
	r.replace(addr, r.news[addr.Key])
	r.reclaim(addr)
	return nil
}

// around returns the time in which a sighting can decide whose an answer or a lookup is.
func around(s sighting) Span {
	return Span{First: s.at, Last: s.at, From: s.at.Add(-s.window), Until: s.at.Add(s.window)}
}

func (a Answer) sighting() sighting {
	return sighting{
		key: a.Addr, space: a.Addr.Space, site: a.Site, method: a.Method, reporter: a.Reporter,
		at: a.At, window: a.Interval, baseline: a.Baseline,
	}
}

// settle turns the claims that have had their chance of a MAC into provisional devices. If a
// router has listed a host there since, the address is that one's after all, and later answers
// can be a claim of their own.
func (r *run) settle() error {
	for _, addr := range r.st.sortedAddresses() {
		for r.due(addr) {
			since := addr.Claim.Since
			r.provision(addr)
			if err := r.goByListings(addr); err != nil {
				return err
			}
			if addr.Provisional != "" {
				break
			}
			if err := r.resettle(addr); err != nil {
				return err
			}
			if addr.Claim != nil && !addr.Claim.Since.After(since) {
				break // it can't be settled any better
			}
		}
	}
	return nil
}

// due reports whether an address has a claim that has waited for long enough.
func (r *run) due(addr *Address) bool {
	c := addr.Claim
	return c != nil && (!c.HoldUntil.After(r.now) ||
		slices.ContainsFunc(r.st.sweeps, func(s Sweep) bool { return s.probed(addr.Key) && !s.StartedAt.Before(c.Since) }) ||
		slices.ContainsFunc(r.chances, func(x Chance) bool { return x.settles(addr.Key, *c) }))
}

// provision creates the provisional device for a claim.
func (r *run) provision(addr *Address) {
	c := addr.Claim
	addr.Claim = nil
	answers := slices.DeleteFunc(slices.Clone(r.st.answers[addr.Key]), func(a Answer) bool {
		return !within(a.At, c.Since, c.Last) || addr.contestAt(a.At) != nil
	})
	if len(answers) == 0 || addr.Router != "" {
		return
	}
	// Whoever held the address hasn't been seen within the window of any of these answers,
	// and an address has one holder.
	if open := r.st.openAt(addr.Key); open != nil {
		r.close(open, c.Since, CloseClaimed)
	}
	d := &Device{
		ID: DeviceID(r.cfg.NewID()), Org: r.st.org,
		Kind: KindProvisional, Status: StatusActive, StatusAt: c.Since, Unplaced: true,
	}
	r.visit(d, answers[0].sighting())
	r.st.addDevice(d)
	addr.Provisional = d.ID
	b := r.open(addr, d, answers[0].sighting())
	for _, a := range answers {
		r.note(b, a.sighting())
		r.touch(d, a.sighting())
	}
	// Its hold on the address counts as a binding, so lookups from around it are placed.
	r.replace(addr, []Span{{From: b.OpenedAt.Add(-b.Interval), Until: b.LastObserved.Add(b.Interval)}})
	r.emit(Event{Type: EventNew, At: c.Since, Baseline: c.Baseline, Space: addr.Key.Space, IP: addr.Key.IP}, d)
	r.wantEnrichment(d.ID, addr.Key, EnrichNewDevice)
}

// sameHost reports whether a MAC seen at a provisional device's address can be taken for
// that device. It can't if the device went stale first, or fell silent for as long as that
// takes: DHCP may have handed the address to someone else, and a merge never crosses
// owners.
func (r *run) sameHost(p *Device, open *Binding, s sighting) bool {
	return p != nil && p.Kind == KindProvisional && p.Status == StatusActive && !p.ClaimBroken &&
		open != nil && open.Device == p.ID &&
		s.at.Sub(open.LastObserved) <= max(s.window, quiet(open.Interval)) && open.LastObserved.Sub(s.at) <= s.window
}

// promote turns an address's provisional device into the device of a MAC that has none
// yet, in place: it keeps its ID, and everything a user attached to it. It returns nil if
// there's nothing to promote.
//
// Only evidence inside the binding's window goes with it, so the times start over here.
// resettle then brings back the answers that belong to it.
func (r *run) promote(addr *Address, s sighting) *Device {
	if addr == nil || addr.Provisional == "" || r.frozen(addr, s) {
		return nil
	}
	p, b := r.st.device(addr.Provisional), r.st.openAt(addr.Key)
	if !r.sameHost(p, b, s) || !r.isCurrent(addr, b, p, s) {
		return nil
	}
	p.Kind, p.MACs = KindMAC, []DeviceMAC{{MAC: s.mac}}
	p.Randomized = r.randomized(p)
	p.FirstSeen, p.LastSeen, p.LastConfirmedAlive = s.at, s.at, time.Time{}
	p.Names = namesFor(p.Names, s)
	r.st.addDevice(p)
	addr.Provisional = ""

	// Jobs in flight keep their results if the window covers the time they were issued.
	covered := func(t time.Time) bool { return within(t, s.at.Add(-s.window), s.at.Add(s.window)) }
	uncovered := slices.ContainsFunc(addr.Jobs, func(t time.Time) bool { return !covered(t) })
	if uncovered {
		addr.renew(b, s.at)
	}
	if uncovered || len(addr.Jobs) == 0 {
		// Without a covered job, whatever is known about its services came from before the
		// window, and could be another host's.
		r.wantEnrichment(p.ID, addr.Key, EnrichMACChanged)
	}
	b.MAC, b.OpenedAt = s.mac, s.at
	b.LastObserved, b.LastConfirmedAlive, b.Interval = time.Time{}, time.Time{}, 0
	b.Sources = slices.DeleteFunc(b.Sources, func(src Source) bool { return !src.Method.IsName() })
	r.release(addr, b)
	r.startsAt(b)
	r.reindex[p.ID] = true
	r.emit(Event{Type: EventUpdated, At: s.at, Reason: UpdatePromoted, Space: addr.Key.Space, IP: addr.Key.IP}, p)
	return p
}

// replaceProvisional deals with an address's provisional device when a MAC that already
// has a device, or a gateway, turns up there. It's merged into that device, or retired if
// they can't be the same.
func (r *run) replaceProvisional(addr *Address, open *Binding, dev *Device, s sighting) {
	p := r.st.device(addr.Provisional)
	addr.Provisional = ""
	if dev == nil || dev.Kind != KindMAC || !r.sameHost(p, open, s) {
		if open != nil && open.Device == p.ID {
			r.close(open, s.at, CloseRetired)
		}
		r.retire(p, s.at)
		return
	}
	// What the address did before the window doesn't follow the alias to the device.
	r.close(open, s.at, CloseMerged)
	open.Device = ""
	r.release(addr, open)
	mergeNames(dev, namesFor(p.Names, s))
	r.fold(p, dev, s.at)
	r.out.Aliases[len(r.out.Aliases)-1].Addr = addr.Key
}

// fold makes from an alias of into.
func (r *run) fold(from, into *Device, at time.Time) {
	from.Status, from.StatusAt, from.MergedInto = StatusMerged, at, into.ID
	from.Untold = false
	r.out.Aliases = append(r.out.Aliases, Alias{Old: from.ID, New: into.ID, At: at})
	r.reindex[into.ID] = true
	r.emit(Event{Type: EventMerged, At: at, Merged: from.ID}, into)
}

// release puts a provisional device's lookups back on the address's record. The ones from
// around the MAC sighting that ended it are placed again from there, with its answers.
func (r *run) release(addr *Address, b *Binding) {
	addr.Waiting, b.Lookups = mergeLookups(addr.Waiting, b.Lookups), nil
}
