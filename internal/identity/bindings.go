package identity

import (
	"slices"
	"time"
)

// bind records that a MAC had an address. dev is nil for a virtual gateway.
func (r *run) bind(addr *Address, dev *Device, s sighting) {
	if r.frozen(addr, s) {
		r.bindContested(addr, dev, s)
		return
	}
	if r.disputed(addr, dev, s) {
		r.drop(s, DropDisputed)
		return
	}
	open := r.st.openAt(addr.Key)
	if !r.isCurrent(addr, open, dev, s) {
		r.bindLate(addr, dev, s)
		return
	}
	if r.st.heldBy(open, sideOf(dev, s.mac)) {
		r.see(open, s)
		return
	}
	known := open != nil && open.Device == idOf(dev) // held without a MAC until now
	if addr.Provisional != "" {
		r.replaceProvisional(addr, open, dev, s)
	}
	if dev != nil && !known {
		r.announceAddress(dev, addr.Key, s)
	}
	if open != nil && open.Open() {
		r.close(open, s.at, CloseTaken)
	}
	r.open(addr, dev, s)
}

func idOf(d *Device) DeviceID {
	if d == nil {
		return ""
	}
	return d.ID
}

// holder returns the device that a binding belongs to, following merges. It's empty for a
// gateway's binding.
func (st *State) holder(b *Binding) DeviceID { return idOf(st.device(b.Device)) }

// side returns who a binding's holder counts as, against others who have the address: its device, or for
// a virtual gateway its group. Whichever router answers for the group, and with which of its virtual
// MACs, it's the same one.
func (st *State) side(b *Binding) DeviceID {
	if g, ok := b.Gateway(); ok {
		return g.side()
	}
	return st.holder(b)
}

// sideOf returns who a MAC counts as that's a device's, or a virtual gateway's if dev is nil.
func sideOf(dev *Device, m MAC) DeviceID {
	if g, ok := ParseVirtualGateway(m); ok {
		return g.side()
	}
	return idOf(dev)
}

// heldBy reports whether a binding names a MAC of this side.
func (st *State) heldBy(b *Binding, side DeviceID) bool {
	return b != nil && !b.MAC.IsZero() && st.side(b) == side
}

// sameHolder reports whether two bindings name MACs of one side.
func (st *State) sameHolder(a, b *Binding) bool {
	return !a.MAC.IsZero() && !b.MAC.IsZero() && st.side(a) == st.side(b)
}

// known reports whether a sighting of a MAC at an address lies within what one of the MAC's
// bindings there already has from the same source.
func (st *State) known(s sighting) bool {
	return slices.ContainsFunc(st.at[s.key], func(b *Binding) bool {
		return b.has(s.mac) && b.accounts(s.method, s.reporter, s.at) &&
			slices.ContainsFunc(b.Seen, func(sp Span) bool {
				return within(s.at, sp.First, sp.Last) &&
					within(s.at.Add(-s.window), sp.From, sp.Until) && within(s.at.Add(s.window), sp.From, sp.Until)
			})
	})
}

// isCurrent reports whether a sighting says who holds the address now. If not, it's
// history: older evidence never overwrites newer state.
func (r *run) isCurrent(addr *Address, open *Binding, dev *Device, s sighting) bool {
	if dev != nil && dev.Status != StatusActive {
		return false // the evidence is older than the device's going stale
	}
	if r.st.heldBy(open, sideOf(dev, s.mac)) {
		return !s.at.Before(open.OpenedAt)
	}
	if open == nil || open.MAC.IsZero() {
		// No MAC has the address now, so what counts is how the last one that had it ended.
		// Answers that came back since then don't make older evidence any newer.
		if !s.at.After(r.st.boundUntil(addr.Key)) {
			return false
		}
	}
	if open == nil {
		return true
	}
	if open.MAC.IsZero() {
		// Answers without a MAC don't contradict a binding observed around the same time. Those
		// from well after it do: by then it could have been anyone.
		return !s.at.Add(s.window).Before(open.LastObserved)
	}
	return outranks(s, open)
}

// outranks reports whether a sighting of another MAC takes the address from its holder.
// The newest sighting wins. Two at the very same instant need a rule that doesn't
// depend on which arrived first, so the lower MAC wins.
func outranks(s sighting, open *Binding) bool {
	if s.at.Equal(open.LastBound) {
		return s.mac.Compare(open.MAC) < 0
	}
	return s.at.After(open.LastBound)
}

// open starts a new binding, with a new generation: nobody vouched for who had the address
// in between, even if it's the same device as before.
func (r *run) open(addr *Address, dev *Device, s sighting) *Binding {
	b := r.newBinding(addr, dev, s.mac, s.at)
	if s.mac.IsZero() {
		r.note(b, s)
	} else {
		r.see(b, s)
	}
	return b
}

// renew gives the address's current binding a new generation.
func (a *Address) renew(b *Binding, at time.Time) {
	a.Generation++
	b.Generation, b.GenerationAt = a.Generation, at
}

func (r *run) newBinding(addr *Address, dev *Device, mac MAC, at time.Time) *Binding {
	b := &Binding{ID: BindingID(r.cfg.NewID()), Addr: addr.Key, MAC: mac, Device: idOf(dev), OpenedAt: at}
	addr.renew(b, at)
	r.chargeOpening(b, dev)
	r.st.addBinding(b)
	r.startsAt(b)
	r.keepLookups(b)
	r.reindex[b.Device] = true
	return b
}

func (r *run) close(b *Binding, at time.Time, reason CloseReason) {
	b.ClosedAt, b.CloseReason, b.Contested = latest(b.OpenedAt, at), reason, false
	if r.cause != nil && reason == CloseTaken {
		r.replaced = b
	}
	r.reindex[b.Device] = true
}

// see adds a sighting that named both the address and its holder's MAC.
//
// A polled device says itself which of its MACs it has at an address of its own. That doesn't count any
// more once somebody else has seen one there: otherwise, it could have any MAC look as if others had.
func (r *run) see(b *Binding, s sighting) {
	bound, own := b.LastBound, s.method == MethodSNMPAddresses
	seen, says := b.lastSeenByOthers(), slices.ContainsFunc(b.Sources, func(x Source) bool { return x.Method == MethodSNMPAddresses })
	if says && !own {
		bound = seen // and what the device said itself doesn't make it any older
	}
	newer := s.at.After(bound) || (s.at.Equal(bound) && s.mac.Compare(b.MAC) < 0)
	switch {
	case s.mac == b.MAC:
	case own && !seen.IsZero():
	case says && !own && seen.IsZero():
		b.MAC, b.Earlier = s.mac, nil
	case newer:
		b.Earlier = slices.DeleteFunc(append(slices.Clone(b.Earlier), b.MAC), func(m MAC) bool { return m == s.mac })
		b.MAC = s.mac
	case !b.has(s.mac):
		b.Earlier = append(b.Earlier, s.mac)
	}
	b.LastBound = latest(b.LastBound, s.at)
	b.Seen = pruneSpans(addSpan(b.Seen, s.at, s.window), r.cfg.Horizon)
	if holder := r.st.holder(b); holder != "" {
		if owner := r.st.owner(s.mac, b.Addr.Space); owner != nil && owner.ID != holder {
			r.noteParted(holder, owner.ID)
		}
	}
	r.note(b, s)
}

// lastSeenByOthers returns when somebody other than a polled device itself last saw a MAC there.
func (b *Binding) lastSeenByOthers() time.Time {
	var last time.Time
	for _, s := range b.Sources {
		if s.Method.showsUse() && s.Method != MethodSNMPAddresses {
			last = latest(last, s.Last)
		}
	}
	return last
}

// note adds what any evidence for a binding adds, with or without a MAC.
func (r *run) note(b *Binding, s sighting) {
	if p := r.placeOf(s); p.known() && !s.at.Before(b.LastObserved) {
		b.Visitors = p.Visitors
	}
	b.LastObserved = latest(b.LastObserved, s.at)
	if s.method.ConfirmsAlive() {
		b.LastConfirmedAlive = latest(b.LastConfirmedAlive, s.at)
	}
	b.Interval = max(b.Interval, s.window)
	b.Sources = addSource(b.Sources, s.method, s.reporter, s.at)
}

// bindLate files a sighting that arrived after newer evidence. It extends one of the same
// holder's bindings if nobody else had the address in between, and otherwise becomes a
// binding that was over before it was known.
//
// Bindings only remember their first and last sighting, so when two MACs were taking turns
// on an address, the boundaries found here depend on the order of arrival. The current
// holder never does.
func (r *run) bindLate(addr *Address, dev *Device, s sighting) {
	var best *Binding
	var gap time.Duration
	// Only what's sure to be loaded with this sighting counts, whatever else happens to be.
	floor := s.at.Add(-2 * max(r.cfg.Window, s.window))
	for _, b := range r.st.at[addr.Key] {
		if !r.st.heldBy(b, sideOf(dev, s.mac)) || b.CloseReason == CloseContested || (!b.Open() && b.ClosedAt.Before(floor)) {
			continue
		}
		g, ok := r.reaches(b, s.at, floor)
		if ok && (best == nil || g < gap || (g == gap && b.OpenedAt.Before(best.OpenedAt))) {
			best, gap = b, g
		}
	}
	if best == nil {
		best = &Binding{
			ID: BindingID(r.cfg.NewID()), Addr: addr.Key, MAC: s.mac, Device: idOf(dev),
			OpenedAt: s.at, ClosedAt: s.at, CloseReason: CloseLate,
		}
		r.st.addBinding(best)
		if r.cause != nil {
			r.charge(*r.cause, 1)
		}
		r.reindex[best.Device] = true
	}
	later := s.at.After(best.LastBound)
	best.OpenedAt = earliest(best.OpenedAt, s.at)
	r.see(best, s)
	if later && handedOver(best) {
		best.ClosedAt = r.end(best)
	}
	r.startsAt(best)
}

// reaches reports whether a binding can be extended to cover the given time, and by how
// much. Another holder in between rules it out, if it was there since floor.
func (r *run) reaches(b *Binding, at, floor time.Time) (time.Duration, bool) {
	var from, to time.Time
	switch {
	case at.Before(b.OpenedAt):
		from, to = at, b.OpenedAt
	case !at.After(b.LastBound):
		return 0, true
	case b.Open():
		return at.Sub(b.LastBound), true
	case b.CloseReason.absent(), b.CloseReason == CloseContestOver:
		return at.Sub(b.LastBound), !at.After(b.ClosedAt) // it ended for good
	default:
		from, to = b.LastBound, at
	}
	since := latest(from, floor)
	for _, o := range r.st.at[b.Addr] {
		if o == b || o.CloseReason == CloseContested || r.st.sameHolder(o, b) {
			continue
		}
		if within(o.OpenedAt, since, to) || within(o.LastBound, since, to) {
			return 0, false
		}
	}
	return to.Sub(from), true
}

func within(t, from, to time.Time) bool { return !t.Before(from) && !t.After(to) }

// handedOver reports whether a binding ended because of another one, rather than by a
// decision of its own.
func handedOver(b *Binding) bool {
	return b.CloseReason == CloseTaken || b.CloseReason == CloseLate
}

// end works out when a binding that another one ended did end, from its last sighting: when
// the next one started, or if it lies inside another MAC's binding, right then.
func (r *run) end(b *Binding) time.Time {
	last := b.LastHeld()
	var next time.Time
	for _, o := range r.st.at[b.Addr] {
		switch {
		case o == b, o.CloseReason == CloseContested:
		case !o.OpenedAt.Before(last):
			next = earliest(next, o.OpenedAt)
		case !r.st.sameHolder(o, b) && o.LastBound.After(last):
			return last
		}
	}
	if next.IsZero() {
		return last
	}
	return next
}

// startsAt brings forward the end of whichever binding came before this one, now that this
// one is known to start when it does.
func (r *run) startsAt(b *Binding) {
	for _, o := range r.st.at[b.Addr] {
		if o != b && handedOver(o) && o.ClosedAt.After(b.OpenedAt) && !o.LastHeld().After(b.OpenedAt) {
			o.ClosedAt = latest(o.OpenedAt, b.OpenedAt)
		}
	}
}
