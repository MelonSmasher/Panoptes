package identity

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
)

// This is how a merge is undone: what it changed is read back from a record, and not worked out from who has which
// MAC now. While the two are one, it makes no difference which of them uses an address. So a binding of one can go
// on with the other's MAC, and afterwards nothing in it says whose it was. See the decision record about the same
// device.

// Record is what a merge keeps for undoing it.
type Record struct {
	// Held are the bindings of both devices, and of all that had been merged into them, that evidence can still
	// change: all that haven't been archived.
	Held []Binding
	// Goes are the device that was merged away, and those that had been merged into it by then.
	Goes []DeviceID
	// Days are those on which the device that stays had been seen, as far back as evidence can still arrive. What comes
	// later is written down for both.
	Days []time.Time
}

// UndoLoader reads what only undoing a merge needs.
type UndoLoader interface {
	Loader
	// Bindings returns the bindings with these IDs, the open ones at the same addresses, and all of a device's that
	// there have been since a time, wherever they are by now. One that isn't in the record is newer than the merge,
	// even if it's about the time before: that evidence arrived late. archived are those that evidence can't change
	// any more.
	Bindings(ctx context.Context, org OrgID, ids []BindingID, device DeviceID, since time.Time) (current, archived []Binding, err error)
}

// LoadUnmerge reads what Unmerge needs to take a device out of another one with a record: all of the addresses that it
// can change, and then the devices, in the order in which evidence locks them too. since is when they were merged, or
// a bit before that.
func (e *Engine) LoadUnmerge(ctx context.Context, l UndoLoader, org OrgID, from, old DeviceID, rec *Record, since time.Time) (*State, error) {
	if rec == nil {
		return e.LoadDevices(ctx, l, org, from, old)
	}
	st := newState(org)
	var ids []BindingID
	addrs := map[AddrKey]bool{}
	for _, b := range rec.Held {
		ids = append(ids, b.ID)
		addrs[b.Addr] = true
	}
	read := func() (current, archived []Binding, err error) {
		if current, archived, err = l.Bindings(ctx, org, ids, from, since); err != nil {
			return nil, nil, fmt.Errorf("identity: load the bindings of a merge: %w", err)
		}
		for _, b := range slices.Concat(current, archived) {
			if st.addrs[b.Addr] == nil {
				addrs[b.Addr] = true
			}
		}
		return current, archived, nil
	}
	if _, _, err := read(); err != nil {
		return nil, err
	}
	if err := e.loadDevices(ctx, l, st, addrs, from, old); err != nil {
		return nil, err
	}
	// Recheck archived and closed bindings too. A new one requires a
	// fresh transaction, never a wait for an address after a device.
	clear(addrs)
	current, archived, err := read()
	if err != nil {
		return nil, err
	}
	if len(addrs) > 0 {
		return nil, ErrBindingsChanged
	}
	st.putBindings(current, false)
	st.putBindings(archived, false)
	for _, b := range archived {
		st.archived[b.ID] = true
	}
	return st, st.check()
}

// recorded returns a binding as it was at the merge that's being undone.
func (r *run) recorded(b *Binding) *Binding {
	if r.was.Record == nil {
		return nil
	}
	if i := slices.IndexFunc(r.was.Record.Held, func(h Binding) bool { return h.ID == b.ID }); i >= 0 {
		return &r.was.Record.Held[i]
	}
	return nil
}

// home returns whose a recorded binding was: the owner of its MAC, or without one, whoever had it. It's nil if the MAC
// has gone to somebody else since.
func (r *run) home(h *Binding, d, n *Device) *Device {
	if !h.MAC.IsZero() {
		if o := r.st.owner(h.MAC, h.Addr.Space); o == d || o == n {
			return o
		}
		return nil
	}
	if slices.Contains(r.was.Record.Goes, h.Device) {
		return n
	}
	return d
}

// putBack gives each device the addresses back that it had before the merge, once everything has gone to whom its MAC
// belongs. What each of them had while they were one goes by the MAC that was seen last. When exactly the other one
// took an address over, nobody knows, so it's cut at the merge: see Changes.Shared.
func (r *run) putBack(d, n *Device) {
	st := r.st
	for _, h := range r.was.Record.Held {
		b := st.bindings[h.ID]
		if b == nil || b.Device == h.Device && b.MAC == h.MAC {
			continue // it isn't kept any more, or nothing has happened to it
		}
		home := r.home(&h, d, n)
		if home == nil {
			continue
		}
		now := home
		if !b.MAC.IsZero() {
			now = st.owner(b.MAC, b.Addr.Space)
		}
		switch now {
		case home:
			if b.Device != home.ID && b.Device != h.Device {
				st.rebind(b, home.ID)
			}
		case d, n:
			r.cut(b, &h, home, now)
		}
	}
}

// whole returns which of two devices that were one has a binding, also if it still has the ID of a part of that one. It's
// nil if neither has.
func (r *run) whole(b *Binding, d, n *Device) *Device {
	switch {
	case b.Device == d.ID:
		return d
	case b.Device == n.ID:
		return n
	case r.recorded(b) == nil || b.Device == "":
		return nil
	case slices.Contains(r.was.Record.Goes, b.Device):
		return n
	}
	if o := r.st.devices[b.Device]; o != nil && o.Status != StatusMerged {
		return nil // somebody else has it by now
	}
	return d
}

// tellApart takes the other one's MACs out of the bindings of two devices that were one, and notes at which addresses
// that was: there, nobody can say any more which of them it was at what time.
func (r *run) tellApart(d, n *Device) {
	p := &r.out.Partings[len(r.out.Partings)-1]
	for _, b := range r.st.bindings {
		x := r.whole(b, d, n)
		if x == nil {
			continue
		}
		own := slices.DeleteFunc(slices.Clone(b.Earlier), func(m MAC) bool {
			o := r.st.owner(m, b.Addr.Space)
			return o != x && (o == d || o == n)
		})
		if len(own) == len(b.Earlier) {
			continue
		}
		b.Earlier = own
		if from, to := latest(b.OpenedAt, r.merged), latest(b.OpenedAt, b.LastObserved); !to.Before(from) {
			p.Shared = append(p.Shared, SharedTime{b.Addr, from, to})
		}
	}
	slices.SortFunc(p.Shared, func(a, b SharedTime) int {
		return cmp.Or(a.Addr.Compare(b.Addr), a.From.Compare(b.From), a.To.Compare(b.To))
	})
	p.Shared = slices.CompactFunc(p.Shared, func(a, b SharedTime) bool { return a.Addr == b.Addr && a.From.Equal(b.From) && a.To.Equal(b.To) })
}

// cut divides a binding that has gone on with the other device's MAC since the merge. What was before is as recorded,
// and keeps the ID, because an older merge can have it in its record too. What came later is a new binding.
//
// If the other one's MAC is only there because of evidence from before the merge that arrived late, there's nothing to
// divide.
func (r *run) cut(b, h *Binding, home, other *Device) {
	st, at := r.st, r.merged
	spans := b.LastHeld().After(at) && (b.Open() || b.ClosedAt.After(at))
	var later *Binding
	if spans {
		later = b.clone()
		later.ID, later.Device, later.OpenedAt = BindingID(r.cfg.NewID()), other.ID, at
		p := &r.out.Partings[len(r.out.Partings)-1]
		p.Shared = append(p.Shared, SharedTime{b.Addr, at, latest(at, b.LastObserved)})
		later.Earlier = slices.DeleteFunc(later.Earlier, func(m MAC) bool { return st.owner(m, b.Addr.Space) == home })
		later.Sources = slices.DeleteFunc(later.Sources, func(s Source) bool { return s.Last.Before(at) })
		for i, s := range later.Sources {
			later.Sources[i].First = latest(s.First, at)
		}
		later.Seen = slices.DeleteFunc(later.Seen, func(s Span) bool { return s.Last.Before(at) })
		for i, s := range later.Seen {
			later.Seen[i].First, later.Seen[i].From = latest(s.First, at), latest(s.From, at)
		}
		later.Lookups = slices.DeleteFunc(later.Lookups, func(l Lookup) bool { return l.At.Before(at) })
		if later.LastConfirmedAlive.Before(at) {
			later.LastConfirmedAlive = time.Time{}
		}
	}
	closed, reason := b.ClosedAt, b.CloseReason
	st.rebind(b, h.Device)
	late := slices.DeleteFunc(b.Lookups, func(l Lookup) bool { return !l.At.Before(at) })
	*b = *h.clone()
	b.Lookups = mergeLookups(b.Lookups, late) // a name can be from before the merge, and have arrived after it
	switch {
	case !b.Open():
	case spans:
		b.ClosedAt, b.CloseReason, b.Contested = at, CloseTaken, false
	case !closed.IsZero():
		b.ClosedAt, b.CloseReason, b.Contested = latest(closed, b.LastHeld()), reason, false
	}
	r.reindex[home.ID], r.reindex[other.ID] = true, true
	if later == nil {
		if b.Open() { // moving it to the other one had renewed it
			st.addrs[b.Addr].renew(b, r.now)
			r.wantEnrichment(home.ID, b.Addr, EnrichNewDevice)
		}
		return
	}
	st.addBinding(later)
	if st.archived[b.ID] {
		st.archived[later.ID] = true
		return
	}
	// What was found there goes by the generation, so the two halves need one each. If somebody else has the address by
	// now, nothing is left of what was found. And at a contested one that it never had, nothing was.
	inUse := func(o *Binding) bool { return o != later && o.Addr == later.Addr && o.Open() }
	switch {
	case later.Open():
		st.addrs[later.Addr].renew(later, r.now)
		r.wantEnrichment(other.ID, later.Addr, EnrichNewDevice)
	case later.Generation == 0, slices.ContainsFunc(slices.Collect(maps.Values(st.bindings)), inUse):
		later.Generation = 0
	default:
		st.addrs[later.Addr].renew(later, r.now)
	}
}

// takeDays says on which days each of the two was seen, as far as their bindings and their MACs tell: on all that
// evidence since the merge can be about. Those were written down as one device's.
func (r *run) takeDays(d, n *Device) {
	seen := func(x *Device, day time.Time) bool {
		next := day.Add(24 * time.Hour)
		on := func(from, to time.Time) bool { return !from.IsZero() && from.Before(next) && !to.Before(day) }
		if on(x.FirstSeen, x.FirstSeen) || on(x.LastSeen, x.LastSeen) {
			return true
		}
		for _, b := range r.st.bindings {
			if b.Device == x.ID && b.CloseReason != CloseMerged && on(b.OpenedAt, latest(b.OpenedAt, b.LastObserved)) {
				return true
			}
		}
		return slices.ContainsFunc(x.MACs, func(m DeviceMAC) bool {
			return slices.ContainsFunc(m.Presence, func(p Presence) bool {
				return slices.ContainsFunc(p.Spans, func(s Span) bool { return on(s.First, s.Last) })
			})
		})
	}
	p := &r.out.Partings[len(r.out.Partings)-1]
	for day := dayOf(r.merged.Add(-r.cfg.Horizon)); !day.After(r.now); day = day.Add(24 * time.Hour) {
		if seen(n, day) {
			p.Took = append(p.Took, day)
		}
		switch {
		case slices.ContainsFunc(r.was.Record.Days, day.Equal):
		case seen(d, day):
			p.Kept = append(p.Kept, day)
		case d.Kind != KindInfrastructure: // a poll says that one was there, and leaves no other trace
			p.Left = append(p.Left, day)
		}
	}
}
