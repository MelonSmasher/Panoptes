package identity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Merge and split are explicit operations, by a user or a rule. The caller logs who asked.
var (
	ErrSameDevice     = errors.New("identity: a device can't be merged with itself")
	ErrMerged         = errors.New("identity: the device has been merged into another")
	ErrInfrastructure = errors.New("identity: an infrastructure device can't be merged away")
	// ErrProvisionalTarget means the device to keep is provisional. It has no MAC, so it
	// wouldn't recognise the other one's evidence. Merge them the other way round.
	ErrProvisionalTarget = errors.New("identity: can't merge into a provisional device")
	// ErrDecided means that a user has merged or split the device, so only a user can change that.
	ErrDecided  = errors.New("identity: a user has decided what this device is")
	ErrNotOwned = errors.New("identity: the device doesn't own that MAC")
	// ErrOneAddress means that several addresses would make a device without a MAC. It has just one.
	ErrOneAddress = errors.New("identity: only one address can be split off without a MAC")
	ErrNotMerged  = errors.New("identity: the device hasn't been merged into another")
	// ErrNotSeen means that nobody has ever seen the MAC by itself, or not in that address space. A device of
	// its own would be one that nobody has seen, and that nobody could miss.
	ErrNotSeen = errors.New("identity: nobody has seen that MAC there")
	// ErrNothingSeen is the same for what would stay.
	ErrNothingSeen = errors.New("identity: nobody has seen any MAC that would stay")
	// ErrLastMAC means a split would leave the device without a MAC.
	ErrLastMAC = errors.New("identity: can't split off a device's only MAC")
)

// ErrBindingsChanged asks the caller to restart the transaction. A binding or
// MAC owner appeared outside the set planned before the first device lock.
var ErrBindingsChanged = errors.New("identity: the devices' addresses changed while locking them")

// A loader with row locks discovers aliases and other owners of the same
// MACs before it takes any device lock. An in-memory loader needs no locks.
type bindingPlanner interface {
	PlanDeviceBindings(ctx context.Context, ids []DeviceID) ([]Binding, error)
}

// LoadDevices reads what Merge and Split need.
func (e *Engine) LoadDevices(ctx context.Context, l Loader, org OrgID, ids ...DeviceID) (*State, error) {
	st := newState(org)
	if err := e.loadDevices(ctx, l, st, nil, ids...); err != nil {
		return nil, err
	}
	return st, st.check()
}

func (e *Engine) loadDevices(ctx context.Context, l Loader, st *State, recorded map[AddrKey]bool, ids ...DeviceID) error {
	org := st.org
	plan, locks := l.(bindingPlanner)
	preview := l.CurrentBindings
	if locks {
		preview = plan.PlanDeviceBindings
	}
	// An undo may already have found addresses in the merge record. Take
	// the sorted union once, before any of the devices, as a batch would.
	addresses := func(rows []Binding, addrs map[AddrKey]bool, afterDevices bool) error {
		if addrs == nil {
			addrs = map[AddrKey]bool{}
		}
		for _, b := range rows {
			if st.addrs[b.Addr] == nil {
				addrs[b.Addr] = true
			}
		}
		if len(addrs) == 0 {
			return nil
		}
		if afterDevices && locks {
			return ErrBindingsChanged
		}
		return st.fetchAddresses(ctx, l, Keys{Org: org, Addrs: slices.SortedFunc(maps.Keys(addrs), AddrKey.Compare)})
	}
	rows, err := preview(ctx, slices.Sorted(slices.Values(ids)))
	if err != nil {
		return fmt.Errorf("identity: load the devices' bindings: %w", err)
	}
	if err := addresses(rows, recorded, false); err != nil {
		return err
	}

	want := map[DeviceID]bool{}
	for _, id := range ids {
		want[id] = true
	}
	if err := st.fetchDevices(ctx, l, nil, want); err != nil {
		return err
	}
	// Whoever owns the same MACs in some address space, after an earlier split.
	macs := map[MAC]bool{}
	for _, d := range st.devices {
		for _, m := range d.MACs {
			macs[m.MAC] = true
		}
	}
	if err := st.fetchDevices(ctx, l, slices.SortedFunc(maps.Keys(macs), MAC.Compare), want); err != nil {
		return err
	}
	// They could have changed until the devices were locked.
	if rows, err = l.CurrentBindings(ctx, slices.Sorted(maps.Keys(st.devices))); err != nil {
		return fmt.Errorf("identity: load the devices' bindings: %w", err)
	}
	st.putBindings(rows, false)
	if err := addresses(rows, nil, true); err != nil {
		return err
	}
	return nil
}

func (e *Engine) operate(st *State, at time.Time) (*run, error) {
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	r := e.start(st, at)
	r.byUser = true
	return r, nil
}

// Merge folds one device into another. from's ID becomes an alias, so that everything that
// refers to it still finds the device. Generations don't change: the addresses are held by
// the same MACs as before.
func (e *Engine) Merge(st *State, from, into DeviceID, at time.Time) (*Changes, error) {
	return e.join(st, from, into, false, at)
}

// MergePolled is Merge for two records of one polled device: somebody has added it again after it went out of service.
// Only one of the two may be polled, and the caller has made sure of that. Two that are in use are never one.
func (e *Engine) MergePolled(st *State, from, into DeviceID, at time.Time) (*Changes, error) {
	return e.join(st, from, into, true, at)
}

func (e *Engine) join(st *State, from, into DeviceID, polled bool, at time.Time) (*Changes, error) {
	r, err := e.operate(st, at)
	if err != nil {
		return nil, err
	}
	f, t := st.devices[from], st.devices[into]
	switch {
	case f == nil:
		return nil, notLoaded("device", from)
	case t == nil:
		return nil, notLoaded("device", into)
	case f == t:
		return nil, ErrSameDevice
	case f.Status == StatusMerged || t.Status == StatusMerged:
		return nil, ErrMerged
	case polled && (f.Kind != KindInfrastructure || t.Kind != KindInfrastructure):
		return nil, ErrNotInfrastructure
	case f.Kind == KindInfrastructure && !polled:
		return nil, ErrInfrastructure
	case t.Kind == KindProvisional:
		return nil, ErrProvisionalTarget
	}
	if !polled { // whose a MAC of a polled device is, the next poll finds out
		f.decided()
	}
	if t.Kind == KindMAC {
		t.decided() // what's polled has the others from there
	}
	r.merge(f, t)
	r.joined = t.ID
	r.collect()
	return &r.out, nil
}

// Join makes a device a part of a polled one that it has turned out to be: one that was known by a MAC of the polled one's
// hardware, or by nothing but an address where that answers. Nobody has said so, so nothing is marked as decided. Whoever
// calls this has compared what the two say of themselves, and keeps a record as for Merge: a user can take it back with
// Unmerge. That marks the MACs of what comes out. One without any can't be marked, so the caller has to remember it.
func (e *Engine) Join(st *State, from, into DeviceID, at time.Time) (*Changes, error) {
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	f, t := st.devices[from], st.devices[into]
	switch {
	case f == nil:
		return nil, notLoaded("device", from)
	case t == nil:
		return nil, notLoaded("device", into)
	case f == t:
		return nil, ErrSameDevice
	case f.Status == StatusMerged || t.Status == StatusMerged:
		return nil, ErrMerged
	case t.Kind != KindInfrastructure:
		return nil, ErrNotInfrastructure
	case f.Kind == KindInfrastructure:
		return nil, ErrInfrastructure
	case f.byHand():
		return nil, ErrDecided
	}
	r := e.start(st, at)
	r.merge(f, t)
	r.joined = t.ID
	r.collect()
	return &r.out, nil
}

// Announce tells of a device that came quietly, because it was taken for something that people know. st comes from LoadDevices.
func (e *Engine) Announce(st *State, id DeviceID, at AddrKey, now time.Time) (*Changes, error) {
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	r := e.start(st, now)
	d := st.devices[id]
	switch {
	case d == nil:
		return nil, notLoaded("device", id)
	case d.Status == StatusMerged:
		return nil, ErrMerged
	}
	r.emit(Event{Type: EventNew, At: r.now, Space: at.Space, IP: at.IP}, d)
	r.collect()
	return &r.out, nil
}

// Leave takes an address from a polled device that has it without a MAC, because something else answers there now. Whoever that is becomes a
// device of its own with its next answer. st comes from LoadDevices.
func (e *Engine) Leave(st *State, id DeviceID, at AddrKey, now time.Time) (*Changes, error) {
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	r := e.start(st, now)
	d := st.devices[id]
	switch {
	case d == nil:
		return nil, notLoaded("device", id)
	case d.Kind != KindInfrastructure:
		return nil, ErrNotInfrastructure
	}
	for _, b := range slices.Clone(st.holds[id]) {
		if b.Open() && b.MAC.IsZero() && b.Addr == at {
			r.close(b, r.now, CloseRetired)
		}
	}
	r.collect()
	return &r.out, nil
}

// merge makes f a part of t.
func (r *run) merge(f, t *Device) {
	for _, a := range r.st.addrs {
		if a.Provisional == f.ID {
			a.Provisional = ""
		}
	}
	for _, b := range slices.Clone(r.st.holds[f.ID]) {
		r.st.rebind(b, t.ID)
	}
	t.MACs, f.MACs = append(t.MACs, f.MACs...), nil
	r.st.gather(t)
	r.st.addDevice(t)
	t.FirstSeen, t.LastSeen = earliest(t.FirstSeen, f.FirstSeen), latest(t.LastSeen, f.LastSeen)
	t.LastConfirmedAlive = latest(t.LastConfirmedAlive, f.LastConfirmedAlive)
	locate(&t.Site, &t.SiteAt, f.Site, f.SiteAt)
	mergeVisits(t, f)
	mergeNames(t, f.Names)
	for _, c := range f.Conflicts {
		t.clash(c.MAC, c.Spaces...)
	}
	f.Conflicts = nil
	if t.Kind == KindMAC {
		t.Randomized = r.randomized(t)
	}
	is := t.standing().with(f.standing())
	t.Status, t.StatusAt = is.Status, is.Since
	r.fold(f, t, r.now)
}

func (d *Device) standing() Standing { return Standing{d.Status, d.StatusAt} }

// with is how one device stands that was two with these: it's there if either was.
func (s Standing) with(o Standing) Standing {
	since := latest(s.Since, o.Since)
	if liveliness(o.Status) > liveliness(s.Status) {
		s = o
	}
	if s.Status != StatusActive {
		s.Since = since // what either was seen doing before that has been weighed already, see touch
	}
	return s
}

// gather puts a MAC back together that a device has everywhere and, from another one that was split off, in some
// address space as well. So it's there once, with all that's known of it. If it's in two of them at the same time,
// that's a conflict again.
func (st *State) gather(d *Device) {
	everywhere := map[MAC]int{}
	for i, m := range d.MACs {
		if m.Space == "" {
			everywhere[m.MAC] = i
		}
	}
	twice := func(m DeviceMAC) bool { _, there := everywhere[m.MAC]; return there && m.Space != "" }
	for _, m := range d.MACs {
		if !twice(m) {
			continue
		}
		all := &d.MACs[everywhere[m.MAC]]
		for _, p := range m.Presence { // it has none for the same address space: a split takes that away
			for _, o := range all.Presence {
				if d.Kind != KindInfrastructure && overlap(p.Spans, o.Spans) {
					d.clash(m.MAC, p.Space, o.Space)
				}
			}
			all.Presence = append(all.Presence, p)
		}
		all.ByHand = all.ByHand || m.ByHand
		delete(st.macs, macKey{m.MAC, m.Space})
	}
	d.MACs = slices.DeleteFunc(d.MACs, twice)
}

func liveliness(s DeviceStatus) int {
	return slices.Index([]DeviceStatus{StatusRetired, StatusStale, StatusActive}, s)
}

// SplitOff is what leaves a device.
type SplitOff struct {
	MACs []OwnedMAC
	// Addrs are addresses that the device holds without a MAC.
	Addrs []AddrKey
}

// has reports whether an address without a MAC is among them, for a device that was first seen at some time.
func (o SplitOff) has(b *Binding, firstSeen time.Time) bool {
	return b.MAC.IsZero() && slices.Contains(o.Addrs, b.Addr) && !b.overBy(firstSeen)
}

// Left returns what of it is still there, for a device that has these MACs. One that was in an address space only can
// be a part of one that the device has everywhere by now. The addresses can't tell: see Unmerge.
func (o SplitOff) Left(now []OwnedMAC) SplitOff {
	o.MACs = slices.DeleteFunc(slices.Clone(o.MACs), func(m OwnedMAC) bool {
		return !slices.Contains(now, m) && !slices.Contains(now, OwnedMAC{MAC: m.MAC})
	})
	return o
}

// Past is when and where a device had been seen before another one was merged into it. Its MACs and the
// addresses that it has now don't tell all of that.
type Past struct {
	FirstSeen, LastSeen, LastConfirmedAlive time.Time
	Site                                    SiteID
	SiteAt                                  time.Time
	// Names are what it called itself at an address without a MAC. Nothing says at which one that was.
	Names []Name
	// MACs are the ones that it had in one address space only. If the other one had them everywhere, nothing else
	// tells that.
	MACs []OwnedMAC
	// Standing is whether it was still there, and Other the same for the one that was merged into it. Both are
	// empty for a merge from before this was kept.
	Standing, Other Standing
	// A visitor can have been hidden after just a day. Undo shares the combined
	// device's visits, so that shorter deadline may no longer apply.
	WasVisitor, OtherVisitor *bool
	// Record is what the addresses of both were. It's nil for a merge from before that was kept, and stored by itself.
	Record *Record `json:"-"`
}

// Standing is a device's status, and since when it has had it.
type Standing struct {
	Status DeviceStatus
	Since  time.Time
}

// Past returns what the device's is before another one is merged into it, for Unmerge.
func (d *Device) Past(other *Device) Past {
	p := Past{FirstSeen: d.FirstSeen, LastSeen: d.LastSeen, LastConfirmedAlive: d.LastConfirmedAlive, Site: d.Site, SiteAt: d.SiteAt,
		Standing: d.standing(), Other: other.standing(), WasVisitor: new(d.Visitor()), OtherVisitor: new(other.Visitor())}
	for _, n := range d.Names {
		if n.fromAddress() {
			p.Names = append(p.Names, n)
		}
	}
	for _, m := range d.MACs {
		if m.Space != "" {
			p.MACs = append(p.MACs, OwnedMAC{m.MAC, m.Space})
		}
	}
	return p
}

// keeps returns what of a MAC stays with the device when the other one takes it back everywhere.
func (p Past) keeps(m OwnedMAC, off SplitOff) (out []OwnedMAC) {
	for _, o := range p.MACs {
		if o.MAC == m.MAC && m.Space == "" && !slices.Contains(off.MACs, o) {
			out = append(out, o)
		}
	}
	return out
}

// with returns the device as far as its MACs and its past tell.
func (p Past) with(macs []DeviceMAC) Device {
	d := Device{MACs: macs, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, LastConfirmedAlive: p.LastConfirmedAlive, Site: p.Site, SiteAt: p.SiteAt}
	d.adopt()
	return d
}

// OwnedMAC is a MAC that a device owns: everywhere, or in one address space only.
type OwnedMAC struct {
	MAC   MAC
	Space SpaceID
}

// Split makes a new device of a part of one, and returns its ID. It undoes what a rule merged, or separates
// two machines that share a cloned MAC: with a space, the new device owns the MAC in that address space
// only. Without any MAC, it's an address that leaves, and the new device is provisional.
//
// The addresses that go with it get a new generation, because results in flight were meant
// for the device as it was.
func (e *Engine) Split(st *State, id DeviceID, off SplitOff, at time.Time) (DeviceID, *Changes, error) {
	r, d, err := e.parting(st, id, off, nil, false, at)
	if err != nil {
		return "", nil, err
	}
	kind := KindMAC
	if len(off.MACs) == 0 {
		kind = KindProvisional
	}
	n := r.offspring(d, kind)
	if err := r.part(d, n, off); err != nil {
		return "", nil, err
	}
	r.parted(d, n, off, false)
	r.apart(d, n, false)
	r.tellApart(d, n)
	r.collect()
	return n.ID, &r.out, nil
}

// Unmerge undoes a merge: old gets back what's in off, under the ID that it had. off is what it brought
// along, as far as the device that it was merged into still has it, and was is that one's past from before the
// merge. st comes from LoadUnmerge. A provisional device whose address has changed hands since has
// nothing left, and is retired.
func (e *Engine) Unmerge(st *State, old DeviceID, off SplitOff, was Past, at time.Time) (*Changes, error) {
	n := st.devices[old]
	switch {
	case n == nil:
		return nil, notLoaded("device", old)
	case n.Status != StatusMerged:
		return nil, ErrNotMerged
	// The same polled device lists the same MACs under both of its records, and only one of those can have them.
	case (n.Kind == KindProvisional) != (len(off.MACs) == 0) && n.Kind != KindInfrastructure:
		return nil, ErrNotOwned
	}
	into := st.device(old)
	twoPolled := n.Kind == KindInfrastructure && into != nil && into.Kind == KindInfrastructure
	r, d, err := e.parting(st, idOf(into), off, &was, twoPolled, at)
	if err != nil {
		return nil, err
	}
	r.was, r.merged, r.since = was, n.StatusAt, n.FirstSeen
	n.Status, n.StatusAt, n.MergedInto = d.Status, d.StatusAt, ""
	if n.Kind == KindProvisional && !slices.ContainsFunc(st.holds[d.ID], func(b *Binding) bool { return b.Open() && off.has(b, r.since) }) {
		n.Status, n.StatusAt = StatusRetired, r.now // it was nothing but its address
	}
	if err := r.part(d, n, off); err != nil {
		return nil, err
	}
	r.parted(d, n, off, true)
	if was.Record != nil {
		r.putBack(d, n)
	}
	if was.Record == nil && len(st.holds[n.ID]) == 0 {
		r.back = n.ID
	}
	r.apart(d, n, true)
	if was.Record != nil {
		r.takeDays(d, n)
	}
	r.tellApart(d, n)
	r.stand(d, n)
	r.collect()
	return &r.out, nil
}

// parting starts to take a device apart, if that's possible. was is set if that undoes a merge. Then it needn't have
// everything any more that the other one brought along. twoPolled is set if both are records of polled devices. Then one of
// them can be left without a MAC.
func (e *Engine) parting(st *State, id DeviceID, off SplitOff, was *Past, twoPolled bool, at time.Time) (*run, *Device, error) {
	r, err := e.operate(st, at)
	if err != nil {
		return nil, nil, err
	}
	d := st.devices[id]
	switch {
	case d == nil:
		return nil, nil, notLoaded("device", id)
	case d.Status == StatusMerged:
		return nil, nil, ErrMerged
	}
	left := len(d.MACs)
	for i, m := range off.MACs {
		row := slices.IndexFunc(d.MACs, func(o DeviceMAC) bool { return o.MAC == m.MAC && o.Space == m.Space })
		everywhere := slices.IndexFunc(d.MACs, func(o DeviceMAC) bool { return o.MAC == m.MAC && o.Space == "" })
		switch {
		case slices.Contains(off.MACs[:i], m):
			return nil, nil, fmt.Errorf("identity: %v is to be split off twice", m.MAC)
		case row >= 0:
			left--
			if was != nil {
				left += len(was.keeps(m, off))
			}
		case everywhere < 0 || st.owner(m.MAC, m.Space) != d || slices.Contains(off.MACs, OwnedMAC{MAC: m.MAC}):
			return nil, nil, ErrNotOwned
		}
		// What comes back from a merge was a device before that, whatever is known of its MACs.
		if was == nil && !d.MACs[max(row, everywhere)].seenIn(m.Space) {
			return nil, nil, ErrNotSeen
		}
	}
	for _, k := range off.Addrs {
		if len(off.MACs) == 0 && len(off.Addrs) > 1 {
			return nil, nil, ErrOneAddress
		}
		if was == nil && !slices.ContainsFunc(st.holds[id], func(b *Binding) bool { return b.Open() && b.MAC.IsZero() && b.Addr == k }) {
			return nil, nil, ErrNotOwned
		}
	}
	switch {
	case len(off.MACs)+len(off.Addrs) == 0 && was == nil:
		return nil, nil, ErrNotOwned
	case left == 0 && !twoPolled && (was == nil || d.Kind != KindInfrastructure): // what's polled is known by that, and may have had none before
		return nil, nil, ErrLastMAC
	case was == nil && len(off.MACs) > 0 && d.Kind != KindInfrastructure && !d.seenWithout(off):
		return nil, nil, ErrNothingSeen
	}
	return r, d, nil
}

// seenWithout reports whether somebody has seen one of the device's MACs, apart from where it's split off.
func (d *Device) seenWithout(off SplitOff) bool {
	return slices.ContainsFunc(d.MACs, func(m DeviceMAC) bool {
		return !slices.Contains(off.MACs, OwnedMAC{m.MAC, m.Space}) && slices.ContainsFunc(m.Presence, func(p Presence) bool {
			return len(p.Sources) > 0 && !slices.Contains(off.MACs, OwnedMAC{m.MAC, p.Space})
		})
	})
}

// seenIn reports whether anybody has seen the MAC in an address space, or if that's empty, in any. The absence
// rules go by the same: they need somebody whose silence says something.
func (m *DeviceMAC) seenIn(space SpaceID) bool {
	return slices.ContainsFunc(m.Presence, func(p Presence) bool { return len(p.Sources) > 0 && (space == "" || p.Space == space) })
}

// offspring returns a new device that's made of a part of another. For now, it's there if that one is.
func (r *run) offspring(d *Device, kind DeviceKind) *Device {
	return &Device{ID: DeviceID(r.cfg.NewID()), Org: d.Org, Kind: kind, Status: d.Status, StatusAt: d.StatusAt}
}

// splitOff makes a device of one of a device's MACs, with what's known by it.
func (r *run) splitOff(d *Device, mac MAC, space SpaceID) (*Device, error) {
	n := r.offspring(d, KindMAC)
	return n, r.part(d, n, SplitOff{MACs: []OwnedMAC{{mac, space}}})
}

// part moves some of a device's MACs and addresses to another one, with what's known by them. If it has no
// MAC of its own for a space, it's what's known in that space of the one that it has everywhere.
func (r *run) part(d, n *Device, off SplitOff) error {
	st := r.st
	n.Conflicts = nil
	shareVisits(d, n)
	for _, m := range off.MACs {
		find := func(space SpaceID) int {
			return slices.IndexFunc(d.MACs, func(o DeviceMAC) bool { return o.MAC == m.MAC && o.Space == space })
		}
		if i := find(m.Space); i >= 0 {
			n.MACs = append(n.MACs, d.MACs[i])
			d.MACs = slices.Delete(d.MACs, i, i+1)
			for _, o := range r.was.keeps(m, off) {
				if find(o.Space) < 0 {
					d.MACs = append(d.MACs, splitSpace(&n.MACs[len(n.MACs)-1], o.Space))
				}
			}
		} else {
			n.MACs = append(n.MACs, splitSpace(&d.MACs[find("")], m.Space))
		}
		n.Conflicts = append(n.Conflicts, d.dropConflict(m.MAC, m.Space)...)
		for _, o := range r.was.keeps(m, off) {
			n.dropConflict(o.MAC, o.Space)
		}
	}
	if n.Kind == KindMAC {
		n.Randomized = r.randomized(n)
	}
	st.addDevice(n)
	st.addDevice(d)
	site, siteAt := n.Site, n.SiteAt
	n.adopt()
	if len(n.Conflicts) > 0 && site != "" { // as for one that nobody took apart, see touch
		n.Site, n.SiteAt = site, siteAt
	}
	moves := func(mac MAC, space SpaceID) bool {
		return slices.ContainsFunc(off.MACs, func(m OwnedMAC) bool { return m.MAC == mac }) && st.owner(mac, space) == n
	}
	for _, b := range slices.Clone(st.holds[d.ID]) {
		goes := !b.MAC.IsZero() && moves(b.MAC, b.Addr.Space) || b.MAC.IsZero() && off.has(b, r.since)
		if h := r.recorded(b); h != nil && b.MAC.IsZero() {
			goes = r.home(h, d, n) == n
		}
		if !goes {
			continue
		}
		st.rebind(b, n.ID)
		if b.MAC.IsZero() {
			n.FirstSeen, n.LastSeen = earliest(n.FirstSeen, b.OpenedAt), latest(n.LastSeen, b.LastObserved)
			n.LastConfirmedAlive = latest(n.LastConfirmedAlive, b.LastConfirmedAlive)
		}
		if b.Open() {
			addr := st.addrs[b.Addr]
			if addr == nil {
				return notLoaded("address", b.Addr)
			}
			if n.Kind == KindProvisional {
				addr.Provisional = n.ID
			}
			addr.renew(b, r.now)
			r.wantEnrichment(n.ID, b.Addr, EnrichNewDevice)
		}
	}
	// What was heard from an address without a MAC goes with the last of those, or with the one that had said it
	// before a merge that's undone.
	all := len(off.Addrs) > 0 && !slices.ContainsFunc(st.holds[d.ID], func(b *Binding) bool { return b.Open() && b.MAC.IsZero() })
	d.Names = slices.DeleteFunc(d.Names, func(x Name) bool {
		same := func(o Name) bool { return o.fromAddress() && o.Source == x.Source && o.Name == x.Name }
		goes := moves(x.MAC, x.Space) || x.fromAddress() && !slices.ContainsFunc(r.was.Names, same) && (all || slices.ContainsFunc(n.Names, same))
		switch i := nameIndex(n, x); {
		case !goes:
		case i >= 0 && !x.MAC.IsZero():
			n.Names[i] = x // what it was called before the merge, and what has been heard since
		default:
			setName(n, x)
		}
		return goes
	})
	for _, x := range r.was.Names {
		if nameIndex(d, x) < 0 { // the other one's was newer
			d.Names = append(d.Names, x)
		}
	}
	if n.FirstSeen.IsZero() {
		// Only the polled device that it comes from has ever listed it, and perhaps it has said its name.
		for _, x := range n.Names {
			if !x.MAC.IsZero() {
				n.FirstSeen, n.LastSeen = earliest(n.FirstSeen, x.First), latest(n.LastSeen, x.Last)
			}
		}
		if n.FirstSeen.IsZero() {
			n.FirstSeen, n.LastSeen = d.LastSeen, d.LastSeen
		}
	}
	// Where the device is follows from the MACs that it still has, and from its past. Only a poll can know better, or an
	// answer from an address without a MAC.
	better := d.Kind == KindInfrastructure || slices.ContainsFunc(st.holds[d.ID], func(b *Binding) bool { return b.MAC.IsZero() && !d.SiteAt.After(b.LastObserved) })
	if !better || d.SiteAt.Equal(n.SiteAt) {
		own := r.was.with(d.MACs)
		if len(d.Conflicts) > 0 { // they're in several places at once, so it's only as good as before
			own.Site, own.SiteAt = r.was.Site, r.was.SiteAt
		}
		if own.Site != "" || !r.merged.IsZero() { // before a merge, it may have had none
			d.Site, d.SiteAt = own.Site, own.SiteAt
		}
	}
	if d.Kind == KindMAC {
		d.Randomized = r.randomized(d)
	}
	r.reindex[d.ID], r.reindex[n.ID] = true, true
	for _, x := range []*Device{d, n} {
		r.emit(Event{Type: EventUpdated, At: r.now, Reason: UpdateSplit}, x)
	}
	return nil
}

// parted notes that n is one of its own now.
func (r *run) parted(d, n *Device, off SplitOff, undone bool) {
	r.out.Partings = append(r.out.Partings, Parting{From: d.ID, To: n.ID, Addrs: off.Addrs, Since: r.since, Undone: undone, Recorded: r.was.Record != nil, Merged: r.merged})
}

// apart is for a device that a user took apart. No rule puts the two together again. And if one had
// something from the other, it gets its own back, as far as it's known.
func (r *run) apart(d, n *Device, undone bool) {
	twoPolled := undone && d.Kind == KindInfrastructure && n.Kind == KindInfrastructure
	if !twoPolled { // no rule puts those together
		n.decided()
	}
	if d.Kind != KindMAC && !twoPolled {
		return // what's polled has its MACs from there, and its times too
	}
	if d.Kind == KindMAC {
		d.decided()
	}
	own := r.was.with(d.MACs)
	for _, b := range r.st.holds[d.ID] {
		if !undone {
			if !b.MAC.IsZero() {
				continue // it's from when they were one, and their MACs say better what was whose
			}
			own.FirstSeen = earliest(own.FirstSeen, b.OpenedAt)
		}
		// An address can be from when the two were one before. What it says about that time, the past says better.
		for _, x := range []struct {
			own *time.Time
			at  time.Time
		}{{&own.LastSeen, b.LastObserved}, {&own.LastConfirmedAlive, b.LastConfirmedAlive}} {
			if x.at.After(r.merged) {
				*x.own = latest(*x.own, x.at)
			}
		}
	}
	if !own.FirstSeen.IsZero() {
		if d.LastConfirmedAlive.Equal(n.LastConfirmedAlive) {
			d.LastConfirmedAlive = own.LastConfirmedAlive
		}
		if d.LastSeen.Equal(n.LastSeen) {
			d.LastSeen = latest(own.LastSeen, d.LastConfirmedAlive)
		}
		if d.FirstSeen.Equal(n.FirstSeen) {
			d.FirstSeen = own.FirstSeen
		}
	}
}

// stand gives each device back how it stood before the merge that's undone, by itself: what has happened to the other
// one since says nothing about it.
func (r *run) stand(d, n *Device) {
	merged := r.was.Standing.with(r.was.Other)
	r.stands(n, r.was.Other, merged, r.was.OtherVisitor)
	if d.Kind == KindMAC || n.Kind == KindInfrastructure { // of two polled ones, this can be the one that isn't any more
		r.stands(d, r.was.Standing, merged, r.was.WasVisitor)
	}
}

// stands gives a device back how it stood before a merge, if it wasn't there any more then: the absence rules had
// decided that, so it's no news to anybody. merged is how the two stood together right after that.
//
// What came since counts. One that was seen again is there, unless the absence rules have looked after that. Whether
// one is gone that was still there is for them to decide too, the next time that they look: only they know who has been
// listening.
func (r *run) stands(d *Device, was, merged Standing, wasVisitor *bool) {
	is := d.standing()
	if was.Status == StatusActive && is == merged {
		d.StatusAt = was.Since // it has been there all along
	}
	if was.Status != StatusStale && was.Status != StatusRetired || slices.ContainsFunc(r.st.holds[d.ID], (*Binding).Open) {
		return
	}
	decided := is.Status != StatusActive && is != merged // since the merge
	switch {
	case !d.LastSeen.After(was.Since):
		if decided && is.Status == StatusRetired && was.Status == StatusStale {
			return // it has been away for so long
		}
		d.Status, d.StatusAt = was.Status, was.Since
		if (wasVisitor == nil || *wasVisitor) && !d.Visitor() && d.Status == StatusRetired && d.Kind == KindMAC && r.now.Sub(d.LastSeen) < r.ordinaryExpiry(d) {
			// The office sighting may belong to the other part. Show this one without claiming it came back.
			d.Status = StatusStale
		}
	case is.Status != StatusActive && (!decided || d.LastSeen.After(is.Since)):
		// It was seen after it had left. The two together were only gone later, so that didn't bring them back.
		d.Status, d.StatusAt = StatusActive, d.LastSeen
	}
}

// rebind moves a binding to another device.
func (st *State) rebind(b *Binding, to DeviceID) {
	st.holds[b.Device] = slices.DeleteFunc(st.holds[b.Device], func(o *Binding) bool { return o == b })
	b.Device = to
	st.holds[to] = append(st.holds[to], b)
}
