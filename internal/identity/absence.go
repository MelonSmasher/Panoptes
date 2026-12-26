package identity

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Absence is what the absence rules decided. They count misses; the engine carries out the
// result, because a device's name and a contest can depend on it.
type Absence struct {
	Org OrgID
	// Closed are the bindings that are over.
	Closed []Closure
	// Stale are the devices that nothing shows to be there any more. They must have no open
	// binding left once the ones above are closed.
	Stale []Staleness
}

// Closure closes a binding.
type Closure struct {
	Binding BindingID
	Addr    AddrKey
	// At is when the binding ended: the end of the second sweep that missed it, say. It's never
	// before the binding was last observed.
	At time.Time
	// Unwatched says that it ended for want of anybody to look for the host, and not because
	// somebody looked and didn't find it.
	Unwatched bool
	// Silent are the eyes and switches that didn't find it, by when each of them would have ended it.
	// The first one is why it ended at At.
	Silent []Silence
}

// Silence is somebody who looked for a host and didn't find it: from At on, that was enough to end its
// binding, and at Until, they still hadn't found it.
type Silence struct {
	By        string
	At, Until time.Time
}

// Staleness marks a device stale from a time on.
type Staleness struct {
	Device DeviceID
	At     time.Time
	// Unwatched lists those who had seen the device last, if all of them have stopped looking for
	// good and nobody else looks. Otherwise somebody looked, and it's empty.
	Unwatched []string
	// Baseline says that it's no news: it has been so for long, and only turns out now.
	Baseline bool
	// Unannounced says that it's only because Panoptes counts by other rules since an update. Nobody is told, not in a
	// digest either. Then it's Baseline too.
	Unannounced bool
	// SignedIn says that only sign-ins to the network had shown it lately, so nobody misses it. Nobody is told of that either.
	SignedIn bool
	// LastSeen is when there was a sign of it last, if that's longer ago than it was observed: a router can go on listing it.
	LastSeen time.Time
}

// ErrStillHeld means a device was to be marked stale while it has an open binding.
var ErrStillHeld = errors.New("identity: a device with an open binding isn't stale")

// LoadAbsence reads what ApplyAbsence needs.
func (e *Engine) LoadAbsence(ctx context.Context, l Loader, a Absence) (*State, error) {
	st := newState(a.Org)
	addrs := map[AddrKey]bool{}
	for _, c := range a.Closed {
		addrs[c.Addr] = true
	}
	want := map[DeviceID]bool{}
	for _, s := range a.Stale {
		want[s.Device] = true
	}
	if len(addrs) > 0 {
		keys := slices.SortedFunc(maps.Keys(addrs), AddrKey.Compare)
		if err := st.fetchAddresses(ctx, l, Keys{Org: a.Org, Addrs: keys}); err != nil {
			return nil, err
		}
		var from []AddrSince
		for _, c := range a.Closed {
			from = append(from, AddrSince{Addr: c.Addr, Since: stamp(c.At)})
		}
		rows, err := l.BindingsAt(ctx, from)
		if err != nil {
			return nil, fmt.Errorf("identity: load bindings: %w", err)
		}
		st.putBindings(rows, true)
		for _, b := range st.bindings {
			want[b.Device] = true
		}
	}
	if err := st.fetchDevices(ctx, l, nil, want); err != nil {
		return nil, err
	}
	if len(st.devices) > 0 {
		rows, err := l.CurrentBindings(ctx, slices.Sorted(maps.Keys(st.devices)))
		if err != nil {
			return nil, fmt.Errorf("identity: load the devices' bindings: %w", err)
		}
		st.putBindings(rows, false)
	}
	return st, st.check()
}

// believed returns whose silence ends a binding, and when. If somebody has corrected that before, it
// takes one whose silence nobody else contradicts who has just seen the host. Without any, it returns
// who contradicts the first one.
func (c Closure) believed(b *Binding) (by string, at time.Time, contradicts string) {
	at = stamp(c.At)
	if len(c.Silent) == 0 {
		return "", at, ""
	}
	by = c.Silent[0].By
	if !b.Blame.Corrects {
		return by, at, ""
	}
	for _, s := range c.Silent {
		if b.vouches(s.By, stamp(s.Until)) == "" {
			return s.By, latest(at, stamp(s.At)), ""
		}
	}
	return by, at, b.vouches(by, stamp(c.Silent[0].Until))
}

// ApplyAbsence closes bindings and marks devices stale. A binding that has closed meanwhile is
// left as it is, and so is the holder's of a contested address: absence never closes that.
// Evidence from after a device's staleness brings it back.
func (e *Engine) ApplyAbsence(st *State, a Absence, now time.Time) (*Changes, error) {
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	r := e.start(st, now)
	held := map[DeviceID]bool{}
	for _, c := range a.Closed {
		// One that isn't loaded isn't open.
		if b := st.bindings[c.Binding]; b != nil && b.Open() && !b.Contested {
			by, at, who := c.believed(b)
			if who != "" {
				r.dispute(b, "", who, by, at)
				held[st.holder(b)] = true
				continue
			}
			reason := CloseAbsent
			if c.Unwatched {
				reason = CloseUnwatched
			}
			b.Blame.Closed = by
			r.close(b, at, reason)
		}
	}
	for _, s := range a.Stale {
		d := st.device(s.Device)
		if d == nil {
			return nil, notLoaded("device", s.Device)
		}
		if d.Status != StatusActive || held[d.ID] {
			continue
		}
		if slices.ContainsFunc(st.holds[d.ID], (*Binding).Open) {
			return nil, fmt.Errorf("%w: %s", ErrStillHeld, d.ID)
		}
		d.Status, d.StatusAt = StatusStale, latest(stamp(s.At), d.LastSeen)
		seen := d.LastSeen
		if t := stamp(s.LastSeen); !t.IsZero() && t.Before(seen) {
			seen = t
		}
		r.emit(Event{Type: EventStale, At: d.StatusAt, LastSeen: seen, Unwatched: slices.Clone(s.Unwatched), Baseline: s.Baseline || s.Unannounced || s.SignedIn, Unannounced: s.Unannounced, SignedIn: s.SignedIn}, d)
	}
	r.collect()
	return &r.out, nil
}
