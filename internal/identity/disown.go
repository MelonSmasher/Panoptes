package identity

import (
	"slices"
	"time"
)

// Disowning takes back what somebody reported who can't be trusted any more, such as an eye that
// was stolen.
type Disowning struct {
	// Reporters are the eye, and the switches that only it has read since then.
	Reporters []string
	// Since is when they stopped to be trustworthy.
	Since time.Time
	// Devices are the ones that turned up since then, by the clock of the server: a stolen eye can
	// claim to have seen something long ago. The others in the state only lose what the reporters
	// said about them.
	Devices []DeviceID
}

func (o Disowning) theirs(reporter string) bool { return slices.Contains(o.Reporters, reporter) }

// sources says whose evidence there is. If it's about a MAC, only what names the MAC counts for
// the others: an answer from an address, or a name for it, shows that somebody is there, but not
// that it's this one. Otherwise, a made-up host at an address that really answers would pass for
// one that others have seen.
func (o Disowning) sources(list []Source, mac bool) (theirs, others bool) {
	for _, s := range list {
		switch {
		case o.theirs(s.Reporter):
			theirs = true
		case !mac || (s.Method != MethodIPSweep && !s.Method.IsName()):
			others = true
		}
	}
	return theirs, others
}

// disputes reports whether nobody but the reporters has seen a MAC in an address space, and they
// only since they can't be trusted. p.FirstSeen doesn't say that: it can be from an answer.
func (o Disowning) disputes(p Presence) bool {
	theirs, others := o.sources(p.Sources, true)
	return theirs && !others && !slices.ContainsFunc(p.Sources, func(s Source) bool { return s.First.Before(o.Since) })
}

// Disowned says what Disown did.
type Disowned struct {
	// Retired are the devices that nobody but the reporters had ever seen.
	Retired []DeviceID
	// Addresses are the ones taken from devices that stay, and Names counts the names.
	Addresses []AddrKey
	Names     int
	// Kept are the devices that only the reporters had seen, and that stay because a user has
	// edited them.
	Kept []DeviceID
}

// Disown retires the devices in o.Devices that nobody but the reporters ever saw, and those whose
// MACs nobody else has named, and the reporters only since o.Since. One of them that a user has
// named, tagged, annotated, merged or split stays as it is. The other devices stay, but they lose the addresses,
// the names and the address spaces that only the reporters gave them since then. Infrastructure
// devices aren't touched.
//
// st comes from LoadDevices. It only has each device's current bindings, so the caller leaves out
// the devices without a MAC that somebody else had an answer from long ago, or that a worker did.
//
// It doesn't undo what the reports did to others: a host that lost its address to a made-up one
// gets it back when it's seen there next.
func (e *Engine) Disown(st *State, o Disowning, now time.Time) (Disowned, *Changes, error) {
	var out Disowned
	r, err := e.operate(st, now)
	if err != nil {
		return out, nil, err
	}
	o.Since = stamp(o.Since)
	for _, d := range st.sortedDevices() {
		if (d.Status != StatusActive && d.Status != StatusStale) || d.Kind == KindInfrastructure {
			continue
		}
		theirs, others := false, false
		see := func(list []Source) {
			t, x := o.sources(list, len(d.MACs) > 0)
			theirs, others = theirs || t, others || x
		}
		doubtful := len(d.MACs) > 0 // nothing from before vouches for any of its MACs either
		for _, m := range d.MACs {
			for _, p := range m.Presence {
				see(p.Sources)
				doubtful = doubtful && o.disputes(p)
			}
		}
		for _, b := range st.holds[d.ID] {
			see(b.Sources)
		}
		switch madeUp := theirs && !others && (doubtful || slices.Contains(o.Devices, d.ID)); {
		case !theirs:
		case madeUp && d.kept():
			out.Kept = append(out.Kept, d.ID)
		case madeUp:
			r.remove(d)
			out.Retired = append(out.Retired, d.ID)
		default:
			addrs, names := r.forget(d, o)
			out.Addresses, out.Names = append(out.Addresses, addrs...), out.Names+names
		}
	}
	r.collect()
	return out, &r.out, nil
}

// forget takes from a device what only the reporters said about it.
func (r *run) forget(d *Device, o Disowning) (addrs []AddrKey, names int) {
	for _, b := range r.st.holds[d.ID] {
		if theirs, others := o.sources(b.Sources, !b.MAC.IsZero()); b.Open() && theirs && !others && !b.OpenedAt.Before(o.Since) {
			r.close(b, r.now, CloseRetired)
			addrs = append(addrs, b.Addr)
		}
		b.Lookups = slices.DeleteFunc(slices.Clone(b.Lookups), func(l Lookup) bool { return o.theirs(l.Reporter) && !l.At.Before(o.Since) })
	}
	d.Names = slices.DeleteFunc(slices.Clone(d.Names), func(n Name) bool {
		gone := n.Source != NameUser && o.theirs(n.Reporter) && !n.First.Before(o.Since)
		if gone {
			names++
		}
		return gone
	})
	var left []SpaceID // where only they had seen it
	for i := range d.MACs {
		m := &d.MACs[i]
		m.Presence = slices.DeleteFunc(slices.Clone(m.Presence), func(p Presence) bool {
			gone := o.disputes(p)
			if gone {
				left = append(left, p.Space)
				d.leave(m.MAC, p.Space)
			}
			return gone
		})
	}
	if len(left) > 0 && len(d.Conflicts) == 0 {
		site := Device{MACs: d.MACs}
		if site.adopt(); site.Site != "" {
			d.Site, d.SiteAt = site.Site, site.SiteAt
		}
	}
	return addrs, names
}

// leave takes an address space out of a MAC's conflict, after it turned out not to be there.
func (d *Device) leave(mac MAC, space SpaceID) {
	for i := range d.Conflicts {
		if c := &d.Conflicts[i]; c.MAC == mac {
			c.Spaces = slices.DeleteFunc(slices.Clone(c.Spaces), func(s SpaceID) bool { return s == space })
		}
	}
	d.Conflicts = slices.DeleteFunc(d.Conflicts, func(c Conflict) bool { return len(c.Spaces) < 2 })
}
