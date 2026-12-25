package identity

import (
	"slices"
	"time"
)

// announceAddress says that a device is about to get an address it doesn't hold. IPv6
// addresses change quietly, because temporary privacy addresses rotate daily.
func (r *run) announceAddress(d *Device, key AddrKey, s sighting) {
	if !key.IP.Is4() || d.Kind != KindMAC {
		return
	}
	var old *Binding
	newest := true
	for _, b := range r.st.currentIPv4(d.ID, key.Space) {
		if b.Addr == key {
			return // back at the last address it was known to have
		}
		if old == nil || b.LastBound.After(old.LastBound) {
			old = b
		}
		newest = newest && !b.LastBound.After(s.at)
	}
	r.wantEnrichment(d.ID, key, EnrichIPv4Changed)
	// Its first address in an address space isn't a change, and an address it had before the
	// one we know about isn't news.
	if old != nil && newest {
		r.emit(Event{
			Type: EventIPChanged, At: s.at, Baseline: s.baseline,
			Space: key.Space, IP: key.IP, OldIP: old.Addr.IP,
		}, d)
	}
}

// currentIPv4 returns the IPv4 bindings a device has open in an address space, or else its
// last known one. That goes by the device's own evidence: when a binding ended can change
// with what's learned about others.
func (st *State) currentIPv4(id DeviceID, space SpaceID) []*Binding {
	var open []*Binding
	var last *Binding
	for _, b := range st.holds[id] {
		switch {
		case b.Addr.Space != space || !b.Addr.IP.Is4() || b.CloseReason == CloseContested:
		case b.Open():
			open = append(open, b)
		case last == nil || b.LastHeld().After(last.LastHeld()) || (b.LastHeld().Equal(last.LastHeld()) && b.ID < last.ID):
			last = b
		}
	}
	if open == nil && last != nil {
		return []*Binding{last}
	}
	return open
}

// hear records what a sighting says about its MAC in its address space, and flags the MAC if
// it was itself heard in two spaces at the same time. That's not a move: the device keeps its site and its addresses in
// both, and a user can split it.
//
// "At the same time" means that one space heard it both before and after another did,
// without a gap that its freshness windows don't bridge. Moving once never looks like
// that. A device that leaves and comes straight back does.
func (r *run) hear(d *Device, s sighting) {
	i := slices.IndexFunc(d.MACs, func(m DeviceMAC) bool { return m.MAC == s.mac && m.Space == s.space })
	if i < 0 {
		i = slices.IndexFunc(d.MACs, func(m DeviceMAC) bool { return m.MAC == s.mac && m.Space == "" })
	}
	if i < 0 {
		return // no MAC, or one that isn't on a router's record
	}
	m := &d.MACs[i]
	j := slices.IndexFunc(m.Presence, func(p Presence) bool { return p.Space == s.space })
	if j < 0 {
		j = len(m.Presence)
		m.Presence = append(m.Presence, Presence{Space: s.space})
	}
	here := &m.Presence[j]
	here.FirstSeen, here.LastSeen = earliest(here.FirstSeen, s.at), latest(here.LastSeen, s.at)
	if s.method.ConfirmsAlive() {
		here.LastConfirmedAlive = latest(here.LastConfirmedAlive, s.at)
	}
	locate(&here.Site, &here.SiteAt, s.site, s.at)
	if s.method != MethodIPSweep { // its answers name no MAC, only the address's holder does
		here.Sources = addSource(here.Sources, s.method, s.reporter, s.at)
	}
	if !s.method.fromDevice() || d.Kind == KindInfrastructure {
		return // a router can have one MAC in all of its networks
	}
	here.Spans = pruneSpans(addSpan(here.Spans, s.at, s.window), r.cfg.Horizon)
	for _, there := range m.Presence {
		if there.Space != s.space && overlap(here.Spans, there.Spans) {
			r.conflict(d, s, here.Space, there.Space)
		}
	}
}

func overlap(a, b []Span) bool {
	for _, x := range a {
		for _, y := range b {
			if x.First.Before(y.Last) && y.First.Before(x.Last) {
				return true
			}
		}
	}
	return false
}

// conflict flags a MAC, and announces it if that's news.
func (r *run) conflict(d *Device, s sighting, spaces ...SpaceID) {
	if all, news := d.clash(s.mac, spaces...); news {
		r.emit(Event{Type: EventConflict, At: s.at, Baseline: s.baseline, MAC: s.mac, Spaces: slices.Clone(all)}, d)
	}
}

// clash flags a MAC that's in several address spaces at the same time. It returns all of those, and whether that's news.
func (d *Device) clash(mac MAC, spaces ...SpaceID) (all []SpaceID, news bool) {
	i := slices.IndexFunc(d.Conflicts, func(c Conflict) bool { return c.MAC == mac })
	if i < 0 {
		i = len(d.Conflicts)
		d.Conflicts = append(d.Conflicts, Conflict{MAC: mac})
	}
	c := &d.Conflicts[i]
	before := len(c.Spaces)
	for _, sp := range spaces {
		if !slices.Contains(c.Spaces, sp) {
			c.Spaces = append(c.Spaces, sp)
		}
	}
	slices.Sort(c.Spaces)
	return c.Spaces, len(c.Spaces) > before
}

func (d *Device) inConflict(space SpaceID) bool {
	return slices.ContainsFunc(d.Conflicts, func(c Conflict) bool { return slices.Contains(c.Spaces, space) })
}

// dropConflict takes a MAC's conflict off a device, after the MAC was split off. If it was
// split off in one address space only, the device keeps what conflict is left between the
// others. Otherwise the conflict goes with the MAC, and is returned.
func (d *Device) dropConflict(mac MAC, space SpaceID) []Conflict {
	i := slices.IndexFunc(d.Conflicts, func(c Conflict) bool { return c.MAC == mac })
	if i < 0 {
		return nil
	}
	c := d.Conflicts[i]
	d.Conflicts = slices.Delete(d.Conflicts, i, i+1)
	if space == "" {
		return []Conflict{c}
	}
	c.Spaces = slices.DeleteFunc(c.Spaces, func(s SpaceID) bool { return s == space })
	if len(c.Spaces) > 1 {
		d.Conflicts = append(d.Conflicts, c)
	}
	return nil
}

// splitSpace takes one address space out of a MAC that a device owns everywhere.
func splitSpace(m *DeviceMAC, space SpaceID) DeviceMAC {
	out := DeviceMAC{MAC: m.MAC, Space: space}
	m.Presence = slices.DeleteFunc(m.Presence, func(p Presence) bool {
		if p.Space == space {
			out.Presence = append(out.Presence, p)
		}
		return p.Space == space
	})
	return out
}

// Expire retires the devices in st that nobody has seen for long enough: 90 days by
// default, and sooner for randomized MACs and for visitors. First of all go those of them that never answered
// anyone and hold no address, because anybody can make those up. A device that a user named, tagged, annotated,
// merged or split stays, and so do infrastructure devices. st comes from LoadDevices, for the devices whose
// last_seen is old enough to ask.
//
// Retiring is reversible: a MAC that turns up again gets its device back.
func (e *Engine) Expire(st *State, now time.Time) (*Changes, error) {
	r, err := e.operate(st, now)
	if err != nil {
		return nil, err
	}
	for _, d := range st.sortedDevices() {
		if d.Kind == KindMAC {
			d.Randomized = r.randomized(d) // the rules can have changed since anybody saw it
		}
		limit := r.ordinaryExpiry(d)
		if d.Visitor() {
			limit = min(limit, e.cfg.VisitorExpiry)
		}
		if (d.Status != StatusActive && d.Status != StatusStale) || d.Kind == KindInfrastructure ||
			d.kept() || r.now.Sub(d.LastSeen) < limit {
			continue
		}
		r.remove(d)
	}
	r.collect()
	return &r.out, nil
}

func (r *run) ordinaryExpiry(d *Device) time.Duration {
	limit := r.cfg.Expiry
	if d.Randomized {
		limit = min(limit, r.cfg.RandomizedExpiry)
		if d.LastConfirmedAlive.IsZero() && !slices.ContainsFunc(r.st.holds[d.ID], (*Binding).Open) {
			limit = min(limit, r.cfg.UnconfirmedExpiry)
		}
	}
	return limit
}

// remove retires a device, and takes it off its addresses.
func (r *run) remove(d *Device) {
	for _, b := range r.st.holds[d.ID] {
		if b.Open() {
			r.close(b, r.now, CloseRetired)
		}
	}
	for _, a := range r.st.addrs {
		if a.Provisional == d.ID {
			a.Provisional = ""
		}
	}
	r.retire(d, r.now)
}

// adopt sets a device's times and site from what's known of its MACs.
func (d *Device) adopt() {
	for _, m := range d.MACs {
		for _, p := range m.Presence {
			d.FirstSeen, d.LastSeen = earliest(d.FirstSeen, p.FirstSeen), latest(d.LastSeen, p.LastSeen)
			d.LastConfirmedAlive = latest(d.LastConfirmedAlive, p.LastConfirmedAlive)
			locate(&d.Site, &d.SiteAt, p.Site, p.SiteAt)
		}
	}
}
