package identity

import (
	"net/netip"
	"time"
)

// Visitors come and go, and nobody wants to hear of each of them. So an administrator can mark a network as
// one for visitors. A device that has only ever been seen in such networks is a visitor. The first time that
// it's seen in any other network, it becomes a device like all the others, and that's news: until then, nobody
// had been told of it. It never goes the other way: one of the organization's own devices that spends a day on
// the guests' Wi-Fi isn't a visitor.

// NetworkID identifies a network that's marked as one for visitors.
type NetworkID string

// Place says in what kind of network something was seen. The zero value means that nobody can tell.
type Place struct {
	// Visitors is the visitors' network, or empty if it was in none.
	Visitors NetworkID
	// Ordinary says that it was in another network, one that isn't for visitors.
	Ordinary bool
}

func (p Place) known() bool { return p.Visitors != "" || p.Ordinary }

// Places says in what kind of network an address is, as of now. An address in no network that anybody has
// configured isn't in an ordinary one. That's why a visitor's IPv6 address doesn't make a visitor ordinary.
type Places func(space SpaceID, ip netip.Addr) Place

// Visiting returns an engine that knows an organization's networks for visitors, and after how long without a
// sign of them visitors are retired. Zero means the default, a day.
func (e *Engine) Visiting(places Places, expiry time.Duration) *Engine {
	cfg := e.cfg
	cfg.Places = places
	if expiry > 0 {
		cfg.VisitorExpiry = expiry
	}
	return &Engine{cfg: cfg}
}

// placeOf returns where a sighting was made. Its address says that best. Without one, or with one that's in no
// network, it's what the row says: the interface or the VLAN that it was seen on. But anybody can take any address. So
// one from a network for visitors says nothing about whoever is on an interface or in a VLAN that isn't for them.
func (r *run) placeOf(s sighting) Place {
	if s.place.Ordinary {
		return s.place
	}
	if r.cfg.Places != nil && s.hasAddr() {
		if p := r.cfg.Places(s.key.Space, s.key.IP); p.known() {
			return p
		}
	}
	if r.cfg.Places == nil && !s.place.known() {
		return Place{Ordinary: true} // nobody has any networks for visitors
	}
	return s.place
}

// Visitor reports whether the device has only been seen in networks for visitors. The caller knows of exceptions
// that the engine doesn't: see DeviceChange.
func (d *Device) Visitor() bool { return !d.VisitorSince.IsZero() }

// visit takes in where a device was seen. It reports whether that has made an ordinary device of a visitor.
func (r *run) visit(d *Device, s sighting) bool {
	p := r.placeOf(s)
	switch {
	case !p.known():
		return false
	case p.Visitors != "":
		// Whoever has been announced as one of ours stays that. Nobody has heard of one that only signed in, and that says less than where
		// it's seen: the network can have been marked as one for visitors since.
		if d.Unplaced || d.Visitor() || d.onlySignedIn() {
			d.VisitorSince = earliest(d.VisitorSince, s.at)
		}
		d.Unplaced = false
		return false
	}
	joined := d.Visitor()
	d.Unplaced = false
	if joined {
		d.VisitorSince, d.JoinedAt = time.Time{}, s.at
	}
	return joined
}

// mergeVisits is for a device that another one becomes a part of. It's only a visitor if both are.
func mergeVisits(t, f *Device) {
	switch {
	case t.Visitor() && f.Visitor():
		t.VisitorSince = earliest(t.VisitorSince, f.VisitorSince)
	case t.Visitor() && f.Unplaced:
	case f.Visitor() && t.Unplaced:
		t.VisitorSince = f.VisitorSince
	default:
		t.VisitorSince = time.Time{}
	}
	t.Unplaced, t.Untold = t.Unplaced && f.Unplaced, t.Untold && f.Untold
	t.JoinedAt = latest(t.JoinedAt, f.JoinedAt)
}

// shareVisits is for a part of a device that becomes one of its own. Nobody knows which of the two was seen where,
// so if the whole was ordinary, both are.
func shareVisits(from, to *Device) {
	to.JoinedAt = latest(from.JoinedAt, to.JoinedAt)
	to.VisitorSince, to.Unplaced, to.Untold = from.VisitorSince, from.Unplaced, from.Untold
}

// welcome tells of a new device, unless it could be a visitor. Then that waits until something says where it is. If
// everybody there is new, it's no news either way.
func (r *run) welcome(d *Device, s sighting) {
	if d.Unplaced && !s.baseline {
		d.Untold = true
		return
	}
	signedIn := s.method == MethodSignIn
	r.emit(Event{Type: EventNew, At: s.at, Baseline: s.baseline || signedIn, SignedIn: signedIn, Space: s.space, IP: s.key.IP}, d)
	r.wantEnrichment(d.ID, AddrKey{Space: s.space, IP: s.key.IP}, EnrichNewDevice)
}

// tell tells of a device that has waited. It was news then, and still is, also if whoever has now seen where it is has
// only just begun to look there.
func (r *run) tell(d *Device, at AddrKey) {
	d.Untold = false
	r.emit(Event{Type: EventNew, At: d.FirstSeen, Space: at.Space, IP: at.IP}, d)
	r.wantEnrichment(d.ID, at, EnrichNewDevice)
}

// Tell tells of the devices in st that nobody has been told of for Unsure, because nothing has said in what kind of
// network they are. From then on, they're devices like all the others: whoever could stay quiet by not showing where it
// is would only have to do that. st comes from LoadDevices.
func (e *Engine) Tell(st *State, now time.Time) (*Changes, error) {
	r, err := e.operate(st, now)
	if err != nil {
		return nil, err
	}
	for _, d := range st.sortedDevices() {
		if !d.Untold || d.Status == StatusMerged || r.now.Sub(d.FirstSeen) < e.cfg.Unsure {
			continue
		}
		d.Unplaced = false
		var at AddrKey
		for _, b := range r.st.holds[d.ID] {
			if b.Open() {
				at = b.Addr
			}
		}
		r.tell(d, at)
	}
	r.collect()
	return &r.out, nil
}

// neverVisits is for a device that's polled. It's one of the organization's own, whatever it was taken for before.
func (d *Device) neverVisits() { d.VisitorSince, d.Unplaced, d.Untold = time.Time{}, false, false }
