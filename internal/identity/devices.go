package identity

import "time"

func (r *run) retire(d *Device, at time.Time) {
	d.Status, d.StatusAt = StatusRetired, at
	r.emit(Event{Type: EventRetired, At: at}, d)
}

// newDevice creates the device for a MAC that has none.
func (r *run) newDevice(s sighting) *Device {
	d := &Device{
		ID: DeviceID(r.cfg.NewID()), Org: r.st.org,
		Kind: KindMAC, Status: StatusActive, StatusAt: s.at,
		MACs:       []DeviceMAC{{MAC: s.mac}},
		Randomized: r.cfg.Rules.Classify(s.mac) == MACRandomized,
		FirstSeen:  s.at,
		Unplaced:   true,
	}
	r.visit(d, s)
	r.st.addDevice(d)
	r.welcome(d, s)
	return d
}

// touch merges a sighting into the device's own fields. Each field keeps the newest
// value by observation time, whatever order the evidence arrives in.
func (r *run) touch(d *Device, s sighting) {
	if d.Kind == KindMAC {
		d.Randomized = r.randomized(d)
	}
	since := d.VisitorSince
	met := s.method != MethodSignIn && r.placeOf(s).Visitors == "" && d.onlySignedIn()
	joined := r.visit(d, s)
	if d.Untold && !d.Unplaced {
		r.tell(d, AddrKey{Space: s.space, IP: s.key.IP})
	}
	// Evidence from before the device went stale doesn't bring it back. But one that was hidden as a visitor and wasn't
	// one by then is hidden by the rules for all the others, and those are for Expire to go by.
	if (d.Status == StatusStale || d.Status == StatusRetired) && s.at.After(d.StatusAt) || joined && d.Status == StatusRetired {
		d.Status, d.StatusAt = StatusActive, s.at
		if !joined && !met && !r.st.stoodIn(s) {
			signedIn := s.method == MethodSignIn
			r.emit(Event{
				Type: EventReturned, At: s.at, Baseline: s.baseline || signedIn, SignedIn: signedIn, Space: s.space, IP: s.key.IP, LastSeen: d.LastSeen,
			}, d)
		}
	}
	if joined || met {
		// Nobody has heard of it, so it's as new as one that has never been seen.
		r.emit(Event{Type: EventNew, At: s.at, Baseline: s.baseline, Space: s.space, IP: s.key.IP, VisitorSince: since}, d)
		r.wantEnrichment(d.ID, AddrKey{Space: s.space, IP: s.key.IP}, EnrichNewDevice)
	}
	d.FirstSeen = earliest(d.FirstSeen, s.at)
	d.LastSeen = latest(d.LastSeen, s.at)
	r.seenOn(d, s.at)
	if s.method.ConfirmsAlive() {
		d.LastConfirmedAlive = latest(d.LastConfirmedAlive, s.at)
	}
	if !d.inConflict(s.space) {
		locate(&d.Site, &d.SiteAt, s.site, s.at)
	}
	r.hear(d, s)
}

// onlySignedIn reports whether all that's known of a device is that somebody has signed in to the network on it.
func (d *Device) onlySignedIn() bool {
	some := false
	for _, m := range d.MACs {
		for _, p := range m.Presence {
			for _, s := range p.Sources {
				if s.Method != MethodSignIn {
					return false
				}
				some = true
			}
		}
	}
	return some
}

// seenOn notes the day of some evidence, unless it's the one of the device's last evidence, which has
// been noted. So it's one day for most devices each day, and more only for what arrives late.
func (r *run) seenOn(d *Device, at time.Time) {
	day := dayOf(at)
	if base := r.st.baseDevices[d.ID]; at.IsZero() || base != nil && dayOf(base.LastSeen).Equal(day) {
		return
	}
	r.days[DeviceDay{d.ID, day}] = true
}

// locate sets a site from the newest evidence that names one.
func locate(site *SiteID, siteAt *time.Time, seen SiteID, at time.Time) {
	if seen == "" || at.Before(*siteAt) || (at.Equal(*siteAt) && seen >= *site && *site != "") {
		return
	}
	*site, *siteAt = seen, at
}

// randomized reports whether every MAC the device has is randomized.
func (r *run) randomized(d *Device) bool {
	for _, m := range d.MACs {
		if r.cfg.Rules.Classify(m.MAC) != MACRandomized {
			return false
		}
	}
	return len(d.MACs) > 0
}
