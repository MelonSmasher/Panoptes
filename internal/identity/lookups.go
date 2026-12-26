package identity

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Lookup is what one eye's reverse DNS lookup of an address said: its names, in lower case
// and in order, or none.
type Lookup struct {
	Reporter string
	At       time.Time
	Names    []string
}

// LookupRef identifies a lookup that has been applied.
type LookupRef struct {
	Reporter string
	At       time.Time
}

// putLookup keeps each eye's newest lookup.
func putLookup(list []Lookup, l Lookup) []Lookup {
	i := slices.IndexFunc(list, func(o Lookup) bool { return o.Reporter == l.Reporter })
	switch {
	case i < 0:
		return append(slices.Clone(list), l)
	case l.At.After(list[i].At):
		list = slices.Clone(list)
		list[i] = l
	}
	return list
}

// lookup applies one reverse DNS lookup. It's evidence about an address without a MAC, so
// it's placed once, like an answer. It never shows that anyone is there, and never makes a
// claim or a device.
func (r *run) lookup(o LookupObservation) DropReason {
	key, at, drop := r.lookupSubject(o, r.now)
	if drop != "" || o.Outcome == LookupFailed {
		return drop
	}
	addr := r.st.addrs[key]
	ref := LookupRef{Reporter: o.Reporter, At: at}
	if slices.Contains(addr.LookedUp, ref) {
		return ""
	}
	horizon := r.now.Add(-r.cfg.Horizon)
	addr.LookedUp = append(slices.DeleteFunc(slices.Clone(addr.LookedUp), func(l LookupRef) bool {
		return l.At.Before(horizon)
	}), ref)

	l := Lookup{Reporter: o.Reporter, At: at}
	if o.Outcome == LookupNames {
		for _, n := range o.Names {
			if n = strings.ToLower(cleanName(n)); n != "" && !Nobodys(n) { // an older eye still sends those
				l.Names = append(l.Names, n)
			}
		}
		slices.Sort(l.Names)
		l.Names = slices.Compact(l.Names)
	}
	r.place(addr, l)
	return ""
}

// lookupSubject checks a lookup, and returns the address and time it's about.
func (e *Engine) lookupSubject(o LookupObservation, now time.Time) (AddrKey, time.Time, DropReason) {
	at := stamp(o.LookedUpAt)
	if at.IsZero() {
		return AddrKey{}, at, DropNoTime
	}
	received := stamp(o.ReceivedAt)
	if received.IsZero() {
		received = now
	}
	if limit := received.Add(e.cfg.ClockTolerance); at.After(limit) {
		at = limit
	}
	if o.Outcome != LookupNames && o.Outcome != LookupNoName && o.Outcome != LookupFailed {
		return AddrKey{}, at, DropBadName
	}
	key, err := ScopeAddr(o.Space, "", o.IP)
	if err != nil {
		return AddrKey{}, at, DropNoAddress
	}
	return key, at, ""
}

// place puts a lookup where it belongs: with a binding, with the address while it waits for
// one, or apart if several hosts shared the address at the time.
func (r *run) place(addr *Address, l Lookup) {
	if addr.contestAt(l.At) != nil {
		addr.Apart = putLookup(addr.Apart, l)
		return
	}
	if b := r.st.bindingAt(addr.Key, l.At); b != nil {
		b.Lookups = putLookup(b.Lookups, l)
		return
	}
	addr.Waiting = putLookup(addr.Waiting, l)
}

// replace places the lookups on an address's record again, those from around the news.
func (r *run) replace(addr *Address, news []Span) {
	take := func(list *[]Lookup) (out []Lookup) {
		*list = slices.DeleteFunc(slices.Clone(*list), func(l Lookup) bool {
			if covers(news, l.At) {
				out = append(out, l)
				return true
			}
			return false
		})
		return out
	}
	for _, l := range slices.Concat(take(&addr.Waiting), take(&addr.Apart)) {
		r.place(addr, l)
	}
}

// keepLookups gives a binding that opens what the same device's last binding there was told,
// if nobody else held the address in between.
func (r *run) keepLookups(b *Binding) {
	if last := r.st.lastHolding(b.Addr); last != nil && r.st.heldBy(last, r.st.side(b)) {
		b.Lookups = mergeLookups(b.Lookups, last.Lookups)
	}
}

// keepOnEntry does the same for a binding that opened on entry to a contest. There, someone
// else did hold the address in between, but only since the contest started.
func (r *run) keepOnEntry(b *Binding, started time.Time) {
	if r.st.baseBindings[b.ID] != nil {
		return // it was open before
	}
	for _, o := range r.st.at[b.Addr] {
		if o != b && !o.Open() && !o.ClosedAt.Before(started) && o.CloseReason != CloseContested && r.st.sameHolder(o, b) {
			b.Lookups = mergeLookups(b.Lookups, o.Lookups)
		}
	}
}

func mergeLookups(list, more []Lookup) []Lookup {
	for _, l := range more {
		list = putLookup(list, l)
	}
	return list
}

// name returns the binding's reverse DNS name: of its eyes' lookups, any with names beats
// one without, and then the newest wins.
func (b *Binding) name() (Lookup, bool) {
	var best Lookup
	for _, l := range b.Lookups {
		if len(l.Names) == 0 {
			continue
		}
		if best.Names == nil || l.At.After(best.At) || (l.At.Equal(best.At) && l.Reporter < best.Reporter) {
			best = l
		}
	}
	return best, best.Names != nil
}

// reverseName sets a device's reverse DNS name from its open bindings that have one, or from
// its most recent binding if none is open.
func (r *run) reverseName(d *Device) {
	var open, named []*Binding
	var last *Binding
	for _, b := range r.st.holds[d.ID] {
		_, ok := b.name()
		switch {
		case b.CloseReason == CloseContested:
		case b.Open():
			open = append(open, b)
			if ok {
				named = append(named, b)
			}
		case last == nil || moreRecent(b, last):
			last = b
		}
	}
	if len(open) == 0 && last != nil {
		named = append(named, last)
	}
	var name Name
	if len(named) > 0 {
		// IPv4 sorts before IPv6.
		b := slices.MinFunc(named, func(a, b *Binding) int {
			x, _ := a.name()
			y, _ := b.name()
			return cmp.Or(a.Addr.IP.Compare(b.Addr.IP), slices.Compare(x.Names, y.Names), cmp.Compare(a.ID, b.ID))
		})
		if l, ok := b.name(); ok {
			name = Name{Source: NameRDNS, Name: l.Names[0], Reporter: l.Reporter, First: l.At, Last: l.At}
		}
	}
	i := slices.IndexFunc(d.Names, func(n Name) bool { return n.Source == NameRDNS })
	switch {
	case name.Name == "" && i >= 0:
		d.Names = slices.Delete(d.Names, i, i+1)
	case name.Name != "" && i < 0:
		d.Names = append(d.Names, name)
	case name.Name != "":
		if d.Names[i].Name == name.Name {
			name.First = earliest(name.First, d.Names[i].First)
		}
		d.Names[i] = name
	}
}

// moreRecent orders bindings by when their holder was last known to have the address.
func moreRecent(a, b *Binding) bool {
	v6 := func(b *Binding) int {
		if b.Addr.IP.Is4() {
			return 0
		}
		return 1
	}
	return cmp.Or(a.LastHeld().Compare(b.LastHeld()), v6(b)-v6(a),
		cmp.Compare(b.Addr.Space, a.Addr.Space), cmp.Compare(b.ID, a.ID)) > 0
}
