package topology

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// Place is a port of a switch. A member of a LAG is never one: the LAG is.
type Place struct{ Device, Port string }

func (p Place) compare(o Place) int {
	return cmp.Or(cmp.Compare(p.Device, o.Device), cmp.Compare(p.Port, o.Port))
}

// Location is where a MAC address is plugged in, in one VLAN.
type Location struct {
	// VLAN is 0 if it isn't known. Then it's the only location the address has.
	VLAN uint32
	Place
	// Since is when it got there: the first poll of the ones that had it there, without a gap
	// of more than Linger, or of having been elsewhere.
	Since time.Time
	// Last is the newest poll that had it there.
	Last time.Time
}

// View is what Locate has to know about the switches.
type View interface {
	// Place returns the place of a port: itself, or the LAG that it's in. Two switches can share
	// a LAG, and then it's the same place on both.
	Place(device, port string) Place
	// Role returns the role of a port.
	Role(device, port string) Role
	// LeadsTo returns the polled device that a port leads to, if it's an uplink.
	LeadsTo(device, port string) string
	// LeadsSince returns since when a place is known to lead to another switch. Zero: that's not known, so it's long ago.
	LeadsSince(Place) time.Time
	// Partner returns the switch that shares a LAG with this one, if the port is part of such a LAG, and whether its table has been read
	// within an hour of this one's.
	Partner(device, port string) (other string, read bool)
	// Hosts returns how many addresses are at a place now, apart from the switches' own.
	Hosts(Place) int
}

// candidate is where one switch says that the address is.
type candidate struct {
	Location
	// current says that the switch had it the last time it was asked. fresh says that this, or
	// the last time it did, wasn't long before the switch was asked last, nor long before any
	// switch had the address: one that stopped answering doesn't know what happened since.
	current, fresh bool
	// on and port are where a switch has it on an uplink, and to is the switch that this leads to. partner shares the LAG with it, if any.
	on, port, to, partner string
}

// Locate says where a MAC address is, from its runs on every switch. There's at most one
// location in each VLAN.
//
// If every switch that has it has it on an uplink, it can be between two of them, on something that nobody reads: see between.
//
// waiting means that some switch has the address on a port whose role isn't known yet. If
// there's no location then, that says nothing, and what was known before still holds.
func Locate(runs []Run, view View) (found []Location, waiting bool) {
	perVLAN := map[uint32][]candidate{}
	var passing []candidate
	type table struct {
		device string
		vlan   uint32
	}
	tables := map[table][]Run{}
	var heard time.Time
	for _, r := range runs {
		if r.Last.After(heard) {
			heard = r.Last
		}
		k := table{r.Device, r.VLAN}
		tables[k] = append(tables[k], r)
	}
	// Only edge ports can interrupt a stay from another table. Collect them
	// once, and only if a gap needs checking. An address can have thousands
	// of runs on uplinks, none of which can settle that question.
	var edges []Run
	edgeRuns := func() []Run {
		if edges == nil {
			edges = []Run{}
			for _, r := range runs {
				if view.Role(r.Device, r.Port) == Edge {
					edges = append(edges, r)
				}
			}
		}
		return edges
	}
	for k, list := range tables {
		// A switch has an address on one port at a time, so only the newest run says anything
		// about now. If that's on an uplink, the address isn't here.
		newest := list[0]
		for _, r := range list[1:] {
			if r.newer(newest) {
				newest = r
			}
		}
		role := view.Role(newest.Device, newest.Port)
		if role == Unknown {
			waiting = true
			continue
		}
		c := candidate{
			Location: Location{VLAN: k.vlan, Place: view.Place(newest.Device, newest.Port), Since: newest.First, Last: newest.Last},
			current:  newest.Current, fresh: newest.Polled.Sub(newest.Last) <= Linger && heard.Sub(newest.Last) <= Linger,
		}
		if role == Uplink {
			if c.current {
				c.on, c.port, c.to = newest.Device, newest.Port, view.LeadsTo(newest.Device, newest.Port)
				passing = append(passing, c)
			}
			continue
		}
		c.Since = stayedSince(list, edgeRuns, c.Location, view)
		perVLAN[k.vlan] = append(perVLAN[k.vlan], c)
	}

	best := map[uint32]candidate{}
	for vlan, list := range perVLAN {
		best[vlan] = pick(list, view)
	}
	if len(best) == 0 && !waiting {
		// Only now can an uplink be a location. Keep all the runs for
		// checking what the switch at the other end has heard.
		for i, c := range passing {
			if c.to != "" {
				passing[i].Since = stayedSince(tables[table{c.on, c.VLAN}], edgeRuns, c.Location, view)
			}
		}
		for _, c := range between(passing, runs, heard, view) {
			best[c.VLAN] = c
		}
	}
	return settle(best), waiting
}

// between says where an address is that switches only have on uplinks, by the ports that they have it on. Behind one of those, the switch
// at the other end should know better. If that hasn't had it for an hour, or only on its way back, the address is on something between
// the two that nobody reads, and so somewhere behind the port. Until then, the other switch may only not have been asked yet, or have
// forgotten it for a moment. The same goes for a port that has only just become an uplink, at either end:
// whoever is on it was plugged in there before.
// If it could be in several places, nobody knows.
//
// Two switches that share a LAG tell each other who's on it. If only one of them has the address, that's an old entry that never went
// away, and nobody has to be there.
func between(passing []candidate, runs []Run, heard time.Time, view View) []candidate {
	recent := func(device string, is func(Run) bool) bool {
		return slices.ContainsFunc(runs, func(r Run) bool { return r.Device == device && heard.Sub(r.Last) <= Linger && is(r) })
	}
	var list []candidate
	for _, c := range passing {
		if c.to == "" || !c.current || heard.Sub(c.Since) < Linger || heard.Sub(view.LeadsSince(c.Place)) < Linger {
			continue
		}
		other, read := view.Partner(c.on, c.port)
		if read && !recent(other, func(r Run) bool { return view.Place(r.Device, r.Port) == c.Place }) {
			continue
		}
		c.partner = other
		knows := func(r Run) bool {
			to, since := view.LeadsTo(r.Device, r.Port), view.LeadsSince(view.Place(r.Device, r.Port))
			return to == "" || to != c.on && to != other || heard.Sub(since) < Linger
		}
		if !recent(c.to, knows) {
			list = append(list, c)
		}
	}
	if len(list) == 0 {
		return nil
	}
	// The two ends of one cable are the same place, and the first one stands for it.
	first := slices.MinFunc(list, func(a, b candidate) int { return a.compare(b.Place) })
	var out []candidate
	for _, c := range list {
		switch {
		case c.Place == first.Place:
			out = append(out, c)
		case c.on != first.to && c.partner != first.to || c.to != first.on && c.to != first.partner:
			return nil
		}
	}
	return out
}

// stayedSince returns when an address got to the place where it is: going back from its newest
// run there, over gaps that are too short to mean anything. It wasn't there in a gap in which
// the switch had it on another port, or in which it came to and went from another place where
// hosts are plugged in. Of two VLANs on one port, neither says anything about the other.
//
// table has its runs in the same table, edgeRuns those on edge ports anywhere.
func stayedSince(table []Run, edgeRuns func() []Run, at Location, view View) time.Time {
	if len(table) == 1 {
		return at.Since
	}
	here := slices.DeleteFunc(slices.Clone(table), func(r Run) bool { return view.Place(r.Device, r.Port) != at.Place })
	slices.SortFunc(here, func(a, b Run) int { return cmp.Or(b.Last.Compare(a.Last), b.First.Compare(a.First)) })
	since := at.Since
	for _, r := range here {
		if since.Sub(r.Last) > Linger {
			break
		}
		elsewhere := func(o Run) bool { return view.Place(o.Device, o.Port) != at.Place }
		if len(here) != len(table) && slices.ContainsFunc(table, func(o Run) bool {
			return o.Last.After(r.Last) && o.First.Before(since) && elsewhere(o)
		}) {
			break
		}
		if r.Last.Before(since) && slices.ContainsFunc(edgeRuns(), func(o Run) bool {
			return o.First.After(r.Last) && o.Last.Before(since) && elsewhere(o)
		}) {
			break
		}
		if r.First.Before(since) {
			since = r.First
		}
	}
	return since
}

// pick chooses between the switches that say they have an address.
func pick(list []candidate, view View) candidate {
	// The two switches of a shared LAG say the same thing.
	same := map[Place]candidate{}
	for _, c := range list {
		if o, ok := same[c.Place]; ok {
			c.current, c.fresh = c.current || o.current, c.fresh || o.fresh
			if o.Since.Before(c.Since) {
				c.Since = o.Since
			}
			if o.Last.After(c.Last) {
				c.Last = o.Last
			}
		}
		same[c.Place] = c
	}
	list = slices.Collect(maps.Values(same))
	// A switch that lost it before another one got it is where it was.
	left := slices.DeleteFunc(slices.Clone(list), func(c candidate) bool {
		return !c.current && slices.ContainsFunc(list, func(o candidate) bool { return o.Since.After(c.Last) })
	})
	return slices.MinFunc(left, func(a, b candidate) int {
		if a.fresh != b.fresh {
			return preferTrue(a.fresh, b.fresh)
		}
		if !a.fresh {
			if c := b.Last.Compare(a.Last); c != 0 {
				return c
			}
		}
		// Where the fewest hosts are is closest to this one: the others are on the way.
		return cmp.Or(cmp.Compare(view.Hosts(a.Place), view.Hosts(b.Place)), b.Since.Compare(a.Since), a.compare(b.Place))
	})
}

func preferTrue(a, _ bool) int {
	if a {
		return -1
	}
	return 1
}

// settle decides which VLANs an address is in, given where it would be in each.
func settle(best map[uint32]candidate) []Location {
	fresh := slices.ContainsFunc(slices.Collect(maps.Values(best)), func(c candidate) bool { return c.fresh })
	var newest time.Time
	for _, c := range best {
		if c.Last.After(newest) {
			newest = c.Last
		}
	}
	keep := map[uint32]candidate{}
	for vlan, c := range best {
		if fresh && c.fresh || !fresh && newest.Sub(c.Last) <= Linger {
			keep[vlan] = c
		}
	}
	// One that a switch has got since another one lost it is there now, also if that one doesn't say in which VLAN.
	if to, ok := keep[0]; ok {
		maps.DeleteFunc(keep, func(vlan uint32, c candidate) bool {
			return vlan != 0 && !c.current && c.Place != to.Place && to.Since.After(c.Last)
		})
	}
	// The unknown VLAN is only good for an address without a better one.
	if len(keep) > 1 {
		delete(keep, 0)
	}
	// One that went quiet in a VLAN and then showed up in another has changed VLANs. One that's
	// in both, and is quiet in one now and then, has been in the other for longer.
	for vlan, c := range keep {
		for _, o := range best {
			if _, kept := keep[o.VLAN]; kept && !c.current && o.VLAN != c.VLAN && o.Since.After(c.Last) {
				delete(keep, vlan)
				break
			}
		}
	}
	var out []Location
	for _, vlan := range slices.Sorted(maps.Keys(keep)) {
		out = append(out, keep[vlan].Location)
	}
	return out
}

// Change is something worth telling about an address: that it's on another port now, or in
// another VLAN, or both.
type Change struct {
	From, To    Location
	Moved       bool
	VLANChanged bool
}

// Changes compares where an address was with where it is now. An address that was in two
// places and is now only in one of them hasn't moved. Neither has one that had been in the new
// place before it came to the old one: the switches are only known better now.
func Changes(was, now []Location) []Change {
	at := func(list []Location, p Place) bool {
		return slices.ContainsFunc(list, func(l Location) bool { return l.Place == p })
	}
	in := func(list []Location, vlan uint32) bool {
		return slices.ContainsFunc(list, func(l Location) bool { return l.VLAN == vlan })
	}
	var out []Change
	for _, from := range was {
		left, dropped := !at(now, from.Place), from.VLAN != 0 && !in(now, from.VLAN)
		if !left && !dropped {
			continue
		}
		// Where it went is where it has been since. If there are several, the one in the same VLAN
		// is the best guess, and then the newest.
		var to *Location
		for i := range now {
			l := &now[i]
			known := slices.ContainsFunc(was, func(o Location) bool { return o.VLAN == l.VLAN && o.Place == l.Place })
			if known && !l.Since.After(from.Last) || !l.Since.After(from.Since) || (l.Place == from.Place) == left {
				continue
			}
			if to == nil || l.VLAN == from.VLAN || to.VLAN != from.VLAN && l.Since.After(to.Since) {
				to = l
			}
		}
		if to == nil {
			continue
		}
		// It has moved once, also if it was in several VLANs.
		told := slices.ContainsFunc(out, func(o Change) bool { return o.Moved && o.From.Place == from.Place && o.To.Place == to.Place })
		c := Change{From: from, To: *to, Moved: left && !told, VLANChanged: dropped && to.VLAN != 0}
		if c.Moved || c.VLANChanged {
			out = append(out, c)
		}
	}
	return out
}
