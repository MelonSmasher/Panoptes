package hardware

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Known is a device that has been read before, as it was at its last reading.
type Known struct {
	ID string
	Answer
	// Signed says that all of it was signed. What a device says over SNMPv2c anybody can have said in its place.
	Signed bool
	// Read is when it last answered at its address, and Failed when an eye that gets there has last found nobody at all. An
	// eye that's off, or can't get there, hasn't looked. Somebody who turns down the login isn't nobody, and while an
	// address is contested, silence says nothing.
	Read, Failed time.Time
	// Refused is when somebody has last answered at its address who isn't it, or who turns down the login. That isn't
	// signed, so it only says that somebody is there.
	Refused time.Time
	// Replaced says that an eye in its network has seen another MAC address at its address for a while, uncontested, and
	// none of its own.
	Replaced bool
	// Silent is on how many days since Read an eye has tried in vain.
	Silent int
	// Displaced says that other hardware has signed at its address, so it isn't there. An outage, another engine ID or a
	// table that's missing don't say that.
	Displaced bool
	// Out says that somebody has taken it out of service.
	Out bool
	// Here is the part of it that answers at its address now, if it's a stack that has split. nil: all of it does, or
	// nothing.
	Here *Facts
}

// Found is what answered at an address where nothing is read yet.
type Found struct {
	Answer
	// Read is when it first said so. A known device that has answered at its own address since is another one, or the same
	// one at two addresses, however long it's silent after that.
	Read time.Time
	// Others are what else has answered elsewhere and has no place yet, those that answered before this one first. Before
	// says how many of them that are.
	Others []Facts
	Before int
	// Split is when somebody has first noticed that a stack has split of which this is a part. Zero: with this reading.
	Split time.Time
	// Waits is when the same one has first answered at this address, if that was in an earlier try. It only counts for how long a
	// part of a stack has waited.
	Waits time.Time
	// Looked says that everything that a stack can have split into has been looked for: a full round of the discovery
	// message has gone out since, and was waited for. Until then, no part gets the history.
	Looked bool
}

// Place is which device it is.
type Place int

const (
	// Waiting means that it takes a while to know: a device that it could be may have moved, or answer at both places.
	Waiting Place = iota
	// New means that it's none of those that are known.
	New
	// Moved means that it's a known device, which isn't at its old address any more.
	Moved
	// AlsoAt means that a known device has this address too, and says so itself.
	AlsoAt
	// OutOfService means that it's a known device that somebody has taken out of service.
	OutOfService
	// Doubtful means that it could be a known device, and only a person can say.
	Doubtful
)

func (p Place) String() string {
	return []string{"waiting", "new", "moved", "also here", "out of service", "doubtful"}[p]
}

// goneAfter is how long a device has to be silent at its old address before it can have moved. Its tables are read
// at least every quarter of an hour.
const goneAfter = 20 * time.Minute

// askedLately is how old it can be that nobody was at the old address. What doesn't answer is asked every half an hour, so
// that's two rounds. If its eye is off after that, or may not look there any more, it isn't silence: it can be running.
const askedLately = 70 * time.Minute

const (
	// silentDays is on how many days an eye has to find nobody at the old address of a device that lists no addresses at
	// all, before that has moved without anybody having said so.
	silentDays = 7
	// PartAlone is how long a part of a stack waits if nobody can look for the rest. Then it's a device of its own.
	PartAlone = 48 * time.Hour
	// SplitFor is how long at least nobody gets the history of a stack that has split, unless half of it is still at its old
	// address: what's off can come back.
	SplitFor = 24 * time.Hour
)

// These are for people, in words that end without a period.
const (
	reasonUnsigned  = "it looks like %s, which is read over SNMPv2c, where anybody can say anything"
	reasonBoth      = "it looks like %s, which still answers at its own address, and doesn't say that this is one of its addresses. It can be a second address of it, a host that passes on what it's asked, or a copy of it"
	reasonUnclear   = "it has something in common with %s, and not enough to say whether it's the same"
	reasonSeveral   = "it looks like more than one device that's known, and one of them is %s"
	reasonNotListed = "it looks like %s, and says itself that it has other addresses, and not this one. Maybe it's behind something that passes questions on"
	reasonSomebody  = "it looks like %s, and somebody is at that one's address who turns down the login, or is another engine. Nobody can say whether that's the same device"
	reasonTwins     = "it looks like %s, and both have answered, so they were two. Something else is at that one's address now, and nobody can say whether this is that one or the other"
	reasonNotAtHome = "it looks like %s, which never said itself that it has the address where it's read. Maybe something passes questions on to it there, so nobody can say whether it has moved"
	reasonHere      = "it's at the address of %s, and says too little about its hardware to tell whether it's still that one"
	reasonNoList    = "it looks like %s, which doesn't say which addresses it has. If nobody says otherwise, it has moved here once nobody was at its old address for 7 days"
)

// An Index finds the few known devices that something can be. Comparing it with all of them takes long if there are thousands.
type Index struct {
	all              []Known
	serials, engines map[string][]int
	ports            map[identity.MAC][]int
	at               map[place][]int
}

type place struct {
	space string
	ip    netip.Addr
}

// NewIndex makes one of known devices, which mustn't change after that.
func NewIndex(all []Known) *Index {
	x := &Index{all: all, serials: map[string][]int{}, engines: map[string][]int{}, ports: map[identity.MAC][]int{}, at: map[place][]int{}}
	for i := range all {
		k := &all[i]
		for _, s := range k.Serials {
			x.serials[s] = append(x.serials[s], i)
		}
		for _, m := range own(k.Ports) { // the others are made up, and many can have the same
			x.ports[m] = append(x.ports[m], i)
		}
		if k.Engine != "" {
			x.engines[k.Engine] = append(x.engines[k.Engine], i)
		}
		x.at[place{k.Space, k.At}] = append(x.at[place{k.Space, k.At}], i)
	}
	return x
}

// Near returns those that Who can find for something, in the same order: they have a serial number, a port or the engine ID in common with
// it, or its address. Who says the same with them as with all.
func (x *Index) Near(f Found) []Known {
	near := map[int]bool{}
	add := func(list []int) {
		for _, i := range list {
			near[i] = true
		}
	}
	for _, s := range f.Serials {
		add(x.serials[s])
	}
	for _, m := range f.Ports {
		add(x.ports[m])
	}
	if f.Engine != "" {
		add(x.engines[f.Engine])
	}
	add(x.at[place{f.Space, f.At}])
	var out []Known
	for _, i := range slices.Sorted(maps.Keys(near)) {
		out = append(out, x.all[i])
	}
	return out
}

// StackStarts is how long the switches of a stack can take to start, one after the other. Until then, what's missing says
// nothing.
const StackStarts = 10 * time.Minute

// Wait is how long it takes at most until it's decided whether other hardware is where somebody has set a device by hand. An eye reads what a device is made of
// again right after a start, and only believes after half an hour that a part is gone. See madeOf.believes in internal/snmp.
const Wait = time.Hour

// Starting returns a known device whose chassis number something has said that had only just started, and that didn't look
// like all of it. at is when it said so. It can be a stack whose other switches weren't there yet, with another master, and
// so with a MAC address that nobody knows. Nothing follows from that. It has to be asked again.
func Starting(f Found, all []Known, at time.Time) (who string, is bool) {
	if f.Started.IsZero() || at.Sub(f.Started) >= StackStarts {
		return "", false
	}
	for i := range all {
		k := &all[i]
		n := 0
		for _, s := range k.Serials {
			if slices.Contains(f.Serials, s) {
				n++
			}
		}
		if !k.Out && n > 0 && (n < len(k.Serials) || Compare(k.Facts, f.Facts) != Same) {
			return k.ID, true
		}
	}
	return "", false
}

// Who says which device was found at an address, by its hardware and by who still answers elsewhere. why is for people,
// with %s for the name of the device that it's about, if it's Doubtful.
//
// Nothing goes by the engine ID alone: it comes along with a configuration. It never makes two devices one, but two that
// have it and say too little about their hardware aren't taken for two different ones either.
func Who(f Found, all []Known, now time.Time) (place Place, who, why string) {
	type match struct {
		*Known
		made Verdict
	}
	var same, unclear []match
	for i := range all {
		k := &all[i]
		home, made := k.At == f.At && k.Space == f.Space, Compare(k.Facts, f.Facts)
		if home {
			made = CompareHere(k.Facts, f.Facts)
		}
		switch {
		case made == Another:
			// Even with the same engine that started at the same moment: hardware wins.
		case made == Same:
			same = append(same, match{k, made})
		case home && !k.Out && !k.Displaced:
			return Doubtful, k.ID, reasonHere
		case k.Shares(f.Facts) || k.Engine != "" && k.Engine == f.Engine:
			unclear = append(unclear, match{k, made})
		}
	}
	// Whoever answers at another address right now, and doesn't look like this one, is another one.
	unclear = slices.DeleteFunc(unclear, func(m match) bool {
		v, _ := Together(m.Answer, f.Answer)
		return m.alive(f) && v == Another
	})
	switch {
	case len(same) == 0 && len(unclear) == 0:
		return New, "", ""
	case len(same) == 0:
		if m := unclear[0]; !m.alive(f) && !m.gone(now) {
			return Waiting, m.ID, ""
		}
		return Doubtful, unclear[0].ID, reasonUnclear
	case len(same) > 1:
		// A stack that's together again, say. Those that aren't in use don't stand in the way of one that is.
		if used := slices.DeleteFunc(slices.Clone(same), func(m match) bool { return m.Out }); len(used) == 1 {
			same = used
		} else {
			return Doubtful, same[0].ID, reasonSeveral
		}
	}
	k := same[0]
	part, known := k.HasPart(f.Facts)
	switch {
	case k.Out:
		return OutOfService, k.ID, ""
	case !k.Signed:
		return Doubtful, k.ID, reasonUnsigned
	case k.At == f.At && k.Space == f.Space && !k.LessThanHalf(f.Facts):
		// It's looked at anew where it was read all along, and at least half of it is there: a stack whose master has failed,
		// say. Nobody else has that address, so nothing has to be waited for.
		return Moved, k.ID, ""
	case k.Here == nil && k.PartOnly(f.Facts) && k.alive(f) && !k.together(f):
		// The whole answers where it is, and this one has only some of it: a switch that was taken out of a stack, or one that
		// shares an extender with another one.
		return New, "", ""
	case part && now.Sub(f.split()) < SplitFor:
		return Waiting, k.ID, ""
	case part && !known || k.PartOnly(f.Facts):
		// Whoever answers at its own address is the part itself, so there's no silence to wait for.
		home := k.At == f.At && k.Space == f.Space
		keeps, sure := k.keeps(f, home)
		switch {
		case f.Looked && (home || k.gone(now)) && sure:
			switch {
			case !keeps:
				return New, "", ""
			case home:
				return Moved, k.ID, ""
			}
			return k.moved(f)
		case now.Sub(f.Since()) >= PartAlone:
			// Nobody can look where the rest was. That may well be running, so this one has no claim to the history.
			return New, "", ""
		}
		return Waiting, k.ID, ""
	case k.At == f.At && k.Space == f.Space:
		// It was looked at anew where it was read all along, and it's the same.
		return Moved, k.ID, ""
	case k.alive(f):
		// Whatever the new one says of itself, somebody who has the login can have copied: serial numbers, ports and the
		// engine ID. So it's up to what still answers at the old address.
		v, both := Together(k.Answer, f.Answer)
		switch {
		case v == Same && both:
			return AlsoAt, k.ID, ""
		case !slices.Contains(k.Own, k.At) && slices.Contains(k.Own, f.At) && slices.Contains(f.Own, f.At):
			// That one has said itself, at the old address, that it has this one, and not the old one. So a host was read there
			// that passes on what it's asked.
			return Moved, k.ID, ""
		}
		return Doubtful, k.ID, reasonBoth
	case k.Displaced && !k.Read.Before(f.Read):
		// Something else is there now, but this one had answered here before that, while that one still did.
		return Doubtful, k.ID, reasonTwins
	case k.gone(now):
		return k.moved(f)
	case k.Refused.After(k.Read) && k.Refused.After(k.Failed) && now.Sub(k.Refused) <= askedLately && now.Sub(k.Read) >= goneAfter:
		return Doubtful, k.ID, reasonSomebody
	}
	return Waiting, k.ID, ""
}

// moved is for a device that isn't at its old address any more. It's only at the new one by its own word: a host that
// passes on what it's asked looks just like it, and can keep us from the device itself for as long as it likes.
func (k *Known) moved(f Found) (Place, string, string) {
	switch {
	case len(k.Own) > 0 && !slices.Contains(k.Own, k.At) && !slices.Contains(k.Own, f.At):
		return Doubtful, k.ID, reasonNotAtHome
	case slices.Contains(f.Own, f.At):
		return Moved, k.ID, ""
	case len(f.Own) > 0:
		return Doubtful, k.ID, reasonNotListed
	case k.Displaced || k.Silent >= silentDays:
		return Moved, k.ID, "" // it can't say so, and something else has signed at its old address, or nobody was there
	}
	return Doubtful, k.ID, reasonNoList
}

// together says that both answers are of one device, as far as anybody can tell.
func (k *Known) together(f Found) bool {
	v, _ := Together(k.Answer, f.Answer)
	return v == Same
}

// alive says that it answers at its own address too, now that something has answered elsewhere.
func (k *Known) alive(f Found) bool { return !k.Displaced && !k.Out && !k.Read.Before(f.Read) }

// gone says that it isn't at its address any more: something else has signed there, or has been seen there, or nobody has
// answered for a while, and still doesn't.
func (k *Known) gone(now time.Time) bool {
	return k.Out || k.Displaced || k.Replaced || k.Failed.After(k.Read) && k.Failed.After(k.Refused) && now.Sub(k.Failed) <= askedLately && now.Sub(k.Read) >= goneAfter
}

// Shares says that they have a chassis or a port in common.
func (a Facts) Shares(f Facts) bool {
	ports, _ := inCommon(own(a.Ports), own(f.Ports))
	return ports > 0 || slices.ContainsFunc(a.Serials, func(s string) bool { return slices.Contains(f.Serials, s) })
}

// Since is since when it has waited here, over all its tries.
func (f Found) Since() time.Time {
	if !f.Waits.IsZero() && f.Waits.Before(f.Read) {
		return f.Waits
	}
	return f.Read
}

func (f Found) split() time.Time {
	if f.Split.IsZero() || f.Since().Before(f.Split) {
		return f.Since()
	}
	return f.Split
}

// parts is how much of a device is in something else, and of how much. Of a stack, only chassis count: its switches don't
// all have equally many ports. known is false as long as those of the other one haven't been read.
func (a Facts) parts(f Facts) (n, of int, known bool) {
	if len(a.Serials) > 1 {
		for _, s := range a.Serials {
			if slices.Contains(f.Serials, s) {
				n++
			}
		}
		return n, len(a.Serials), len(f.Serials) > 0
	}
	n, _ = inCommon(own(a.Ports), own(f.Ports))
	of, _ = inCommon(own(a.Ports), own(a.Ports))
	return n, of, n > 0
}

// Comparable says whether two readings have anything that can be compared: a serial number of each, or a port of each.
// If not, they don't contradict each other, and there's only more to read.
func Comparable(a, b Facts) bool {
	return len(a.Serials) > 0 && len(b.Serials) > 0 || !TellsNothing(a.Ports) && !TellsNothing(b.Ports)
}

// HasPart says that this is some of a stack, and not all of it. known is false if it's surely some of it, and not known yet
// how many of its chassis.
func (a Facts) HasPart(f Facts) (is, known bool) {
	if len(a.Serials) < 2 {
		return false, true
	}
	if n, of, known := a.parts(f); known {
		return n > 0 && n < of, true
	}
	ports, _ := inCommon(own(a.Ports), own(f.Ports))
	all, _ := inCommon(own(a.Ports), own(a.Ports))
	return ports > 0 && ports < all, false
}

// MayBePart says that Who goes by what else has answered, and by whether everything was looked for, if it compares this with something.
func (k *Known) MayBePart(f Facts) bool {
	part, _ := k.HasPart(f)
	return part || k.PartOnly(f)
}

// PartOnly says that this is at most half of what's known as one device. More than half is always the larger part.
func (a Facts) PartOnly(f Facts) bool {
	n, of, known := a.parts(f)
	return known && n > 0 && 2*n <= of
}

// LessThanHalf says that something larger than this can be elsewhere. If a stack's part hasn't said its serial numbers,
// that goes by its ports for now.
func (a Facts) LessThanHalf(f Facts) bool {
	if n, of, known := a.parts(f); known {
		return n > 0 && 2*n < of
	}
	n, _ := inCommon(own(a.Ports), own(f.Ports))
	of, _ := inCommon(own(a.Ports), own(a.Ports))
	return n > 0 && 2*n < of
}

// keeps says whether the history of a stack that has split goes on with this part: it's the largest. Of two that are
// equally large, it's the one at the old address, and if neither is there, the one that answered first. sure is false as
// long as a part hasn't said which chassis it has. home says that it's the part at the old address itself.
func (k *Known) keeps(f Found, home bool) (is, sure bool) {
	mine, _, sure := k.parts(f.Facts)
	is = true
	compare := func(o Facts, before bool) {
		if part, _ := k.HasPart(o); !part {
			return
		}
		n, _, known := k.parts(o)
		sure = sure && known
		is = is && (n < mine || n == mine && (home || !before))
	}
	if home {
		// What's known of the part at its address is this one.
	} else if k.Here != nil {
		compare(*k.Here, true)
	} else if k.alive(f) {
		return false, true // the rest of it is where it was, or it's a copy of the numbers of one that never split
	}
	for i, o := range f.Others {
		compare(o, i < f.Before)
	}
	return is, sure
}

// KeepsHere says the same of the part that answers at the old address. Only a larger one elsewhere is before it. It's
// also false as long as a part hasn't said which chassis it has.
func (k *Known) KeepsHere(elsewhere []Facts) bool {
	mine, _, known := k.parts(*k.Here)
	return known && !slices.ContainsFunc(elsewhere, func(o Facts) bool {
		part, _ := k.HasPart(o)
		n, _, known := k.parts(o)
		return part && (!known || n > mine)
	})
}
