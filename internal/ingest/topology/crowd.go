package topology

import (
	"maps"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// How many devices on a port mean that there's something in between, though nothing says that it's a switch. It takes
// ManyThere in two readings in a row. See Crowding for when it's over.
const (
	ManyThere = 8
	fewThere  = 4
	calmFor   = 24 * time.Hour
	// calmAtMost is how much of that the time between two readings can count for. If nobody could read the switch for a day,
	// nobody knows how many there were.
	calmAtMost = 3 * time.Hour
	// apart is how far apart two tables have been read at least that aren't from the same round. A switch that keeps a table for
	// each VLAN is asked for one after the other, which can take minutes for all of them.
	apart = time.Minute
)

// CrowdState says whether a port has many devices.
type CrowdState string

// The states. Maybe means that one reading had many, and the next one decides.
const (
	NoCrowd    CrowdState = ""
	MaybeCrowd CrowdState = "maybe"
	IsCrowd    CrowdState = "yes"
)

// Crowd is a state, and since when.
type Crowd struct {
	State CrowdState
	Since time.Time
	// Sure is when it was clear that it's one, whatever had been there before: at the first look at a switch, or when many
	// devices were back after the port had lost its link. Zero: neither has happened.
	Sure time.Time
}

// unsure says that a port has lost its link since it was clear that it's a crowd, so it can be something else now.
func (c Crowd) unsure(linkSince time.Time) bool {
	return c.State == IsCrowd && c.Since.Before(linkSince) && c.Sure.Before(linkSince)
}

// Settled says that a reading with this many devices on a port changes nothing about it, so nobody has to go through all the
// others. hasLink and linkSince are as for Crowding.
func (c Crowd) Settled(devices int, hasLink bool, linkSince time.Time) bool {
	switch {
	case c.State == NoCrowd:
		return devices < ManyThere
	case c.State == MaybeCrowd:
		return false
	case c.unsure(linkSince):
		return devices >= fewThere && devices < ManyThere
	}
	return hasLink || devices >= fewThere
}

// Reading is how many devices one round of reading had on a port.
type Reading struct {
	// At is when the round began, and Until when it was over.
	At, Until time.Time
	Devices   int
	// Unread are those that were in a table that couldn't be read in this round. Nobody knows whether they still are.
	Unread int
	// First says that it's a switch's first look, or as good as that: there's nothing to compare it with, so it doesn't take a
	// second one.
	First bool
	// Cut says that the port had no link since the reading before, so it can be something else now.
	Cut bool
}

// Crowding says whether a port is crowded after some readings, in order. was is what it was before all of them. hasLink says that
// the switch tells whether the port has a link, and linkSince is since when it has the one that it has now, or zero.
//
// Whatever is in between can only be taken away by pulling a cable. So once a port is a crowd, few devices alone don't end that:
// everybody may have gone home. It takes a loss of link, and fewer than four devices once an hour (Linger) has passed after it.
// Until then, they may only be on their way back. If the switch doesn't tell about links, it takes a day with few.
//
// from is when the link came back, if that ended it: whoever has been there since then was plugged in.
func Crowding(was Crowd, readings []Reading, hasLink bool, linkSince time.Time) (is Crowd, from time.Time) {
	is = was
	// calm is for how long there have been few by now.
	var calm time.Duration
	var last time.Time
	quiet := false
	unsure := len(readings) > 0 && !readings[0].At.Before(linkSince) && is.unsure(linkSince)
	for _, r := range readings {
		if r.Cut {
			if is.State == MaybeCrowd {
				is = Crowd{}
			}
			unsure = is.State == IsCrowd
		}
		many, few := r.Devices >= ManyThere, r.Devices+r.Unread < fewThere
		if few && quiet {
			calm += min(r.At.Sub(last), calmAtMost)
		} else if r.Devices >= fewThere {
			calm = 0
		}
		quiet, last = few, r.At
		switch {
		case is.State == NoCrowd && many && r.First:
			is, from = Crowd{State: IsCrowd, Since: r.At, Sure: r.At}, time.Time{}
		case is.State == NoCrowd && many:
			is, from = Crowd{State: MaybeCrowd, Since: r.At}, time.Time{}
		case is.State == MaybeCrowd && many:
			is.State = IsCrowd
		case is.State == MaybeCrowd && r.Devices+r.Unread < ManyThere:
			is = Crowd{}
		case is.State == IsCrowd && many && unsure:
			is.Sure, unsure = r.At, false
		case is.State == IsCrowd && few && unsure && r.At.Sub(linkSince) >= Linger:
			is, from, unsure = Crowd{}, linkSince, false
		case is.State == IsCrowd && few && !hasLink && calm >= calmFor:
			is, unsure = Crowd{}, false
		}
	}
	return is, from
}

// Poll identifies an observation within one switch's history.
type Poll struct {
	Table string
	At    time.Time
}

// Counts makes readings of the runs on a port, by when each of the device's tables was read, in order. All of the device's
// tables are grouped by the start of the reading. For older eyes a repeat or a gap over apart begins a new round. Only rounds that
// polled a table with runs on this port are kept. That keeps sparse trunk ports on slow per-VLAN switches in one round. One that
// couldn't be read has nothing to say, so what it had before is only noted. linkSince is when the port last got its link, or zero.
//
// beside is what another switch has had on the same LAG, if two share one. That's read at other times, so in each round of this
// one, it's whoever the other one had just then.
func Counts(runs, beside []TableRun, polls map[string][]time.Time, rounds map[Poll]time.Time, linkSince time.Time, first func(time.Time) bool) []Reading {
	type poll struct {
		at    time.Time
		table string
	}
	tables := map[string]bool{}
	for _, r := range runs {
		tables[r.Table] = true
	}
	var all []poll
	for table, times := range polls {
		for _, at := range times {
			all = append(all, poll{at, table})
		}
	}
	slices.SortFunc(all, func(a, b poll) int { return a.at.Compare(b.at) })
	var out []Reading
	in := map[string][]int{}      // the round that each table's polls are part of, in their order
	without := map[string][]int{} // the rounds that a table isn't in
	seenAny := map[string]bool{}  // tables seen in the current switch-wide round
	portSeen := map[string]bool{} // tables of this port seen in the current switch-wide round
	var lastAt, lastRound, portFrom, portUntil time.Time
	var portPolls []poll
	flush := func() {
		if len(portPolls) == 0 {
			return
		}
		n := len(out)
		out = append(out, Reading{At: portFrom, Until: portUntil, First: first(portFrom), Cut: n > 0 && out[n-1].At.Before(linkSince) && !portFrom.Before(linkSince)})
		for _, p := range portPolls {
			in[p.table] = append(in[p.table], n)
		}
		for table := range tables {
			if !portSeen[table] {
				without[table] = append(without[table], n)
			}
		}
		clear(portSeen)
		portPolls = portPolls[:0]
	}
	for _, p := range all {
		round := rounds[Poll{p.table, p.at}]
		split := !round.Equal(lastRound)
		if round.IsZero() && lastRound.IsZero() {
			split = seenAny[p.table] || p.at.Sub(lastAt) > apart
		}
		if len(seenAny) > 0 && split {
			flush()
			clear(seenAny)
		}
		seenAny[p.table], lastAt, lastRound = true, p.at, round
		if tables[p.table] || len(beside) > 0 {
			if len(portPolls) == 0 {
				portFrom = p.at
			}
			portUntil = p.at
			portSeen[p.table] = true
			portPolls = append(portPolls, p)
		}
	}
	flush()
	// Each address counts once in a round, whatever tables have it. The runs of one address come together for that.
	runs = slices.Clone(runs)
	if len(beside) > 0 && len(out) > 0 {
		const other = "\x00" // no table is called that
		polls = maps.Clone(polls)
		for i, r := range out {
			polls[other], in[other] = append(polls[other], r.At), append(in[other], i)
		}
		for _, r := range beside {
			if r.Open {
				// A peer can finish just before us. Pair its last observation with the first
				// round at or after it, never with every later round while the peer is silent.
				if i, _ := slices.BinarySearchFunc(polls[other], r.Last, time.Time.Compare); i < len(out) && out[i].At.Sub(r.Last) <= 5*time.Minute {
					r.Last = out[i].At
				}
			}
			r.Table = other
			runs = append(runs, r)
		}
	}
	slices.SortFunc(runs, func(a, b TableRun) int { return a.MAC.Compare(b.MAC) })
	diff := make([]int, len(out)+1)
	type span struct{ lo, hi int }
	var spans []span
	var counted, noted []int
	for address := 1; len(runs) > 0; address++ {
		n := 1
		for n < len(runs) && runs[n].MAC == runs[0].MAC {
			n++
		}
		// When every table of this address was read in every round, each run covers a contiguous stretch of rounds.
		// Counting with a difference array avoids walking every round for every address.
		allRead := true
		for _, r := range runs[:n] {
			if len(in[r.Table]) != len(out) || len(without[r.Table]) > 0 {
				allRead = false
				break
			}
		}
		if allRead {
			spans = spans[:0]
			for _, r := range runs[:n] {
				list := polls[r.Table]
				lo, _ := slices.BinarySearchFunc(list, r.First, time.Time.Compare)
				hi, found := slices.BinarySearchFunc(list, r.Last, time.Time.Compare)
				for found && hi < len(list) && !list[hi].After(r.Last) {
					hi++
				}
				if lo < hi {
					spans = append(spans, span{lo, hi})
				}
			}
			if len(spans) == 1 {
				diff[spans[0].lo]++
				diff[spans[0].hi]--
			} else if len(spans) > 1 {
				slices.SortFunc(spans, func(a, b span) int { return a.lo - b.lo })
				cur := spans[0]
				for _, s := range spans[1:] {
					if s.lo <= cur.hi {
						cur.hi = max(cur.hi, s.hi)
					} else {
						diff[cur.lo]++
						diff[cur.hi]--
						cur = s
					}
				}
				diff[cur.lo]++
				diff[cur.hi]--
			}
			runs = runs[n:]
			continue
		}
		if counted == nil {
			counted, noted = make([]int, len(out)), make([]int, len(out))
		}
		for _, r := range runs[:n] {
			list := polls[r.Table]
			for i, _ := slices.BinarySearchFunc(list, r.First, time.Time.Compare); i < len(list) && !list[i].After(r.Last); i++ {
				if at := in[r.Table][i]; counted[at] != address {
					counted[at] = address
					out[at].Devices++
				}
			}
		}
		for _, r := range runs[:n] {
			list := without[r.Table]
			i, _ := slices.BinarySearchFunc(list, r.First, func(n int, at time.Time) int { return out[n].At.Compare(at) })
			for ; i < len(list) && (r.Open || !out[list[i]].At.After(r.Last)); i++ {
				if at := list[i]; counted[at] != address && noted[at] != address {
					noted[at] = address
					out[at].Unread++
				}
			}
		}
		runs = runs[n:]
	}
	acc := 0
	for i := range out {
		acc += diff[i]
		out[i].Devices += acc
	}
	return out
}

// TableRun is a span in which one of a device's tables had an address on a port.
type TableRun struct {
	Table string
	MAC   identity.MAC
	Span
	// Open says that the newest reading of the table had it.
	Open bool
}

// CountsAsOne says whether an address speaks for a machine of its own. Those that somebody has made up don't: they can be
// containers, or phones on an access point. Neither do the guests of a hypervisor.
func CountsAsOne(m identity.MAC) bool { return m[0]&2 == 0 && !identity.IsGuest(m) }
