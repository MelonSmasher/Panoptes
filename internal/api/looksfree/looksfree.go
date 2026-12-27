// Package looksfree says of an address that it looks free: for a month, eyes have asked there again and again, whoever could
// know of somebody was asked too, and there was no sign of anybody.
//
// Nobody can see what's switched off, so an address that looks free can still be somebody's. Everything here leans the
// other way: what isn't known counts against it. Nothing else in Panoptes may use this answer. Presence, scans and "What if I
// pull this?" have rules of their own.
package looksfree

import (
	"math"
	"net/netip"
	"slices"
	"time"
)

const (
	// Days is how many days have to count, and AfterGap how many of them since the last gap of more than MostGap days.
	Days, AfterGap, MostGap = 30, 7, 3
	// quarters is in how many of a day's four quarters, in UTC, a complete sweep has to have ended. So nobody is missed
	// who's there for twelve hours at a time.
	quarters = 3
	// Of ten addresses that answered on a day, the routers have to list eight, if there were at least three.
	listedOfTen, leastListed = 8, 3
	// hiddenHosts are so many that a range counts as one that keeps an eye from others, if they're also one in ten of
	// those that the routers list. A single one only speaks for its own address, which a router lists.
	hiddenHosts, hiddenOneIn = 3, 10
	// reachLasts is how long it holds that somebody has said that all devices here can reach each other, dhcpLasts is how
	// long a DHCP declaration holds (at most a year, strictly less than the 400 days of kept history), and leastOthers is
	// how many have to answer besides the gateway on each day that counts by it.
	reachLasts, dhcpLasts, leastOthers = 90 * 24 * time.Hour, 365 * 24 * time.Hour, 3
	// SampleSize is the cap used by ingest when storing a day's smallest MAC hashes (KMV sample).
	SampleSize = 64
)

// A Day is a day in UTC, counted from 1970.
type Day int

// DayOf returns the day that a time is on.
func DayOf(t time.Time) Day { return Day(t.Unix() / 86400) }

// A Lack is why an address, or a whole range, doesn't look free. The zero value is none.
type Lack string

// These are about the range, in the order in which they're looked at.
const (
	NoNetwork       Lack = "no_network"        // it isn't in a network that an eye or a router has an interface in, or it's its first or last address
	DHCPUnknown     Lack = "dhcp_unknown"      // nobody has said which part DHCP gives out
	DHCPOutdated    Lack = "dhcp_outdated"     // since somebody said it, DHCP gave out others, an unknown server turned up, or it's another network now
	RouterUnread    Lack = "router_unread"     // a router of the network isn't read, so it can't be asked whom it knows
	RouterStartless Lack = "router_startless"  // a router doesn't say when it started, so its cache could have been emptied
	RouterOther     Lack = "router_other"      // the routers list too few of those that answer, so there's another one
	RouterUntested  Lack = "router_untested"   // too few answer to tell whether the routers list everybody
	KeptApart       Lack = "kept_apart"        // the eye doesn't get to others who are there
	NobodySaysReach Lack = "nobody_says_reach" // no router can tell whether that's so, and nobody has said that it isn't
	NotLookedAt     Lack = "not_looked_at"     // nobody has gone through it since yesterday
	TooFewDays      Lack = "too_few_days"
	DHCPOther       Lack = "dhcp_other" // only the servers' own lists say it, and another one that's known there hasn't said everything lately
)

// These are about a single address.
const (
	Sign    Lack = "sign"     // there was a sign of somebody on these days
	LeftOut Lack = "left_out" // it's left out when the range is looked at
)

// Swept is what an eye did in a network on a day, by one method.
type Swept struct {
	On  Day
	Net netip.Prefix
	// Hours are those in which a complete sweep (taking at most an hour) ended while nothing answered for others: bit 0 is from midnight.
	Hours   uint32
	Skipped []netip.Prefix
	// Where the eye was, its gateways, and a sample of who answered, to tell whether it's still the same network.
	Places   []string
	Gateways []string
	Sample   []int32
	// Others is how many answered besides the gateway.
	Others int
}

// Router is one cache (a router and one of its contexts) whose entries are read.
type Router struct {
	// Read are the hours of each day in which this cache was read in full, and Told those in which it said of dynamic
	// IPv4 entries that it had just reached them.
	Read, Told map[Day]uint32
	// Starts are when the router started, the oldest first. Without any, nobody knows.
	Starts []time.Time
}

// Coverage is how many addresses answered an eye in one real network on a day, and how many of them the routers listed.
type Coverage struct {
	Answered, Known int
}

// Eye is one that has the range, with whoever can know of somebody there besides it.
type Eye struct {
	// Attached is whether it's in the network itself. Otherwise it only gets there through a router.
	Attached bool
	// Ranges are this eye's configured prefixes overlapping the range. An eye covering an address still counts even with no sweeps.
	Ranges  []netip.Prefix
	Sweeps  []Swept // the newest first
	history History[Swept]
	// Routers are the caches of the network that are read, and Unread whether there are others.
	Routers []Router
	Unread  bool
	// Coverage is, for each real network and day, how many addresses answered the eye and how many of them the routers list.
	Coverage map[netip.Prefix]map[Day]Coverage
	// Hidden are the days on which hosts were last seen that a router reaches and that don't answer the eye, and Listed is
	// how many the routers have listed in the last month.
	Hidden []Day
	Listed int
}

func (e *Eye) covers(ip netip.Addr) bool {
	if len(e.Ranges) > 0 {
		return slices.ContainsFunc(e.Ranges, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	return len(e.Sweeps) == 0 || slices.ContainsFunc(e.history.At(ip, e.Sweeps), func(s Swept) bool { return s.Net.Contains(ip) })
}

func (e *Eye) coverage(net netip.Prefix, on Day) Coverage {
	return e.Coverage[net.Masked()][on]
}

// Said is something that a person has said about a range.
type Said struct{ At time.Time }

// DHCP is which part of a range is given out, as somebody has said.
type DHCP struct {
	Said
	// Rogue is when an unknown DHCP server was last heard, and Outside when an address was last given out that isn't in
	// the part. Zero: never.
	Rogue   time.Time
	Outside Day
}

// Range is all that's known about a range.
type Range struct {
	Now time.Time
	// Networks are those that an interface of an eye or a router is in.
	Networks []netip.Prefix
	Eyes     []Eye
	DHCP     *DHCP
	// Lists are what DHCP servers say themselves. It counts where nobody's word does.
	Lists []List
	// Reach is that somebody has said that all devices here can reach each other. Nil: nobody has.
	Reach *Said
}

// Verdict is whether an address looks free.
type Verdict struct {
	Free bool
	// Since is the first of the days that count, and Count how many there are.
	Since Day
	Count int
	// ReliedOnReach is true if any counted day relied on Range.Reach instead of a router saying whom it reaches.
	ReliedOnReach bool
	Lacks         []Lack
}

// Address says whether an address looks free. sign is the last day with a sign of anybody there, of any kind, or 0.
func (r *Range) Address(ip netip.Addr, sign Day) Verdict {
	v := Verdict{Count: Days}
	lack := func(l Lack) {
		if !slices.Contains(v.Lacks, l) {
			v.Lacks = append(v.Lacks, l)
		}
	}
	if !r.InNetwork(ip) {
		lack(NoNetwork)
	}
	var looked bool
	var w word
	for i := range r.Eyes {
		e := &r.Eyes[i]
		if !e.covers(ip) {
			continue
		}
		looked = true
		c := r.count(e, ip)
		for _, l := range c.lacks {
			lack(l)
		}
		v.Count = min(v.Count, c.days)
		if v.Since == 0 || (c.since > 0 && c.since < v.Since) {
			v.Since = c.since
		}
		w.add(r, c)
		if c.usedWord {
			v.ReliedOnReach = true
		}
	}
	if !looked {
		lack(NotLookedAt)
		v.Count = 0
	}
	if l := w.lack(r); l != "" {
		if l = r.listed(ip, l); l != "" {
			lack(l)
		}
	}
	if v.Since > 0 && sign >= v.Since {
		lack(Sign)
	}
	v.Free = len(v.Lacks) == 0
	return v
}

// word is whether what somebody has said about DHCP still counts, by what the eyes have seen since.
type word struct {
	moved      Day // since when it's been this network, for any of the eyes
	unanchored bool
}

func (w *word) add(r *Range, c counted) {
	w.moved = max(w.moved, c.moved)
	w.unanchored = w.unanchored || r.DHCP != nil && !c.anchored(DayOf(r.DHCP.At))
}

func (w word) lack(r *Range) Lack {
	switch d := r.DHCP; {
	case d == nil:
		return DHCPUnknown
	case w.unanchored || r.Now.Sub(d.At) > dhcpLasts || d.Rogue.After(d.At) || (d.Outside > 0 && d.Outside >= DayOf(d.At)) || (w.moved > 0 && w.moved >= DayOf(d.At)):
		return DHCPOutdated
	}
	return ""
}

// WordCounts is whether somebody has said what DHCP gives out there, and that still counts.
func (r *Range) WordCounts(ip netip.Addr) bool {
	if r.DHCP == nil {
		return false
	}
	var w word
	for i := range r.Eyes {
		if e := &r.Eyes[i]; e.covers(ip) {
			w.add(r, r.count(e, ip))
		}
	}
	return w.lack(r) == ""
}

// Edge is whether an address is the first or last address of any containing network that has them (smaller than /31).
func (r *Range) Edge(ip netip.Addr) bool {
	return slices.ContainsFunc(r.Networks, func(p netip.Prefix) bool {
		p = p.Masked()
		return p.Bits() < 31 && p.Contains(ip) && (ip == p.Addr() || !p.Contains(ip.Next()))
	})
}

// InNetwork is whether an address is one that a host can have in a network that exists.
func (r *Range) InNetwork(ip netip.Addr) bool {
	if r.Edge(ip) {
		return false
	}
	return slices.ContainsFunc(r.Networks, func(p netip.Prefix) bool {
		p = p.Masked()
		return p.Bits() <= 30 && p.Contains(ip)
	})
}

type counted struct {
	days           int
	since          Day
	moved          Day
	gwMoved        Day
	usedWord       bool
	attached       bool
	hasSweep       bool
	earliestPlace  Day
	earliestSample Day
	lacks          []Lack
}

// anchored reports whether this eye's kept sweep history has a comparable sweep (with a place, and for attached eyes
// a host sample) from before day d, so that network continuity across a declaration on day d can be checked. An eye
// with no sweeps at all is already rejected by NotLookedAt / TooFewDays.
func (c counted) anchored(d Day) bool {
	if !c.hasSweep {
		return true
	}
	if c.earliestPlace == 0 || c.earliestPlace >= d {
		return false
	}
	if c.attached && (c.earliestSample == 0 || c.earliestSample >= d) {
		return false
	}
	return true
}

// count goes back through the days on which an eye went through the network, until there are enough that count, and keeps
// scanning older days for network or gateway changes that invalidate earlier declarations.
func (r *Range) count(e *Eye, ip netip.Addr) counted {
	today := DayOf(r.Now)
	out := counted{attached: e.Attached}
	lack := func(l Lack) {
		if !slices.Contains(out.lacks, l) {
			out.lacks = append(out.lacks, l)
		}
	}
	byWord, validWord, why := r.howReached(e)
	if why != "" {
		lack(why)
	}
	if !e.Attached && e.Unread {
		lack(RouterUnread)
	}
	if !e.Attached && slices.ContainsFunc(e.Routers, func(x Router) bool { return len(x.Starts) == 0 }) {
		lack(RouterStartless)
	}

	var last Day // the one that counted before, which is later
	var newerPlaces []string
	var newerPlaceOn Day
	var newerSample []int32
	var newerSampleOn Day
	var newerGW []string
	var newerGWOn Day
	var newest Day    // the last one that counts
	var swept Day     // the last one on which it was gone through at all
	sinceGap := 0     // how many count since the last long gap, or -1 if there was one that's settled
	excluded := false // whether it was left out lately
	sawUntested := false
	stopCounting := false
	sweeps := e.history.At(ip, e.Sweeps)
	for i := range sweeps {
		s := &sweeps[i]
		if !s.Net.Contains(ip) {
			continue
		}
		out.hasSweep = true
		if len(s.Places) > 0 && (out.earliestPlace == 0 || s.On < out.earliestPlace) {
			out.earliestPlace = s.On
		}
		if len(s.Sample) > 0 && (out.earliestSample == 0 || s.On < out.earliestSample) {
			out.earliestSample = s.On
		}
		if out.moved == 0 {
			var movedOn Day
			if len(newerPlaces) > 0 && len(s.Places) > 0 && !slices.Equal(s.Places, newerPlaces) {
				movedOn = max(movedOn, newerPlaceOn)
			}
			if len(newerSample) > 0 && len(s.Sample) > 0 && !sameSample(s.Sample, newerSample) {
				movedOn = max(movedOn, newerSampleOn)
			}
			if movedOn > 0 {
				out.moved = movedOn
				stopCounting = true // it was another network before
			}
		}
		if out.gwMoved == 0 && len(newerGW) > 0 && len(s.Gateways) > 0 && !slices.Equal(s.Gateways, newerGW) {
			out.gwMoved = newerGWOn
		}
		// Days without a place, sample, or gateway say nothing about that field, so keep the later day's date.
		if len(s.Places) > 0 {
			newerPlaces, newerPlaceOn = s.Places, s.On
		}
		if len(s.Sample) > 0 {
			newerSample, newerSampleOn = s.Sample, s.On
		}
		if len(s.Gateways) > 0 {
			newerGW, newerGWOn = s.Gateways, s.On
		}
		if stopCounting {
			continue
		}
		if s.On == last {
			continue
		}
		if slices.ContainsFunc(s.Skipped, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			excluded = excluded || newest == 0
			continue
		}
		if s.Hours != 0 {
			swept = max(swept, s.On)
		}
		hours, dayWord, l := r.usable(e, s, ip, byWord, validWord)
		if l == RouterUntested {
			if s.On >= today-Day(Days) {
				sawUntested = true
			}
		} else if l != "" && s.On >= today-Day(Days) {
			lack(l)
		}
		if inQuarters(hours) < quarters {
			continue
		}
		if last != 0 && last-s.On-1 > MostGap && sinceGap >= 0 {
			if sinceGap < AfterGap {
				stopCounting = true
				continue
			}
			sinceGap = -1
		}
		if newest == 0 {
			newest = s.On
		}
		last, out.since = s.On, s.On
		out.usedWord = out.usedWord || dayWord
		if out.days++; sinceGap >= 0 {
			sinceGap++
		}
		if out.days == Days {
			stopCounting = true
		}
	}
	switch {
	case excluded:
		lack(LeftOut)
	case swept < today-1:
		lack(NotLookedAt)
	case newest < today-1:
		// Somebody looked, but not well enough. After a long gap, some have to come in any case.
		if out.days = min(out.days, Days-1); today-newest-1 > MostGap {
			out.days = min(out.days, Days-AfterGap)
		}
	}
	if out.days < Days {
		if sawUntested {
			lack(RouterUntested)
		}
		lack(TooFewDays)
	}
	if (byWord || out.usedWord) && r.Reach != nil && (!out.anchored(DayOf(r.Reach.At)) || (out.moved > 0 && out.moved >= DayOf(r.Reach.At)) || (out.gwMoved > 0 && out.gwMoved >= DayOf(r.Reach.At))) {
		lack(NobodySaysReach)
	}
	return out
}

// howReached is whether an eye gets to everybody in its own network. If the routers can't tell now, byWord is true.
// validWord is whether Range.Reach is fresh and uncontradicted by hidden hosts, so it can also stand in for pre-upgrade
// days before the routers began reporting reachability.
func (r *Range) howReached(e *Eye) (byWord, validWord bool, why Lack) {
	if !e.Attached {
		return false, false, ""
	}
	today := DayOf(r.Now)
	lately := 0
	for _, d := range e.Hidden {
		if d >= today-Day(Days) {
			lately++
		}
	}
	if lately >= hiddenHosts && lately*hiddenOneIn >= e.Listed {
		return false, false, KeptApart
	}
	validWord = r.Reach != nil && r.Now.Sub(r.Reach.At) <= reachLasts && lately == 0
	// All routers have to be able to tell, and to go on doing so.
	tells := len(e.Routers) > 0 && !e.Unread
	for _, x := range e.Routers {
		tells = tells && (x.Told[today] != 0 || x.Told[today-1] != 0)
	}
	if tells {
		return false, validWord, ""
	}
	if !validWord {
		return true, false, NobodySaysReach
	}
	return true, true, ""
}

// usable returns the hours of a day in which a sweep counts, and whether that day relied on Range.Reach. Behind a router,
// a sweep only counts if every router was read in the hour after it ended, and hadn't started since the hour before it
// ended (a sweep taking longer than an hour is excluded at ingest): the router asks for each host then, so whoever is there
// is in its cache. That an address isn't listed says nothing otherwise.
func (r *Range) usable(e *Eye, s *Swept, ip netip.Addr, byWord, validWord bool) (hours uint32, usedWord bool, why Lack) {
	hours = s.Hours
	if e.Attached {
		if len(s.Sample) == 0 && s.Others == 0 {
			return 0, false, "" // not even the gateway answered
		}
		allTold := len(e.Routers) > 0 && !e.Unread
		for _, x := range e.Routers {
			if x.Read[s.On] == 0 {
				return 0, false, ""
			}
			allTold = allTold && x.Told[s.On] != 0
		}
		if allTold {
			return hours, false, ""
		}
		if !byWord && !validWord {
			return 0, false, ""
		}
		if s.Others < leastOthers {
			return 0, false, ""
		}
		return hours, true, ""
	}
	if len(e.Routers) == 0 {
		return 0, false, RouterUnread
	}
	for _, x := range e.Routers {
		if len(x.Starts) > 0 && s.On <= DayOf(x.Starts[0]) {
			return 0, false, "" // nobody knows how often it had started before the first time that's known
		}
		read := x.Read[s.On]>>1 | x.Read[s.On+1]&1<<23
		for _, at := range x.Starts {
			// A sweep of at most an hour ending in hour h could have started in h-1, and the confirming reading is in h+1.
			for h := range 24 {
				from := time.Unix(int64(s.On)*86400+int64(h)*3600, 0)
				if !at.Before(from.Add(-time.Hour)) && at.Before(from.Add(2*time.Hour)) {
					read &^= 1 << h
				}
			}
		}
		hours &= read
	}
	today := DayOf(r.Now)
	anyReadToday := slices.ContainsFunc(e.Routers, func(x Router) bool { return x.Read[today] != 0 })
	untested := false
	for _, p := range r.Networks {
		p = p.Masked()
		if p.Bits() > 30 || !p.Contains(ip) {
			continue
		}
		cov := e.coverage(p, s.On)
		if cov.Answered >= leastListed && cov.Known*10 < cov.Answered*listedOfTen {
			if s.On == today && hours == 0 && !anyReadToday && r.Now.UTC().Hour() < 2 {
				return 0, false, "" // right after midnight UTC, before the first router reading of the day or 02:00 UTC
			}
			return 0, false, RouterOther
		}
		if cov.Answered < leastListed {
			untested = true
		}
	}
	if untested {
		return 0, false, RouterUntested
	}
	return hours, false, ""
}

// inQuarters is in how many of a day's quarters any of these hours are.
func inQuarters(hours uint32) (n int) {
	for q := range 4 {
		if hours>>(6*q)&0x3f != 0 {
			n++
		}
	}
	return n
}

// sameSample is whether two days' KMV host samples are about the same network: at least half of the smaller day's hosts in
// the shared hash window were there on the other day too.
func sameSample(before, after []int32) bool {
	if len(before) == 0 || len(after) == 0 {
		return true // an IP sweep has none
	}
	// Only a full sample (len >= SampleSize) was truncated at its maximum hash; smaller samples contain every host.
	ceiling := func(s []int32) int32 {
		if len(s) < SampleSize {
			return math.MaxInt32
		}
		return slices.Max(s)
	}
	bound := min(ceiling(before), ceiling(after))
	var nBefore, nAfter, again int
	for _, x := range before {
		if x <= bound {
			nBefore++
		}
	}
	for _, x := range after {
		if x <= bound {
			nAfter++
			if slices.Contains(before, x) {
				again++
			}
		}
	}
	small, large := min(nBefore, nAfter), max(nBefore, nAfter)
	if small == 0 {
		return false
	}
	if large > 2 && again < 2 {
		return false
	}
	return 2*again >= small
}
