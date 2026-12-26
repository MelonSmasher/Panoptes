package snmp

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// byVLANs is for Cisco's Nexus switches. They follow the standards, but have VTP's list of VLANs and not Q-BRIDGE-MIB's, and may
// keep the forwarding table of each VLAN in a context of its own, as IOS does. Without a context, they only show the devices
// of VLAN 1. Nothing else of Cisco's is read like this.
//
// Which of them do that, they say themselves: they list their VLANs, have no table for all of them, and have rows in the
// context of a VLAN that aren't there for one that doesn't exist. That NX-OS answers for the context vlan-20, or for the
// community string with @20 after it, without being set up for it, is from SNMP::Info
// (https://github.com/netdisco/snmp-info/blob/master/lib/SNMP/Info/Layer3/Nexus.pm). Cisco's guide says to read BRIDGE-MIB "in the
// SNMPv3 context for the relevant VLAN", without saying what that's called:
// https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/104x/config-guides/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-release-104x/m-configuring-snmp.html
//
// Once it has answered for its VLANs, its table without a context is never taken for all that there is. If that can't be
// told any more, nothing is read, and what's known stays.
type byVLANs struct{ standard }

// profileOf returns how a device is read. If somebody has chosen that, it's that.
func (d *Device) profileOf(is Profile, l *limits) profile {
	v := l.nxos
	switch {
	case is != ProfileStandard || d.Profile != ProfileAuto || v == nil && !l.contexts.answered || v != nil && !v.is:
		return profiles[is]
	case d.Careful == CarefulNever:
		return nexusAsBefore{why: turnedOff}
	case v != nil && d.Careful != CarefulAnyway && v.trouble() != "":
		return nexusAsBefore{why: v.trouble()}
	}
	return byVLANs{}
}

const (
	// vlansAtOnce is how many VLANs are read in a round. With more, they take turns, and up to mostAtOnce are read if they'd
	// have to wait for too long otherwise. For a switch that's asked slowly, slowlyAtOnce is the most.
	vlansAtOnce, mostAtOnce, slowlyAtOnce = 64, 128, 32
	// everyVLAN is how long it should take at most until all of them have been read. After an hour, ingest goes by what
	// other switches say about a device.
	everyVLAN = 45 * time.Minute
)

// contexts is what's known about a device's contexts for its VLANs.
type contexts struct {
	// vlans are the ones that some port carries, and listedAt is when somebody last asked which those are, whether or not
	// there was an answer.
	vlans    []uint32
	listedAt time.Time
	// noListAt, wholeAt and refusedAt are when it turned out to have no list of VLANs, or a table for all of them, or not to
	// answer for them.
	noListAt, wholeAt, refusedAt time.Time
	silent                       bool   // it didn't refuse, it said nothing
	example                      uint32 // a VLAN that it didn't answer for
	// answered is whether it ever did, and proven a VLAN with rows. prove has all of that found out again, and sure is whether
	// it has been since the device last started, or got another version.
	answered, prove, sure bool
	proven                uint32
	// quiet is whether it said nothing about a VLAN that doesn't exist, the last time that it was asked. rounds is how often
	// somebody has looked for a proof, so that it isn't always the same VLANs that are asked.
	quiet  bool
	rounds int
	// why is why only the devices of VLAN 1 are read, if it isn't that it refuses the others.
	why string
	// silences is how many rounds in a row have ended because it said nothing about the few VLANs that it was asked for.
	silences int
	// read is when each table was read to its end, and failed when that didn't work the last time.
	read, failed map[uint32]time.Time
	// had is whether there was anything in it, or a port, and devices whether there were any. A port alone doesn't say that the table
	// still works.
	had, devices map[uint32]bool
	// missed is when a VLAN that had something couldn't show any more that the device keeps them apart.
	missed map[uint32]time.Time
	gone   map[uint32]bool // it had something, and showed nothing the last time
	every  time.Duration   // between two rounds
	told   bool            // people know how it's read, in this round
	left   []uint32        // the ones that it hasn't answered for lately, so they aren't asked for in this round
}

// anew forgets what can be different after a start, on another version, or on another switch in the same place. What has been true
// until now stays, until there's a new proof.
func (c *contexts) anew() {
	c.noListAt, c.wholeAt, c.refusedAt, c.listedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	c.prove, c.sure, c.quiet, c.gone, c.silences = true, false, false, nil, 0
}

// undecided ends a round in which nobody can tell what the device's tables are. Nothing is read, not even the table without a
// context, and whatever is known stays.
func (r *reading) undecided(msg string) {
	if !r.over() {
		r.broken = append(r.broken, &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, Message: msg, Subject: &dot1dTpFdbTable.name})
	}
	r.unsettled = true
}

func lately(at time.Time) bool { return !at.IsZero() && time.Since(at) < rarely }

// vtp reads which VLANs there are, and which ports carry them. ok is whether the list is complete, which it is even without the
// ports. Whatever goes wrong with it, the run goes on: a device that turns VTP down has a forwarding table all the same.
func (r *reading) vtp() (v *ciscoVLANs, ok bool) {
	s := r.session
	before, notes := s.tries, len(r.notes)
	s.tries = min(s.tries, 2)
	enough := r.withinLimits(func() { r.minor(func() { v = r.ciscoVLANs() }) })
	s.tries = before
	broken := !enough || slices.ContainsFunc(r.notes[notes:], func(e *envelopev1.SnapshotError) bool { return e.GetSubject() == vtpVlanTable.name && rules.Unread(e) })
	c := &s.limits.contexts
	c.listedAt = time.Now()
	ok = len(v.rows) > 0 && !broken && !r.over()
	if !ok {
		if (len(v.rows) == 0 || len(c.vlans) == 0) && !r.over() {
			c.noListAt = time.Now()
		}
		return v, false
	}
	c.noListAt = time.Time{}
	used := v.used()
	hides := len(v.live) > len(used) && r.hidesTrunks()
	if r.over() {
		return v, false
	}
	if hides {
		// Which VLANs those ports carry isn't known. That's not the same as none.
		used, v.unsure = sortedKeys(v.live), true
		r.unsupported(vlanTrunkPortTable)
	}
	if len(used) > 0 && !slices.Equal(used, c.vlans) {
		c.vlans, c.refusedAt = used, time.Time{} // it can well answer for the new ones
	}
	return v, true
}

// withinLimits reads something that a run can do without, with limits of its own, so it takes nothing from the rest. If there's more of
// it than that, it returns false, and the run goes on as if nobody had asked.
func (r *reading) withinLimits(read func()) bool {
	run := r.session.budget
	if run == nil || r.over() {
		read()
		return true
	}
	own := newBudget()
	own.grow, own.large = run.grow, run.large
	r.session.budget = own
	read()
	r.session.budget, run.large = run, own.large // whoever ends the run gives its place back
	if own.spent {
		r.closed = nil
	}
	return !own.spent
}

// sameVersion is whether a Nexus still has the version that it said, before it's asked for something that's only safe on some. It's asked
// for that and for its uptime at once. If it only says how long it has been up, that tells, unless it always says the same. If it's
// another version, or can be, everything is read anew, beginning with what it is. It's also false if it says neither.
func (r *reading) sameVersion() bool {
	l := r.session.limits
	if r.over() || l.nxos == nil {
		return false
	}
	if r.session.device.Careful == CarefulAnyway {
		return true
	}
	var got []value
	r.minor(func() { got = r.scalars(system, sysUpTime, system.entry.Append(1, 0)) })
	if r.over() {
		return false
	}
	last, at := l.told, l.toldAt
	ticks, says := got[0].uint64()
	another := l.isAnother(got[0])
	if descr, ok := got[1].text(); ok {
		now := nxosVersionOf(r.enterprise(), descr)
		another = another || !now.is || now.said != l.nxos.said
	} else if !another && (!says || at.IsZero() || ticks == last && time.Since(at) > maxDrift) {
		l.toldAt = at // or the next look, right after this one, would take it for a clock that has hardly moved
		return false
	}
	if another {
		r.stopped = errRestarted
	}
	return !another
}

// hidesTrunks is whether the device has ports that can be trunks, and leaves out which ones are. Then all VLANs may be in use.
func (r *reading) hidesTrunks() bool {
	column := func(n uint32) (bool, error) {
		if !r.goesOn() {
			return false, cmp.Or(r.stopped, r.closed)
		}
		return r.session.has(r.ctx, table{vlanTrunkPortTable.name, vlanTrunkPortTable.entry.Append(n)})
	}
	if ports, err := column(5); err != nil || !ports {
		return false
	}
	for _, n := range []uint32{13, 14} {
		if says, err := column(n); err != nil || says {
			return false
		}
	}
	return true
}

func (byVLANs) vlans(r *reading, interfaces map[uint32]*envelopev1.InterfaceRow) ([]*envelopev1.VlanRow, []*envelopev1.BridgePortRow) {
	if !lately(r.session.limits.contexts.noListAt) && r.sameVersion() {
		if v, ok := r.vtp(); ok && (len(v.ports) > 0 || v.unsure) {
			return r.vlanRows(v)
		}
	}
	if r.over() {
		return nil, nil
	}
	vlans, ports := standard{}.vlans(r, interfaces)
	if len(vlans) == 0 {
		// A switch always has VLANs. Ingest keeps the ones that it knows because of this, and with them who's in them.
		r.unsupported(vtpVlanTable)
	}
	return vlans, ports
}

func (byVLANs) fdbPlaces(r *reading) []place {
	s, l := r.session, r.session.limits
	c := &l.contexts
	c.told, c.why = false, ""
	up := r.scalars(system, sysUpTime)[0]
	if r.over() || len(r.broken) > 0 {
		r.unsettled = true
		return nil
	}
	if !r.stillUp(up) {
		return nil
	}
	if same := r.sameVersion(); r.over() {
		return nil
	} else if !same {
		r.undecided("the switch hasn't said which version it has, and only some can be asked for the devices of each VLAN")
		return nil
	}
	if lately(c.wholeAt) || !c.answered && lately(c.refusedAt) {
		return nil
	}
	s.pace = l.nxos.pace()
	if (!lately(c.listedAt) || len(c.vlans) == 0) && !lately(c.noListAt) {
		if r.vtp(); r.over() {
			return nil
		}
	}
	if !c.answered && lately(c.noListAt) {
		c.why = "the switch doesn't list its VLANs"
		return nil
	}
	if !slices.ContainsFunc(c.vlans, notVLAN1) {
		return nil // VLAN 1 is what it shows anyway
	}
	defer s.enter(r.place)
	if c.answered && !c.prove && !r.stillKeepsThemApart() {
		c.prove = true // it can also have other VLANs now
	}
	if r.over() {
		return nil
	}
	if !c.answered || c.prove {
		if lately(c.refusedAt) {
			r.undecided(s.noVLANs())
			return nil
		}
		switch r.keepsVLANsApart() {
		case keepsApart:
			c.answered, c.prove, c.sure = true, false, true
		case whole:
			c.answered, c.prove, c.sure, c.wholeAt = false, false, false, time.Now()
			return nil
		case refuses:
			c.refusedAt = time.Now()
			if !c.answered {
				return nil
			}
			r.undecided(s.noVLANs())
			return nil
		case empty:
			if !c.answered {
				c.why = "the switch shows nothing for any other"
				return nil
			}
			r.undecided("there's nothing in the tables of its VLANs any more, although there was before")
			return nil
		case unheard:
			s.soon = true
			r.undecided("the switch said nothing about its VLANs, and is asked once more in a minute")
			return nil
		case unconfirmed:
			if !c.sure {
				s.soon = true
				r.undecided("the switch said nothing about a VLAN that doesn't exist, and is asked once more in a minute")
				return nil
			}
		default:
			r.undecided("it can't be told whether the switch keeps the devices of each VLAN apart, because it didn't answer some of the questions")
			return nil
		}
	}
	if r.over() {
		return nil
	}
	places := c.turn(l, l.nxos.slow())
	if len(places) == 0 {
		r.undecided("the switch answers, but for none of its VLANs")
	}
	return places
}

func notVLAN1(v uint32) bool { return v != 1 }

// What a device can turn out to do with contexts.
const (
	unsure      = iota
	keepsApart  // it has a forwarding table for each VLAN
	unconfirmed // it seems so, but only because one question got no answer
	whole       // it has one for all of them
	empty       // it answers for its VLANs, and there's nothing in any of them, or none of the devices that were there
	unheard     // it has answered for them before, and now it's silent about a few
	refuses     // it doesn't answer for them
)

// The kinds of answers about a place.
const (
	nothing = iota
	something
	noWord   // it's silent, but not without a context
	turnedUs // it said no
	unclear
)

// shows is whether there's anything in a table of a VLAN. A question about a VLAN that it doesn't want to hear can end up in the
// switch's log as a failed login, so with SNMPv2c, it's only asked once.
func (r *reading) shows(vlan uint32, t table) int {
	s := r.session
	if !r.goesOn() { // it's one of many questions, like those of a long table
		return unclear
	}
	before := s.tries
	defer func() { s.tries = before }()
	if s.tries = 2; s.client.Version != gosnmp.Version3 {
		s.tries = 1
	}
	s.enter(place{vlan: vlan})
	has, err := s.has(r.ctx, t)
	var f *failure
	switch {
	case err == nil && has:
		return something
	case err == nil:
		return nothing
	case r.ctx.Err() != nil || !errors.As(err, &f) || f.wholeDevice:
		r.stopped = cmp.Or(r.stopped, err)
		return unclear
	case f.code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
		return turnedUs
	case !silent(err):
		return unclear
	}
	if err := s.probe(r.ctx, place{}); err != nil {
		r.stopped = err // it isn't about the VLAN
		return unclear
	}
	return noWord
}

// vlanTables are where a VLAN that's in use has rows: a port that carries it, or somebody in it.
var vlanTables = []table{dot1dBasePortTable, dot1dTpFdbTable}

// tablesOf are the ones in which a VLAN has to show something. One that had devices has to show one: some versions still list the ports
// when the table of devices has stopped working.
func (c *contexts) tablesOf(vlan uint32) []table {
	if c.devices[vlan] {
		return []table{dot1dTpFdbTable}
	}
	return vlanTables
}

const (
	noneAnswer = 5 // VLANs that it doesn't answer for, before no other is tried
	samples    = 6 // VLANs without anything in them, before no other is tried
	unseen     = 2 // how many of those are ones that nobody has seen anything in yet, if there are any
	known      = 5 // VLANs that had something, before it counts as not showing them any more
	patience   = 3 // rounds in a row in which it's silent about fewer than noneAnswer, before that counts as an answer
)

// putAside leaves VLANs alone for an hour that the device has said nothing about.
func (r *reading) putAside(vlans []uint32) {
	l := r.session.limits
	for _, vlan := range vlans {
		l.refuse(place{vlan: vlan}, errNoContext)
		note(&l.contexts.failed, vlan)
	}
}

// keepsVLANsApart finds out whether a device has a forwarding table for each VLAN. That takes a row in one of them that isn't there
// for a VLAN that doesn't exist: some devices take any context for the default one, and would seem to have the same devices
// in all VLANs.
func (r *reading) keepsVLANsApart() int {
	s, c := r.session, &r.session.limits.contexts
	if s.enter(r.place); !r.goesOn() {
		return unsure
	}
	all, err := s.has(r.ctx, dot1qTpFdbTable)
	var f *failure
	switch {
	case r.ctx.Err() != nil || errors.As(err, &f) && f.wholeDevice:
		r.stopped = cmp.Or(r.stopped, err)
		return unsure
	case err != nil:
		return unsure
	case all:
		return whole
	}
	no, tried := 0, c.candidates(s.limits)
	var quiet []uint32
	gone := false        // the devices of a VLAN that had some
	if len(tried) == 0 { // it has just turned all of them down
		c.example = c.vlans[slices.IndexFunc(c.vlans, notVLAN1)]
		c.silent = silent(s.limits.turnedDown(place{vlan: c.example}))
	}
	for _, vlan := range tried {
		for _, t := range c.tablesOf(vlan) {
			switch got := r.shows(vlan, t); got {
			case nothing:
				gone = gone || c.devices[vlan]
				continue
			case something:
				// Those that said nothing aren't asked for again in the round that follows.
				r.putAside(quiet)
				c.silences = 0
				if gone && !c.devices[vlan] {
					return empty // there's a port, but that was never what was missing
				}
				delete(s.limits.refused, place{vlan: vlan}.String())
				answer := r.isApart(t)
				if answer == keepsApart || answer == unconfirmed {
					c.proven = vlan
					setTrue(&c.had, vlan)
				}
				return answer
			case unclear:
				return unsure
			case noWord:
				quiet = append(quiet, vlan)
			default:
				s.limits.refuse(place{vlan: vlan}, errTurnedDown)
				note(&c.failed, vlan)
			}
			if no == 0 {
				c.example, c.silent = vlan, len(quiet) > 0
			}
			if no++; no == noneAnswer {
				r.putAside(quiet)
				return refuses
			}
			break
		}
	}
	if len(quiet) > 0 && c.answered && c.silences < patience {
		c.silences++ // an answer can get lost, and a switch with few VLANs has nobody else to speak for it
		return unheard
	}
	r.putAside(quiet)
	if no == len(tried) {
		return refuses
	}
	return empty
}

// candidates are the VLANs to look for a proof in: those that had devices, or if there are none, something, and some others, from all
// over the list. Each time, it's others. If it has answered before and none is left, because it was silent about the few that it has, it's
// asked for those once more.
func (c *contexts) candidates(l *limits) []uint32 {
	var had, others, silentOnes []uint32
	best := c.best(l)
	for _, vlan := range c.vlans {
		why := l.turnedDown(place{vlan: vlan})
		switch {
		case !notVLAN1(vlan):
		case why != nil:
			if silent(why) {
				silentOnes = append(silentOnes, vlan)
			}
		case best[vlan]:
			had = append(had, vlan)
		default:
			others = append(others, vlan)
		}
	}
	if len(had)+len(others) == 0 && c.answered && c.silences < patience && len(silentOnes) < noneAnswer {
		others = silentOnes
	}
	out := spread(had, samples-min(len(others), unseen), c.rounds)
	out = append(out, spread(others, samples-len(out), c.rounds)...)
	c.rounds++
	return out
}

// best are the VLANs that show best whether the device's tables still work: those that had devices, or if none of them can be asked,
// those that had anything.
func (c *contexts) best(l *limits) map[uint32]bool {
	for vlan := range c.devices {
		if notVLAN1(vlan) && slices.Contains(c.vlans, vlan) && l.turnedDown(place{vlan: vlan}) == nil {
			return c.devices
		}
	}
	return c.had
}

// spread picks n of a list, from all over it, and goes on from there the next time. It's often neighbors that fall silent together, and
// it can end before all of them have been asked. So each is far from the ones before it: with steps of the golden ratio, any five in a
// row leave no gap as long as a quarter of the list.
func spread(list []uint32, n, round int) []uint32 {
	n = min(n, len(list))
	out := make([]uint32, 0, n)
	for i := range n {
		_, at := math.Modf(float64(round*samples+i) / math.Phi)
		next := int(at * float64(len(list)))
		for slices.Contains(out, list[next]) {
			next = (next + 1) % len(list)
		}
		out = append(out, list[next])
	}
	return out
}

// isApart is whether a table that has rows for a VLAN has none for one that doesn't exist. Many say nothing at all about that one, and an
// answer can also get lost. So silence only counts if it's the same in the next round.
func (r *reading) isApart(t table) int {
	c := &r.session.limits.contexts
	nobody := uint32(maxVLAN)
	for slices.Contains(c.vlans, nobody) && nobody > 1 {
		nobody--
	}
	before := c.quiet
	c.quiet = false
	switch r.shows(nobody, t) {
	case something:
		return whole
	case unclear:
		c.quiet = before
		return unsure
	case noWord:
		if !before {
			c.quiet = true
			return unconfirmed
		}
	}
	return keepsApart
}

func setTrue(m *map[uint32]bool, vlan uint32) {
	if *m == nil {
		*m = map[uint32]bool{}
	}
	(*m)[vlan] = true
}

// stillKeepsThemApart looks at the start of a round whether there's still something in one of the VLANs that had something, or a device
// if there were any. Otherwise, a switch that has stopped showing them would seem to have nobody in any of them.
func (r *reading) stillKeepsThemApart() bool {
	l := r.session.limits
	c := &l.contexts
	var quiet []uint32
	for _, vlan := range c.witnesses(l) {
		got := nothing
		for _, t := range c.tablesOf(vlan) {
			if got = r.shows(vlan, t); got != nothing {
				break
			}
		}
		switch got {
		case something:
			r.putAside(quiet)
			c.proven, c.silences = vlan, 0
			delete(c.missed, vlan)
			return true
		case noWord:
			quiet = append(quiet, vlan)
		case turnedUs:
			l.refuse(place{vlan: vlan}, errTurnedDown)
			note(&c.failed, vlan)
		}
		if r.over() {
			return false
		}
		note(&c.missed, vlan)
	}
	if len(quiet) >= noneAnswer { // or else they can still be asked for a proof
		r.putAside(quiet)
	}
	return false
}

func note(m *map[uint32]time.Time, vlan uint32) {
	if *m == nil {
		*m = map[uint32]time.Time{}
	}
	(*m)[vlan] = time.Now()
}

// witnesses are the VLANs that can show whether the device still keeps them apart: first the one that did it the last time, and
// then some from all over the list, because it's often neighbors that fall silent together. One that couldn't show it only
// comes again once all others have been asked too. VLAN 1 is none: the device shows that one in any case.
func (c *contexts) witnesses(l *limits) []uint32 {
	var fresh, missed []uint32
	best := c.best(l)
	for _, vlan := range sortedKeys(best) {
		switch {
		case !notVLAN1(vlan) || !slices.Contains(c.vlans, vlan):
		case l.turnedDown(place{vlan: vlan}) != nil || vlan == c.proven && c.missed[vlan].IsZero():
		case c.missed[vlan].IsZero():
			fresh = append(fresh, vlan)
		default:
			missed = append(missed, vlan)
		}
	}
	var out []uint32
	if notVLAN1(c.proven) && best[c.proven] && slices.Contains(c.vlans, c.proven) && c.missed[c.proven].IsZero() && l.turnedDown(place{vlan: c.proven}) == nil {
		out = append(out, c.proven)
	}
	out = append(out, spread(fresh, known-len(out), c.rounds)...)
	slices.SortFunc(missed, func(a, b uint32) int { return cmp.Or(c.missed[a].Compare(c.missed[b]), cmp.Compare(a, b)) })
	return append(out, missed[:min(len(missed), known-len(out))]...)
}

var (
	errNoContext  = &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, msg: "the device doesn't answer for this context"}
	errTurnedDown = &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, msg: "the device doesn't have this context, or doesn't show it to the user"}
)

// atOnce is how many VLANs are read in a round, and how long it then takes until all have been.
func (c *contexts) atOnce(slow bool) (n int, takes time.Duration) {
	every, all := max(c.every, time.Minute), len(c.vlans)
	n = vlansAtOnce
	if rounds := max(1, int(everyVLAN/every)); all > n*rounds {
		n = min((all+rounds-1)/rounds, mostAtOnce)
	}
	if slow {
		n = min(n, slowlyAtOnce)
	}
	n = min(n, all)
	return n, time.Duration((all+n-1)/max(n, 1)) * every
}

// turn returns the VLANs to read in this round: the ones that nobody has read for the longest time first. Those that didn't
// work the last time come after all others, and only get a quarter of the places, so they're never in anybody's way.
func (c *contexts) turn(l *limits, slow bool) []place {
	keep := func(m map[uint32]time.Time) map[uint32]time.Time {
		out := map[uint32]time.Time{}
		for _, v := range c.vlans {
			if at, ok := m[v]; ok {
				out[v] = at
			}
		}
		return out
	}
	c.read, c.failed = keep(c.read), keep(c.failed)
	var good, bad []uint32
	c.left = nil
	for _, v := range c.vlans {
		switch {
		case l.turnedDown(place{vlan: v}) != nil:
			c.left = append(c.left, v)
		case c.failed[v].IsZero():
			good = append(good, v)
		default:
			bad = append(bad, v)
		}
	}
	byAge := func(m map[uint32]time.Time) func(a, b uint32) int {
		return func(a, b uint32) int { return cmp.Or(m[a].Compare(m[b]), cmp.Compare(a, b)) }
	}
	slices.SortFunc(good, byAge(c.read))
	slices.SortFunc(bad, byAge(c.failed))
	n, _ := c.atOnce(slow)
	again := min(len(bad), max(n/4, n-len(good), 1))
	next := slices.Concat(good[:min(len(good), max(n-again, 1))], bad[:again])
	places := make([]place, len(next))
	for i, v := range next {
		places[i] = place{vlan: v}
	}
	return places
}

func (byVLANs) fdb(r *reading, rows *envelopev1.SnmpFdbRows) {
	c, vlan := &r.session.limits.contexts, r.place.vlan
	if vlan == 0 {
		standard{}.fdb(r, rows)
		if rows.Table == envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE && len(rows.Entries) > 0 {
			c.why = "" // that has the devices of all VLANs
		}
		if c.why != "" {
			r.notes = append(r.notes, &envelopev1.SnapshotError{
				Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Message: rules.OnlyVLAN1 + c.why, Subject: &vtpVlanTable.name,
			})
		}
		if why := r.session.onlyVLAN1(); why != "" {
			code := envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH
			if c.silent {
				code = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT
			}
			r.notes = append(r.notes, &envelopev1.SnapshotError{Code: code, Message: why, Subject: &dot1dTpFdbTable.name})
		}
		return
	}
	ciscoIOS{}.fdb(r, rows)
	devices := len(rows.Entries) > 0
	something := devices || len(rows.BridgePorts) > 0
	switch {
	case r.over() || len(r.broken) > 0:
		note(&c.failed, vlan)
	case (c.devices[vlan] && !devices || c.had[vlan] && !something) && !c.gone[vlan]:
		// Everybody can have left, but some versions show empty tables after a while. It comes first in the next round, and
		// if there's still nothing, that's believed.
		setTrue(&c.gone, vlan)
		r.withheld = true
		return
	default:
		note(&c.read, vlan)
		delete(c.failed, vlan)
		delete(c.gone, vlan)
		delete(c.devices, vlan)
		if devices {
			setTrue(&c.devices, vlan)
		}
		if delete(c.had, vlan); something {
			setTrue(&c.had, vlan)
			delete(c.missed, vlan)
		}
	}
	if !c.told {
		c.told = true
		r.notes = append(r.notes, byVLAN(c.waits(r.session.limits.nxos)))
		if len(c.left) > 0 {
			r.notes = append(r.notes, &envelopev1.SnapshotError{
				Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Subject: &dot1dTpFdbTable.name,
				Message: fmt.Sprintf("the switch didn't answer for %d of its %d VLANs, such as %d, and isn't asked for them again for an hour", len(c.left), len(c.vlans), c.left[0]),
			})
		}
	}
}

// waits says how long it takes until all VLANs have been read, if that's too long.
func (c *contexts) waits(v *nxosVersion) string {
	n, takes := c.atOnce(v == nil || v.slow())
	if takes <= everyVLAN {
		return ""
	}
	return fmt.Sprintf("it has %d VLANs in use and %d are read at a time, so it takes about %d minutes until all have been", len(c.vlans), n, int(takes.Minutes()))
}

// noVLANs says that a device doesn't answer for its VLANs, or turns them down. Those aren't the same: one that says nothing can just
// have been busy.
func (s *session) noVLANs() string {
	c := s.limits.contexts
	who := fmt.Sprintf("the community string with @%d after it", c.example)
	if s.client.Version == gosnmp.Version3 {
		who = fmt.Sprintf("the context vlan-%d", c.example)
	}
	if c.silent {
		return "the switch keeps the devices of each VLAN apart, and didn't answer for " + who + ". Either it was busy, or it doesn't allow that"
	}
	return "the switch keeps the devices of each VLAN apart, and refused " + who + ". Whoever looks after it can allow that, for each VLAN"
}

// onlyVLAN1 says what's missing if a device doesn't answer for its VLANs.
func (s *session) onlyVLAN1() string {
	c := s.limits.contexts
	if c.answered || !lately(c.refusedAt) {
		return ""
	}
	return "only the devices of VLAN 1 can be read: " + s.noVLANs()
}
