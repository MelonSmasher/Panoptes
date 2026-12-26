// Package portlog works out since when a switch's ports have been up or down.
//
// There are two sources for that, and neither is enough. A switch is read every few minutes, so a
// change is known to lie between two readings. And most switches say themselves when a port last changed.
// That's exact and goes back to before anybody read them, but only as far as the switch's last start,
// and not every switch that says something says the truth.
//
// So what's known is a span: the port came into its state after one moment, and by another. If the
// first isn't known, it has been in that state at least since the second.
package portlog

import (
	"cmp"
	"slices"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// tick is what SNMP counts time in, and wrap is when a counter of ticks starts over: after 497 days.
	tick = 10 * time.Millisecond
	wrap = 1 << 32 * tick

	// settling is how long after its start a switch's ports come into the state that they're in from
	// then on. Of the switches that were looked at, it took one 18 minutes.
	settling = 20 * time.Minute
	// ahead is how much later than now a last change can be. Some switches count the two from slightly
	// different moments.
	ahead = 3 * time.Minute
	// slack is how far apart two ways to tell the same moment can be.
	slack = 2 * time.Minute
	// drift is how much a switch's clock can be off: one part in this many.
	drift = 10_000
	// longGone is how long a port can be missing, or its switch not be read, without anybody asking what
	// happened meanwhile. One switch of a stack is gone for a few minutes when it restarts.
	longGone = 24 * time.Hour
	// manyChanges is how many ports that were down, and still are, can have been up in between. If that's
	// so for all of them, and there are this many, the switch doesn't tell the truth.
	manyChanges = 4
)

// Link is whether something is connected to a port.
type Link string

// The states of a link. Without either, it isn't known.
const (
	Up   Link = "up"
	Down Link = "down"
)

// linkOf says what a port's operational state comes to, or "" if it doesn't say.
func linkOf(s envelopev1.InterfaceOperStatus) Link {
	switch s {
	case envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DORMANT:
		return Up // a dormant one waits for whoever is there to sign in
	case envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_NOT_PRESENT,
		envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_LOWER_LAYER_DOWN:
		return Down
	}
	return ""
}

// Basis is why it isn't known after which moment a port came into its state.
type Basis string

// What a span without a beginning goes by.
const (
	// Watched means that there's a beginning, or that the switch's word is only good for that much.
	Watched Basis = ""
	// FromStart means that the port was in that state when the switch started.
	FromStart Basis = "start"
	// FromFirst means that it was in that state when it was first read.
	FromFirst Basis = "first"
)

// Span is when a port came into its state: after one moment, and by the other. A zero After isn't known,
// and Basis may say why.
type Span struct {
	After, By time.Time
	Basis     Basis
}

// State is what's known of a port.
type State struct {
	Port   string
	Status envelopev1.InterfaceOperStatus
	Link   Link
	Since  Span
	// LastChange is what the switch said about it, if Since goes by that. Otherwise it's nil.
	LastChange *uint32
	// Enabled is nil if the switch doesn't say whether somebody has switched the port off.
	Enabled      *bool
	EnabledSince Span
	// FirstRead is when that was, or when it was read again after a long time without. Whatever is said
	// about the time before that is the switch's word. Missing is since when the port isn't there, if it isn't.
	FirstRead, Missing time.Time
}

// What is what has happened to a port. The numbers are in the database.
type What int16

// The changes that there are.
const (
	CameUp What = 1
	// WentDown can follow another WentDown. Then the port was up in between, and nobody saw it.
	WentDown    What = 2
	SwitchedOn  What = 3
	SwitchedOff What = 4
)

// Change is something that has happened to a port, after one moment and by another.
type Change struct {
	Port      string
	What      What
	After, By time.Time
}

// Said is what a reading says about a port. Its number only means something in there.
type Said struct {
	Port       string
	Index      uint32
	Status     envelopev1.InterfaceOperStatus
	Admin      envelopev1.InterfaceAdminStatus
	LastChange *uint32
}

// Reading is one reading of a switch's interfaces.
type Reading struct {
	// Began and Ended are by the eye's clock, and Before is when the reading before it began. Zero:
	// there was none.
	Began, Ended, Before time.Time
	Clock                Clock
	Ports                []Said
	// Liar says that the switch was wrong before about when a port has changed.
	Liar bool
}

// Clock is what a switch counts its time by.
type Clock struct {
	at    time.Time // when it was read. Zero: it wasn't
	up    time.Duration
	wraps int
	// sure says that a second clock agrees with that. Without one, it can have started over any number of times.
	sure bool
}

// ReadClock works out how long a switch has been running. Without a second clock that agrees with it, it
// can't be known whether the first has started over.
func ReadClock(rows *envelopev1.SnmpInterfacesRows, began, ended time.Time) Clock {
	if rows.UpTime == nil {
		return Clock{}
	}
	c := Clock{at: began.Add(time.Duration(rows.GetUpTimeReadAfter()) * time.Millisecond), up: time.Duration(rows.GetUpTime()) * tick}
	if c.at.After(ended) {
		c.at = ended
	}
	if rows.EngineTime != nil {
		engine := time.Duration(rows.GetEngineTime()) * time.Second
		n := (engine - c.up + wrap/2) / wrap
		if (engine-c.up-n*wrap).Abs() < 5*slack && n > 0 {
			c.wraps, c.up = int(n), c.up+n*wrap
		}
		c.sure = (engine - c.up).Abs() < 5*slack
	}
	return c
}

// Started is when the switch did, or the part of it that answers SNMP. It's zero if that isn't known.
func (c Clock) Started() time.Time {
	if c.at.IsZero() {
		return time.Time{}
	}
	return c.at.Add(-c.up)
}

// SameStart is whether a switch is still running since the start that was known before. Its clock doesn't go exactly like the
// eye's. If it seems to have started 497 days later than that, or twice as many, that's the counter that has started over.
func (c Clock) SameStart(before time.Time) bool {
	if c.at.IsZero() || before.IsZero() {
		return false
	}
	apart := c.Started().Sub(before)
	if apart.Abs() <= slack {
		return true
	}
	n := (apart + wrap/2) / wrap
	return !c.sure && n > 0 && (apart-n*wrap).Abs() <= slack+n*wrap/drift
}

// claim is what a switch says about when a port has changed.
type claim struct {
	span Span
	// exact means that the port did change then. Otherwise it's in its state at least since.
	exact, any bool
}

// changed makes sense of a last change.
func (c Clock) changed(ticks *uint32) claim {
	if c.at.IsZero() || ticks == nil {
		return claim{}
	}
	at := time.Duration(*ticks) * tick
	last := c.up - time.Duration(c.wraps)*wrap // what its clock shows
	switch {
	case at <= last:
		at += time.Duration(c.wraps) * wrap
	case at <= last+ahead:
		at = c.up
	case c.wraps > 0:
		at += time.Duration(c.wraps-1) * wrap
	default:
		return claim{} // that's still to come
	}
	when, unsure := c.Started().Add(at), (c.up-at)/drift
	if c.wraps > 0 {
		// It could also have been 497 days before that.
		return claim{Span{By: when.Add(unsure)}, false, true}
	}
	if at <= settling {
		return claim{Span{By: when.Add(unsure), Basis: FromStart}, false, true}
	}
	unsure = max(unsure, time.Second)
	return claim{Span{After: when.Add(-unsure), By: earlier(when.Add(unsure), c.at)}, true, true}
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Result is what follows from a reading.
type Result struct {
	// States are those that aren't as they were, or are new.
	States []State
	// Changes are what has happened since the reading before, in order of the ports.
	Changes []Change
	// Liar says that the switch doesn't tell the truth about when its ports have changed. From then on,
	// only what's been seen counts.
	Liar bool
}

// Take works out what a reading says about the ports of a switch, going by what was known of them.
func (r Reading) Take(known map[string]State) Result {
	ports := slices.SortedFunc(slices.Values(r.Ports), func(a, b Said) int { return cmp.Compare(a.Port, b.Port) })
	if !r.Liar && r.contradicts(known, ports) {
		r.Liar = true
		out := r.take(known, ports)
		out.Liar = true
		return out
	}
	out := r.take(known, ports)
	out.Liar = r.Liar
	return out
}

func (r Reading) take(known map[string]State, ports []Said) Result {
	var out Result
	// Some switches have 0 for all of their ports, which isn't the same as that they've never changed.
	silent := !slices.ContainsFunc(ports, func(p Said) bool { return p.LastChange != nil && *p.LastChange != 0 })
	clock := r.Clock
	if r.Liar || silent {
		r.Clock = Clock{}
	}
	there := map[string]bool{}
	for _, p := range ports {
		if p.Status == 0 {
			continue // nobody has said how it is this time, so nobody has looked at it: it's as good as missing
		}
		there[p.Port] = true
		was, seen := known[p.Port]
		if linkOf(p.Status) == "" && !seen {
			continue // there's nothing to say about it
		}
		is, changes := r.port(p, was, seen)
		if r.Liar && !is.FirstRead.IsZero() && is.Since.By.Before(is.FirstRead) {
			// That was only its word. But after which moment it came into its state is what somebody has seen, unless it
			// follows from what the switch said as well.
			after := is.Since.After
			if is.LastChange != nil && clock.changed(is.LastChange).exact {
				after = time.Time{}
			}
			is.Since, is.LastChange = Span{After: after, By: is.FirstRead}, nil
			if after.IsZero() {
				is.Since.Basis = FromFirst
			}
		}
		if !seen || !is.equal(was) {
			out.States = append(out.States, is)
		}
		out.Changes = append(out.Changes, changes...)
	}
	names := make([]string, 0, len(known))
	for name := range known {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if s := known[name]; !there[name] && s.Missing.IsZero() {
			s.Missing = r.Before
			if s.Missing.IsZero() {
				s.Missing = r.Began
			}
			out.States = append(out.States, s)
		}
	}
	return out
}

func (s State) equal(o State) bool {
	same := func(a, b Span) bool { return a.After.Equal(b.After) && a.By.Equal(b.By) && a.Basis == b.Basis }
	number := func(a, b *uint32) bool { return a == b || a != nil && b != nil && *a == *b }
	truth := func(a, b *bool) bool { return a == b || a != nil && b != nil && *a == *b }
	return s.Port == o.Port && s.Status == o.Status && s.Link == o.Link && same(s.Since, o.Since) && number(s.LastChange, o.LastChange) &&
		truth(s.Enabled, o.Enabled) && same(s.EnabledSince, o.EnabledSince) && s.FirstRead.Equal(o.FirstRead) && s.Missing.Equal(o.Missing)
}

// port works out what a port's state is now.
func (r Reading) port(p Said, was State, seen bool) (State, []Change) {
	is := was
	is.Port = p.Port
	before := r.Before
	if !was.Missing.IsZero() {
		before = was.Missing
		if r.Began.Sub(was.Missing) > longGone {
			seen, is = false, State{Port: p.Port}
		}
		is.Missing = time.Time{}
	}
	first := is.FirstRead
	if !seen || r.lateFor(was) {
		is.FirstRead = r.Ended
	}
	var changes []Change

	link, said := linkOf(p.Status), r.Clock.changed(p.LastChange)
	// anew is all that's known if nobody can tell what has happened lately: it's in its state by now, and has come into it after
	// what was seen before. That has to stay known, because it beats whatever the switch says, now and at the next readings.
	anew := Span{After: was.Since.After, By: r.Ended}
	if link != "" && was.Link != "" && link != was.Link {
		anew.After = before
	}
	if said.any && said.span.By.Before(anew.After.Add(-slack)) {
		said = claim{}
	}
	if anew.After.IsZero() {
		anew.Basis = FromFirst
	}
	// goBy takes the switch's word for when it was.
	goBy := func() { is.Since, is.LastChange = said.span, p.LastChange }
	what := WentDown
	if link == Up {
		what = CameUp
	}
	unknown := seen && r.lateFor(was) && !r.accounts(said, p, was)
	if !seen || unknown {
		is.Since, is.LastChange, is.Link = anew, nil, was.Link
	} else if r.lateFor(was) {
		is.LastChange = p.LastChange // that it was like that all the time is its word
	}
	switch {
	case link == "":
		// It's being tested, or doesn't know. Whatever it was before, it'll be again.
	case !seen || unknown || was.Link == "":
		is.Since, is.LastChange = anew, nil
		if said.any {
			goBy()
			if is.Since.After = later(is.Since.After, anew.After); !is.Since.After.IsZero() {
				is.Since.By, is.Since.Basis = later(is.Since.By, is.Since.After), Watched
			}
		}
		if unknown && was.Link != "" && (link != was.Link || said.exact && said.span.By.After(before)) {
			changes = append(changes, Change{p.Port, what, later(is.Since.After, before), later(is.Since.By, before)})
		}
	case link != was.Link:
		is.Since, is.LastChange = Span{After: before, By: r.Ended}, nil
		switch {
		case said.exact && r.within(said.span, before):
			goBy()
			is.Since.After = later(is.Since.After, before)
			is.Since.By = later(earlier(is.Since.By, r.Ended), is.Since.After)
		case said.any && !said.exact && said.span.By.After(before) && said.span.By.Before(r.Ended):
			is.Since.By, is.LastChange = said.span.By, p.LastChange // while it started
		}
		// What was seen since the first reading stays apart from what's only its word.
		is.Since.By = later(is.Since.By, first)
		changes = append(changes, Change{p.Port, what, is.Since.After, is.Since.By})
	case !said.any || was.LastChange != nil && p.LastChange != nil && *was.LastChange == *p.LastChange:
		// Nothing's new.
	case said.exact && said.span.After.After(is.Since.By.Add(slack)):
		if !said.span.By.Before(r.Began) {
			// The state was read first. Maybe it has changed right after that, so the next reading tells.
			break
		}
		if was.Status != p.Status {
			// It isn't connected in another way than before, such as without its transceiver.
			is.LastChange = p.LastChange
			break
		}
		// It has changed twice since then.
		goBy()
		changes = append(changes, Change{p.Port, what, is.Since.After, is.Since.By})
	case said.exact && is.Since.After.IsZero(), said.exact && said.span.By.Sub(said.span.After) < is.Since.By.Sub(is.Since.After) && said.span.By.After(is.Since.After.Add(-slack)):
		goBy() // now it's known better
		if !was.Since.After.IsZero() {
			is.Since.After, is.Since.By = later(is.Since.After, was.Since.After), later(is.Since.By, was.Since.After)
		}
	case !said.exact && is.Since.After.IsZero() && said.span.By.Before(is.Since.By.Add(-slack)):
		goBy()
	}
	if link != "" {
		is.Link = link
	}
	if p.Status != 0 {
		is.Status = p.Status
	}

	if enabled := p.Admin == envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP; enabled || p.Admin == envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_DOWN {
		switch {
		case !seen || was.Enabled == nil:
			is.Enabled, is.EnabledSince = &enabled, Span{By: r.Ended, Basis: FromFirst}
		case *was.Enabled != enabled:
			is.Enabled, is.EnabledSince = &enabled, Span{After: before, By: r.Ended}
			what := SwitchedOff
			if enabled {
				what = SwitchedOn
			}
			changes = append(changes, Change{p.Port, what, before, r.Ended})
		}
	}
	return is, changes
}

// lateFor is whether the reading before was so long ago that a port could have been used for days since, and be free again.
// One that was missing then has a time of its own.
func (r Reading) lateFor(was State) bool {
	return !r.Before.IsZero() && was.Missing.IsZero() && r.Began.Sub(r.Before) > longGone
}

// accounts is whether the switch can tell what has happened to a port since the reading before. It can't if it has started
// since then, because it only remembers what came after. Its clock isn't exact.
func (r Reading) accounts(said claim, p Said, was State) bool {
	switch {
	case !said.any || r.Clock.Started().Add(r.Clock.up/drift).After(r.Before):
		return false
	case !said.span.By.After(r.Before):
		return true
	}
	// It has changed meanwhile. If it isn't connected in another way than before, it was up in between, or it wasn't: nobody knows.
	return said.exact && (linkOf(p.Status) != was.Link || p.Status == was.Status)
}

// within is whether a span can be between the reading before and this one.
func (r Reading) within(s Span, before time.Time) bool {
	return s.By.After(before.Add(-slack)) && s.After.Before(r.Ended.Add(slack))
}

// contradicts is whether a switch says something about when its ports have changed that can't be. Some
// never note it, or not for every port. To believe them would be to call a port free that was in use
// yesterday.
func (r Reading) contradicts(known map[string]State, ports []Said) bool {
	stayed, moved := 0, 0
	for _, p := range ports {
		was, seen := known[p.Port]
		said, link := r.Clock.changed(p.LastChange), linkOf(p.Status)
		if !seen || !said.any || link == "" || was.Link == "" || !was.Missing.IsZero() {
			continue
		}
		// Since when it can be in its state at the most, by what was seen.
		after := was.Since.After
		if link != was.Link {
			after = r.Before
		}
		if !after.IsZero() && said.span.By.Before(after.Add(-slack)) {
			if slices.ContainsFunc(ports, func(p Said) bool { return p.LastChange != nil && *p.LastChange != 0 }) {
				return true // it has changed since, and the switch says that it hasn't
			}
		}
		if link == Down && was.Link == Down && was.Status == p.Status {
			stayed++
			if said.exact && said.span.After.After(was.Since.By.Add(slack)) && (was.LastChange == nil || *was.LastChange != *p.LastChange) {
				moved++
			}
		}
	}
	return moved >= manyChanges && moved == stayed
}
