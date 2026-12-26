// Package porthealth works out what a switch's counters say about its ports: how many frames went wrong on each since the last
// time, when that's worth telling somebody, and whether there's enough power for whoever is powered over the cable.
//
// A counter only says something next to an earlier one, and only if nothing has set it back in between. Where that isn't sure,
// nothing is counted: a restart can cost an hour of errors, and never adds any.
package porthealth

import (
	"math"
	"time"
)

const (
	// sameStart is how far apart two moments can be at which a switch seems to have started. Its clock doesn't go exactly like
	// the eye's.
	sameStart = 2 * time.Minute
	// longestGap is how far apart two readings can be. A switch is asked about once an hour, and one that has enough to do once a
	// day. After more than that, nobody knows on which day the errors were.
	longestGap = 36 * time.Hour
	// nearEnd is how close to its end a counter has to have been, if it's to have started over by itself. It has 32 bits.
	nearEnd = math.MaxUint32 / 16
	// shortest is how far apart two readings have to be, if one of them is to say how often something happens. An eye that has
	// started again asks sooner.
	shortest = 45 * time.Minute

	// Somebody is told about a port if it had at least manyErrors an hour in manyReadings readings in a row, over at least
	// manyFor, and fewer than fewErrors in the cleanFor before. A sound cable has next to none, so that isn't chance. One that's
	// plugged in, or a device that starts, has some within a few minutes, and not for hours. And a port that always had errors
	// is no news.
	manyErrors   = 100
	manyReadings = 3
	manyFor      = 3*time.Hour - 10*time.Minute
	fewErrors    = 10
	cleanFor     = 7 * 24 * time.Hour

	// A unit is short of power from shortFrom percent on, in shortReadings readings in a row, until it's below shortUntil again.
	shortFrom, shortUntil, shortReadings = 90, 80, 2
	// mostGiven is how many percent of what it has a unit can say that it gives. With more, the numbers aren't what they should be.
	mostGiven = 110
	// refusedReadings is in how many readings in a row a port has to have refused somebody power. After that, nobody is told
	// again until that hasn't happened for calmFor.
	refusedReadings = 2
	calmFor         = 7 * 24 * time.Hour
)

// Counters are what a port has counted since the switch started.
type Counters struct {
	In, Out uint32
	// Damaged are those of In that arrived damaged, or nil if the switch doesn't say.
	Damaged *uint32
	// Reset is the uptime at which they were last set back, or nil if it doesn't say.
	Reset *uint32
}

// Errors is what a port has counted.
type Errors struct {
	Port string
	Counters
}

// Power is what a port has to do with power.
type Power struct {
	Port string
	// Giving is whether it gives any.
	Giving bool
	// Denied is how often it has refused somebody power since the switch started, or nil if it doesn't say.
	Denied *uint32
}

// Unit is one that has power to give, such as one switch of a stack.
type Unit struct {
	Number         uint32
	Used, Capacity uint32 // in watts
}

// Believable is whether a unit's numbers can be true.
func (u Unit) Believable() bool {
	return u.Capacity > 0 && uint64(u.Used)*100 <= uint64(u.Capacity)*mostGiven
}

func (u Unit) percent() uint64 { return uint64(u.Used) * 100 / uint64(u.Capacity) }

// A Reading is what a switch has said.
type Reading struct {
	At time.Time
	// Started is when the switch started, or the part of it that answers. It's zero if it doesn't say.
	Started time.Time
	Errors  []Errors
	Power   []Power
	Units   []Unit
}

// A Since is a reading that later ones are compared with.
type Since struct {
	At, Started time.Time
}

// goesOn is whether what has been counted by now goes on from then.
func (r *Reading) goesOn(then Since) bool {
	gap := r.At.Sub(then.At)
	if gap <= 0 || gap > longestGap || r.Started.IsZero() != then.Started.IsZero() {
		return false
	}
	return r.Started.Sub(then.Started).Abs() <= sameStart
}

// more returns how much a counter has gone up. ok is false if it has been set back.
func (r *Reading) more(was, is uint32) (n uint64, ok bool) {
	switch {
	case is >= was:
		return uint64(is - was), true
	case !r.Started.IsZero() && math.MaxUint32-was < nearEnd && is < nearEnd:
		return uint64(is - was), true // it goes around, as the counter does
	}
	return 0, false
}

// PortState is what's kept of a port that counts errors.
type PortState struct {
	Errors
	Since
	// Judged is when somebody last looked at how many errors there are, and New and NewDamaged are those since.
	Judged          time.Time
	New, NewDamaged uint64
	// Counted is since when its readings have been compared. It's zero if there's only one so far, or if nobody looked for so long that
	// it's as good as the first. Then nobody knows how many errors it has.
	Counted time.Time
	// Clean is since when it has had only Few errors, before the ones that go on now.
	Clean time.Time
	Few   uint64
	// Many is in how many readings in a row it has had many, from ManySince on, and ManyErrors and ManyDamaged how many it had.
	Many                    int
	ManySince               time.Time
	ManyErrors, ManyDamaged uint64
	// Told is whether somebody has been told about these.
	Told bool
}

// PowerState is what's kept of a port that can refuse somebody power.
type PowerState struct {
	Power
	Since
	// Refused is in how many readings in a row it has, and Last when that was last so.
	Refused int
	Last    time.Time
	// Told is whether somebody has been told, and nothing has been calm since.
	Told bool
}

// UnitState is what's kept of a unit.
type UnitState struct {
	Unit
	// Short is in how many readings in a row it was short of power, and Last the last of those. Told is whether somebody has
	// been told.
	Short int
	Last  time.Time
	Told  bool
}

// Day is how many errors a port had on a day, or how many more than was known.
type Day struct {
	Port            string
	Day             time.Time // when it began, in UTC
	Errors, Damaged uint64
}

// Known is what's kept of a switch.
type Known struct {
	Ports map[string]PortState
	Power map[string]PowerState
	Units map[uint32]UnitState
}

// A Result is what comes of a reading.
type Result struct {
	Ports []PortState
	Power []PowerState
	Units []UnitState
	Days  []Day
	// These are to be told somebody.
	Bad     []PortState
	Refused []Power
	Short   []Unit
}

// Take works a reading in.
func (r *Reading) Take(known Known) Result {
	var out Result
	for _, now := range r.Errors {
		was, there := known.Ports[now.Port]
		is, n, damaged := r.errors(was, now, there)
		if n > 0 {
			at := r.At.UTC()
			out.Days = append(out.Days, Day{now.Port, time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC), n, damaged})
		}
		if !was.Told && is.Told {
			out.Bad = append(out.Bad, is)
		}
		out.Ports = append(out.Ports, is)
	}
	for _, now := range r.Power {
		was, there := known.Power[now.Port]
		is := r.power(was, now, there)
		if !was.Told && is.Told {
			out.Refused = append(out.Refused, now)
		}
		out.Power = append(out.Power, is)
	}
	for _, now := range r.Units {
		was := known.Units[now.Number]
		is := r.unit(was, now)
		if !was.Told && is.Told {
			out.Short = append(out.Short, now)
		}
		out.Units = append(out.Units, is)
	}
	return out
}

func (r *Reading) errors(was PortState, now Errors, known bool) (is PortState, n, damaged uint64) {
	at := Since{r.At, r.Started}
	if !known {
		return PortState{Errors: now, Since: at, Judged: r.At, Clean: r.At}, 0, 0
	}
	is = was
	is.Errors, is.Since = now, at
	n, damaged, ok := r.added(was, now)
	if !ok {
		// What came before still counts, but nobody knows how it went on.
		is.New, is.NewDamaged, is.Judged = 0, 0, r.At
		if r.At.Sub(was.At) > longestGap {
			is.Counted = time.Time{}
			clean := was.Clean
			if was.Told {
				clean = r.At // it's no news if it still goes on
			}
			is.quiet(r.At, clean)
		}
		return is, 0, 0
	}
	is.New, is.NewDamaged = was.New+n, was.NewDamaged+damaged
	if is.Counted.IsZero() {
		is.Counted = was.At
	}
	if r.At.Sub(was.Judged) >= shortest {
		is.judge(r.At)
	}
	return is, n, damaged
}

// added returns how many errors a port has had since.
func (r *Reading) added(was PortState, now Errors) (n, damaged uint64, ok bool) {
	if !r.goesOn(was.Since) || was.Reset != nil && now.Reset != nil && *was.Reset != *now.Reset {
		return 0, 0, false
	}
	in, ok1 := r.more(was.In, now.In)
	out, ok2 := r.more(was.Out, now.Out)
	ok3 := true
	if was.Damaged != nil && now.Damaged != nil {
		damaged, ok3 = r.more(*was.Damaged, *now.Damaged)
	}
	// Some switches don't count the damaged ones among those that came in.
	return max(in, damaged) + out, damaged, ok1 && ok2 && ok3
}

// judge works out whether a port has many errors by now.
func (p *PortState) judge(at time.Time) {
	before, n, damaged := p.Judged, p.New, p.NewDamaged
	many := manyErrors * at.Sub(before).Hours()
	p.New, p.NewDamaged, p.Judged = 0, 0, at
	if float64(n) < many {
		if p.Many > 0 {
			p.quiet(at, at)
		}
		if p.Few += n; p.Few >= fewErrors {
			p.Few, p.Clean = 0, at
		}
		return
	}
	if p.Many == 0 {
		p.ManySince = before
	}
	p.Many++
	p.ManyErrors, p.ManyDamaged = p.ManyErrors+n, p.ManyDamaged+damaged
	p.Told = p.Told || p.Many >= manyReadings && at.Sub(p.ManySince) >= manyFor && p.ManySince.Sub(p.Clean) >= cleanFor
}

// quiet ends a time with many errors. clean is since when it hasn't had any.
func (p *PortState) quiet(at, clean time.Time) {
	p.Many, p.ManySince, p.ManyErrors, p.ManyDamaged, p.Told = 0, time.Time{}, 0, 0, false
	p.Clean = clean
	if clean.Equal(at) {
		p.Few = 0
	}
}

func (r *Reading) power(was PowerState, now Power, known bool) PowerState {
	is := PowerState{Power: now, Since: Since{r.At, r.Started}, Refused: was.Refused, Last: was.Last, Told: was.Told}
	if !known || was.Denied == nil || now.Denied == nil || !r.goesOn(was.Since) {
		is.Refused = 0
		return is
	}
	n, ok := r.more(*was.Denied, *now.Denied)
	switch {
	case ok && !now.Giving && r.At.Sub(was.At) < shortest:
		// It's too soon to say that it goes on. The next reading compares with the one before this one.
		is.Denied, is.Since = was.Denied, was.Since
		return is
	case !ok || n == 0 || now.Giving:
		is.Refused = 0
		is.Told = was.Told && r.At.Sub(was.Last) < calmFor
		return is
	}
	is.Refused, is.Last = was.Refused+1, r.At
	is.Told = was.Told || is.Refused >= refusedReadings
	return is
}

func (r *Reading) unit(was UnitState, now Unit) UnitState {
	is := UnitState{Unit: now, Short: was.Short, Last: was.Last, Told: was.Told}
	switch {
	case !now.Believable():
		is.Short, is.Told = 0, false
	case now.percent() < shortFrom:
		is.Short = 0
		is.Told = was.Told && now.percent() >= shortUntil
	case was.Short == 0 || r.At.Sub(was.Last) >= shortest:
		is.Short, is.Last = was.Short+1, r.At
		is.Told = was.Told || is.Short >= shortReadings
	}
	return is
}
