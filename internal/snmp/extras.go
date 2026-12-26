package snmp

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The tables of what's good to know about a device, and that nothing else depends on.
var (
	snmpEngineTime  = oid.MustParse("1.3.6.1.6.3.10.2.1.3.0")
	dot3StatsTable  = mib("dot3StatsTable", "1.3.6.1.2.1.10.7.2.1")
	entPhysicalTree = mib("entPhysicalTable", "1.3.6.1.2.1.47.1.1.1.1")
)

const (
	// A run is a hard one for the device if it took longer than hardRun, or if more than hardRetries
	// requests had to be repeated. One that's lost now and then doesn't say anything about it.
	hardRun     = 20 * time.Second
	hardRetries = 2
	// extraShare is how much of the time that a run has taken can be added for extras: a fifth. But
	// they always get minExtra, and never more than maxExtra.
	extraShare = 5
	minExtra   = 2 * time.Second
	maxExtra   = 10 * time.Second
	// unitsTime is how long it may take to find out what a device is made of, once a day.
	unitsTime  = 30 * time.Second
	unitsExtra = "units"
	// fdbSlowLimit is how long reading the MAC table may take for all VLANs, before the device is left alone with extras.
	fdbSlowLimit = 15 * time.Second
	// maxExtraFailures is how often in a row reading extras can fail before the device is left alone
	// with them, until its limits are learned again.
	maxExtraFailures = 2
	// extraCells and extraPayload are how much extras can be.
	extraCells, extraPayload = 50_000, 1 << 20
	// maxChassis and maxModules are how many of a device's units are looked at.
	maxChassis, maxModules = 64, 192
)

// An extra is something that a device is asked for if it has time to spare.
type extra struct {
	failures int  // in a row
	done     bool // since the limits were learned
}

// worthwhile is whether to ask for an extra now. If a run is hard for the device, that's once, until the
// limits are learned again.
func (l *limits) worthwhile(what string, hard bool) bool {
	e := l.extras[what]
	return e == nil || e.failures < maxExtraFailures && (!hard || !e.done)
}

func (l *limits) asked(what string, ok bool) {
	if l.extras == nil {
		l.extras = map[string]*extra{}
	}
	e := l.extras[what]
	if e == nil {
		e = &extra{}
		l.extras[what] = e
	}
	if e.done = true; ok {
		e.failures = 0
	} else {
		e.failures++
	}
}

// took is how long the run has taken so far, without the time that it has waited for others, or left the device alone.
func (r *reading) took() time.Duration { return time.Since(r.started) - (r.session.waited - r.waited) }

// hard is whether the run is a hard one for the device so far.
func (r *reading) hard() bool {
	return r.took() > hardRun || r.session.repeated > hardRetries || slices.ContainsFunc(r.notes, rules.Unread)
}

// extra reads what a run is fine without, once the rest of it is done. It can't make the run any worse:
// if it takes too long, or the device doesn't answer, that's the end of it, and nobody hears of it. read
// returns whether it got everything, and has to leave out what it can't be sure of.
//
// The time that it takes is limited by what the run has taken so far, unless there's a limit of its own.
func (r *reading) extra(what string, limit time.Duration, read func(x *reading) bool) {
	r.extraIf(what, limit, r.hard(), read)
}

// extraIf is extra for somebody who knows whether the run is a hard one.
func (r *reading) extraIf(what string, limit time.Duration, hard bool, read func(x *reading) bool) {
	s := r.session
	if r.over() || len(r.broken) > 0 || !s.limits.worthwhile(what, hard) {
		return
	}
	if limit == 0 {
		if limit = min(max(r.took()/extraShare, minExtra), maxExtra); s.strain != nil && s.strain.gentle {
			limit *= 1 + 1<<s.strain.longer // because of the pauses
		}
	}
	ctx, cancel := context.WithTimeout(r.ctx, limit)
	defer cancel()
	tries, budgeted := s.tries, s.budget
	s.tries, s.budget = 2, &budget{maxCells: extraCells, maxPayload: extraPayload}
	x := &reading{ctx: ctx, session: s, place: r.place, brittle: true, started: r.started, waited: r.waited}
	ok := read(x) && !x.over()
	s.tries, s.budget = tries, budgeted
	if r.ctx.Err() == nil && s.wire.held == nil { // or else it says nothing about this
		s.limits.asked(what, ok)
	}
}

// changes reads when each port last changed, and in which duplex mode it runs.
func (r *reading) changes(rows *envelopev1.SnmpInterfacesRows, interfaces map[uint32]*envelopev1.InterfaceRow) {
	column := func(x *reading, t table, column uint32, set func(row *envelopev1.InterfaceRow, v value)) {
		x.expecting(len(interfaces), func() {
			x.each(t, column, func(index oid.OID, v value) bool {
				if len(index) == 1 && interfaces[index[0]] != nil {
					set(interfaces[index[0]], v)
				}
				return true
			})
		})
	}
	if len(interfaces) == 0 || r.over() {
		return
	}
	r.session.limits.tried, r.session.limits.strained = true, r.hard()
	r.extra("last change", 0, func(x *reading) bool {
		column(x, ifTable, 9, func(row *envelopev1.InterfaceRow, v value) { put(&row.LastChange)(v.uint32()) })
		// The clock comes last, so that nothing has changed later than now.
		got := x.scalars(system, sysUpTime, snmpEngineTime)
		if put(&rows.UpTime)(got[0].uint32()) {
			after := uint32(min(max(time.Since(x.started).Milliseconds(), 0), 1<<32-1)) //nolint:gosec // it's within bounds
			rows.UpTimeReadAfter = &after
			put(&rows.EngineTime)(got[1].uint32())
			return true
		}
		for _, row := range interfaces { // nobody could tell when that was
			row.LastChange = nil
		}
		return false
	})
	r.extra("duplex mode", 0, func(x *reading) bool {
		column(x, dot3StatsTable, 19, func(row *envelopev1.InterfaceRow, v value) {
			put(&row.Duplex)(enum(v, envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_FULL))
		})
		return true
	})
}

// units reads what the device is made of. A chassis can have thousands of parts, and nearly all of them
// are sensors, slots and fans. So it asks which part is what, and for the rest only about a few of them.
//
// It's all of them or nothing: with a part of the list, a switch would seem to have left its stack.
//
// Once a day is enough, and not before the interfaces have been read. Those matter more, and they show
// how much the device can take.
func (r *reading) units(rows *envelopev1.SnmpSystemRows) {
	l, limit := r.session.limits, unitsTime
	walks := r.session.limits.exos.mayAsk(entPhysicalTree)
	if e := l.extras[unitsExtra]; !l.tried || e != nil && e.failures == 0 {
		return
	}
	if l.strained {
		limit = maxExtra
	}
	down := false // whether a member of a stack isn't there
	defer func() {
		if len(rows.Units) > 0 && !l.firstLook && !l.madeOf.believes(rows.Units, down) {
			rows.Units = nil
			delete(l.extras, unitsExtra) // so it's read again soon, see polled.finished
		}
	}()
	if !walks {
		r.extra(unitsExtra, limit, func(x *reading) bool {
			units, lacks, ok := x.exosUnits(rows.GetSysDescr())
			if !ok || x.over() {
				return false
			}
			rows.Units, down = units, lacks
			return true
		})
		return
	}
	walk := func(x *reading) bool {
		numbers := func(column uint32) (map[uint32]uint32, []uint32) {
			out := map[uint32]uint32{}
			var order []uint32
			x.each(entPhysicalTree, column, func(index oid.OID, v value) bool {
				if n, ok := v.uint32(); ok && len(index) == 1 {
					out[index[0]] = n
					order = append(order, index[0])
				}
				return true
			})
			slices.Sort(order)
			return out, order
		}
		class, order := numbers(5)
		const isStack, isChassis, isModule = uint32(envelopev1.PhysicalClass_PHYSICAL_CLASS_STACK), uint32(envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS), uint32(envelopev1.PhysicalClass_PHYSICAL_CLASS_MODULE)
		var chassis, modules []uint32
		for _, i := range order {
			switch class[i] {
			case isStack, isChassis:
				chassis = append(chassis, i)
			case isModule:
				// A first look only wants to know which device it is. Later, a list without them would say that they're gone, also
				// for a device that has a hard time: if there isn't enough of it for all of them, there's no list.
				if l.firstLook {
					continue
				}
				modules = append(modules, i)
			}
		}
		if len(chassis)+len(modules) == 0 {
			return true
		}
		in, _ := numbers(4)
		found := map[uint32]*envelopev1.PhysicalUnitRow{}
		for _, i := range slices.Concat(chassis[:min(len(chassis), maxChassis)], modules[:min(len(modules), maxModules)]) {
			if x.over() {
				return false
			}
			u := x.unit(i, envelopev1.PhysicalClass(class[i])) //nolint:gosec // one of three
			// A switch that isn't there can have a place in the list, with nothing in it.
			if class[i] == isStack || u.SerialNumber != nil || class[i] == isChassis && u.Model != nil {
				found[i] = u
			} else if class[i] == isChassis && l.exos != nil {
				down = true // others keep a place for a member that never comes
			}
		}
		if x.over() {
			return false
		}
		around := map[uint32]bool{}
		for i, u := range found {
			at := in[i]
			for range len(in) { // they could be in one another
				if at == 0 || found[at] != nil {
					break
				}
				at = in[at]
			}
			if at != 0 && at != i && found[at] != nil {
				u.ContainedIn, around[at] = &at, true
			}
		}
		maps.DeleteFunc(found, func(i uint32, u *envelopev1.PhysicalUnitRow) bool {
			return class[i] == isStack && u.SerialNumber == nil && !around[i]
		})
		// A single switch can have a chassis without a word about it, which says nothing about a stack.
		down = down && slices.ContainsFunc(slices.Collect(maps.Values(found)), func(u *envelopev1.PhysicalUnitRow) bool {
			return u.Class == envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS && u.SerialNumber != nil
		})
		rows.Units = sorted(found)
		return true
	}
	r.extra(unitsExtra, limit, func(x *reading) bool {
		if !walk(x) {
			return false
		}
		x.ownPlaces(rows)
		return true
	})
}

// unit asks about a single part of a device.
func (r *reading) unit(i uint32, class envelopev1.PhysicalClass) *envelopev1.PhysicalUnitRow {
	at := func(column uint32) oid.OID { return entPhysicalTree.entry.Append(column, i) }
	got := r.several(at(7), at(2), at(13), at(11), at(10), at(9))
	u := &envelopev1.PhysicalUnitRow{Index: i, Class: class}
	for j, field := range []**string{&u.Name, &u.Description, &u.Model, &u.SerialNumber, &u.SoftwareVersion, &u.FirmwareVersion} {
		if text, ok := got[j].text(); ok && strings.TrimSpace(text) != "" {
			*field = &text
		}
	}
	return u
}

// several reads single values, in two halves if the device can't send all of them at once, or has answered something else than it was asked.
func (r *reading) several(names ...oid.OID) []value {
	out := make([]value, 0, len(names))
	if r.over() {
		return slices.Repeat([]value{noValue}, len(names))
	}
	vars, err := r.session.get(r.ctx, names...)
	switch {
	case (errors.Is(err, errTooBig) || errors.Is(err, errOther)) && len(names) > 1:
		half := len(names) / 2
		return append(r.several(names[:half]...), r.several(names[half:]...)...)
	case errors.Is(err, errOther):
		r.makesNoSense(system)
		return []value{noValue}
	case errors.Is(err, errTooBig):
		return []value{noValue}
	case err != nil:
		r.failed(system, err)
		return slices.Repeat([]value{noValue}, len(names))
	}
	for _, v := range vars {
		if r.take(v.oid, v.value) != nil || v.value.size() > maxValue {
			v.value = noValue
		}
		out = append(out, v.value)
	}
	return out
}
