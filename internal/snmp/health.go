package snmp

import (
	"cmp"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// This is about how a device's ports are doing: how many frames went wrong on each, and how much power each gives. All of it is
// extra, and none of it is asked with every reading of the interfaces.
var (
	pethPsePortTable = mib("pethPsePortTable", "1.3.6.1.2.1.105.1.1.1")
	pethMainPseTable = mib("pethMainPseTable", "1.3.6.1.2.1.105.1.3.1.1")
	// What a device at the other end asks for over LLDP-MED, in tenths of a watt.
	lldpXMedRemXPoEPDTable = mib("lldpXMedRemXPoEPDTable", "1.0.8802.1.1.2.1.5.4795.1.3.7.1")
)

const (
	errorsExtra, powerExtra = "errors", "power"
	// healthEvery is how often it's asked, and never more often, whatever happens. It's a little less than an hour, because the
	// readings that it comes with don't begin to the second.
	healthEvery = rarely - 5*time.Minute
	// healthTime is how long each of the two may take, with the pauses.
	healthTime = 40 * time.Second
	// fewValues is how many values it's asked for at once, and leastPause how long it's left alone after each answer. If the answer
	// took longer than that, so does the pause. Some switches need a few milliseconds of their processor for every value, so
	// they'd be at it for seconds.
	fewValues  = 12
	leastPause = 20 * time.Millisecond
	// noneOf is how many rows in a row have to lack a column until it isn't asked for in the others.
	noneOf = 10
	// mostMilliwatts is more than any port can give: the standards end at 90 W.
	mostMilliwatts = 200_000
	// mostPowerClass is the last one of 802.3bt.
	mostPowerClass = 8
)

// How a maker's table says which port a row is about.
type portsBy int

const (
	byGroup     portsBy = iota // as pethPsePortTable does
	byInterface                // by the number of the interface
	byNumber                   // by the number of the port, on a switch that isn't in a stack
)

// A wattsTable is where a maker has what each port gives. The standard only has it for all ports together.
type wattsTable struct {
	maker      uint32
	table      table
	column     uint32
	by         portsBy
	milliwatts uint32 // that one of its units is
}

// wattsTables are from the makers' own MIBs, whose names they have. Those of Cisco, Cisco's small switches, Alcatel, Huawei, Ruckus,
// TP-Link and MikroTik are also in the recordings that LibreNMS has for its tests, with numbers that make sense. If a maker has
// several, the first one that isn't empty counts.
var wattsTables = []wattsTable{
	{penCisco, mib("cpeExtPsePortTable", "1.3.6.1.4.1.9.9.402.1.2.1"), 9, byGroup, 1},                      // CISCO-POWER-ETHERNET-EXT-MIB
	{penCisco, mib("rlPethPsePortTable", "1.3.6.1.4.1.9.6.1.101.108.1.1"), 5, byGroup, 1},                  // CISCOSB-POE-MIB
	{penExtreme, mib("extremePethPsePortTable", "1.3.6.1.4.1.1916.1.27.2.1.1"), 6, byGroup, 1},             // EXTREME-POE-MIB
	{penHP, mib("hpicfPoePethPsePortTable", "1.3.6.1.4.1.11.2.14.11.1.9.1.1.1"), 8, byGroup, 1},            // HP-ICF-POE-MIB
	{penArubaCX, mib("arubaWiredPoePethPsePortTable", "1.3.6.1.4.1.47196.4.1.1.3.8.1.1.1"), 7, byGroup, 1}, // ARUBAWIRED-POE-MIB
	{penH3C, mib("hh3cPsePortTable", "1.3.6.1.4.1.25506.2.14.1.1"), 5, byGroup, 1},                         // HH3C-POWER-ETH-EXT-MIB
	{penAlcatel, mib("alaPethPsePortTable", "1.3.6.1.4.1.6486.801.1.2.1.27.1.1.1.1"), 2, byGroup, 1},       // ALCATEL-IND1-INLINE-POWER-MIB
	{penAlcatel, mib("alaPethPsePortTable", "1.3.6.1.4.1.6486.800.1.2.1.27.1.1.1.1"), 2, byGroup, 1},       // the same, before AOS 7
	// Broadcom's FASTPATH, under its own number and under those of two makers that use it.
	{penBroadcom, mib("agentPethPowerTable", "1.3.6.1.4.1.4413.1.1.15.1.1.1"), 2, byGroup, 1},              // BROADCOM-POWER-ETHERNET-MIB
	{penNetgear, mib("agentPethPsePortTable", "1.3.6.1.4.1.4526.10.15.1.1.1"), 2, byGroup, 1},              // NETGEAR-POWER-ETHERNET-MIB
	{penDell, mib("agentPethPowerTable", "1.3.6.1.4.1.674.10895.5000.2.6132.1.1.15.1.1.1"), 2, byGroup, 1}, // BROADCOM-POWER-ETHERNET-MIB
	{penHuawei, mib("hwPoePortTable", "1.3.6.1.4.1.2011.5.25.195.3.1"), 10, byInterface, 1},                // HUAWEI-POE-MIB
	{penFoundry, mib("snAgentPoePortTable", "1.3.6.1.4.1.1991.1.1.2.14.2.2.1"), 6, byInterface, 1},         // FOUNDRY-POE-MIB
	{penMikroTik, mib("mtxrPOETable", "1.3.6.1.4.1.14988.1.1.15.1.1"), 6, byInterface, 100},                // MIKROTIK-MIB
	{penTPLink, mib("tpPoePortConfigTable", "1.3.6.1.4.1.11863.6.56.1.1.2.1.1"), 7, byNumber, 100},         // TPLINK-POWER-OVER-ETHERNET-MIB
}

// portHealth is whether a device is asked, and when it last was. It outlives what else is known about a device, or one that starts again
// and again would be asked each time, and so would all of them whenever the eye does.
type portHealth struct {
	on atomic.Bool
	at time.Time // or when the eye began to read it, or when the device last started
	// asks is what neighbors ask for over LLDP-MED, in milliwatts, by the whole index of their row, and who are the ones to ask about.
	asks map[string]uint32
	who  []oid.OID
	// keep writes all of this down, for the time after a restart of the eye. Eyes are updated often, and somebody who only counted from
	// their own start might never get to ask.
	keep func()
	// rest is until when an eye that starts again leaves the device alone, because it was hard for it or didn't work twice. This one knows
	// that by the device's limits. until is what the one before has said about it.
	rest, until time.Time
}

// due is whether it's time to ask, and asked notes that it's being done. If the eye is ended in the middle, that counts too.
func (h *portHealth) due() bool {
	return h.on.Load() && time.Since(h.at) >= healthEvery && !time.Now().Before(h.until)
}

func (h *portHealth) asked() {
	h.at = time.Now()
	h.kept()
}

func (h *portHealth) kept() {
	if h.keep != nil && h.on.Load() {
		h.keep()
	}
}

var errHealthOff = &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, msg: "somebody has turned it off"}

// health asks how the ports are doing, about once an hour.
func (r *reading) health(rows *envelopev1.SnmpInterfacesRows, interfaces map[uint32]*envelopev1.InterfaceRow) {
	s := r.session
	if len(interfaces) == 0 || r.over() || !s.health.due() {
		return
	}
	s.health.asked()
	hard := r.hard() // what one of them takes says nothing about the other
	asks := s.limits.worthwhile(errorsExtra, hard) || s.limits.worthwhile(powerExtra, hard)
	r.extraIf(errorsExtra, healthTime, hard, func(x *reading) bool {
		x.frameErrors(rows, interfaces)
		return !x.over() // a port has its numbers or it doesn't, so those that were read are as good as ever
	})
	r.extraIf(powerExtra, healthTime, hard, func(x *reading) bool {
		ports, units := x.power(interfaces)
		if x.over() {
			return false // which port a row is about only shows by all of them
		}
		rows.PowerPorts, rows.PowerUnits = ports, units
		return true
	})
	if !s.health.on.Load() { // that's not the device's fault
		delete(s.limits.extras, errorsExtra)
		delete(s.limits.extras, powerExtra)
		return
	}
	if asks { // or else it still has its rest, from when it was asked
		s.health.rest, s.health.until = time.Time{}, time.Time{}
		if hard || !s.limits.worthwhile(errorsExtra, false) || !s.limits.worthwhile(powerExtra, false) {
			s.health.rest = s.health.at.Add(relearn)
		}
		s.health.kept()
	}
}

// frameErrors reads what the ports have counted, and how long the device has been up by then: without that, nobody can tell whether
// it has started again since. VLANs and the like have no frames of their own to go wrong, and some switches have more of those than of
// ports.
func (r *reading) frameErrors(rows *envelopev1.SnmpInterfacesRows, interfaces map[uint32]*envelopev1.InterfaceRow) {
	var ports []oid.OID
	for _, i := range sortedKeys(interfaces) {
		if rules.Physical(interfaces[i]) {
			ports = append(ports, oid.OID{i})
		}
	}
	column := func(t table, column uint32, field func(row *envelopev1.InterfaceRow) **uint32) *picked {
		return &picked{table: t, column: column, take: func(port int, v value) bool {
			return put(field(interfaces[ports[port][0]]))(v.uint32())
		}}
	}
	again := false
	clock := &scalars{names: []oid.OID{sysUpTime, snmpEngineTime}, take: func(got []value) {
		up, ok := got[0].uint32()
		switch {
		case !ok:
		case rows.UpTime == nil:
			after := uint32(min(max(time.Since(r.started).Milliseconds(), 0), 1<<32-1)) //nolint:gosec // it's within bounds
			rows.UpTime, rows.UpTimeReadAfter = &up, &after
			put(&rows.EngineTime)(got[1].uint32())
		default:
			again = up < *rows.UpTime
		}
	}}
	done := r.single(ports, clock,
		column(ifTable, 14, func(row *envelopev1.InterfaceRow) **uint32 { return &row.InErrors }),
		column(ifTable, 20, func(row *envelopev1.InterfaceRow) **uint32 { return &row.OutErrors }),
		column(dot3StatsTable, 3, func(row *envelopev1.InterfaceRow) **uint32 { return &row.FcsErrors }),
		column(ifXTable, 19, func(row *envelopev1.InterfaceRow) **uint32 { return &row.CountersReset }),
	)
	if again { // it has started since its uptime was read
		done = 0
	}
	for _, p := range ports[done:] { // half of a port's numbers would only mislead
		row := interfaces[p[0]]
		row.InErrors, row.OutErrors, row.FcsErrors, row.CountersReset = nil, nil, nil, nil
	}
}

// A picked is a column that single rows are asked for.
type picked struct {
	table  table
	column uint32
	take   func(row int, v value) bool // returns false if the value makes no sense
	got    int                         // how many rows had it
	none   int                         // how many had none before the first that did
}

// scalars are single values that come with the first rows, in the same question.
type scalars struct {
	names []oid.OID
	take  func(values []value)
}

// single asks for columns of rows that are known by their index, and for nothing next to those: what comes after a table can be
// something that a device mustn't be asked for. It takes a few values at a time, with pauses. It returns how many rows it got through.
// If that's not all of them, the next one can have some of its values.
func (r *reading) single(rows []oid.OID, with *scalars, columns ...*picked) (done int) {
	type cell struct {
		row    int
		column *picked
	}
	most := fewValues
	var next []cell
	ask := func() {
		for len(next) > 0 && !r.over() {
			var names []oid.OID
			if with != nil {
				names = slices.Clone(with.names)
			}
			before := len(names)
			now := next[:min(max(most-before, 1), len(next))]
			for _, c := range now {
				names = append(names, slices.Concat(c.column.table.entry, oid.OID{c.column.column}, rows[c.row]))
			}
			if !r.pause() {
				return
			}
			vars, err := r.session.get(r.ctx, names...)
			if errors.Is(err, errTooBig) && len(names) > 1 {
				if most == 1 {
					with = nil // it can't have both
				}
				most = max(1, most/4)
				continue
			}
			if err != nil {
				r.failed(now[0].column.table, err)
				return
			}
			if with != nil {
				values := make([]value, before)
				for i := range values {
					values[i] = vars[i].value
				}
				with.take(values)
				with = nil
			}
			for i, c := range now {
				switch v := vars[before+i].value; {
				case v.missing():
					if c.column.got == 0 {
						c.column.none++
					}
				case v.size() > maxValue || !c.column.take(c.row, v):
					r.makesNoSense(c.column.table)
				default:
					c.column.got++
				}
			}
			next = next[len(now):]
		}
	}
	for i := range rows {
		for _, c := range columns {
			if c.got > 0 || c.none < noneOf {
				next = append(next, cell{i, c})
			}
		}
		if len(next) >= fewValues || i == len(rows)-1 {
			ask()
		}
		if r.over() {
			if len(next) > 0 {
				return next[0].row
			}
			return i + 1
		}
	}
	return len(rows)
}

// pause leaves the device alone for as long as it took for its last answer. It returns false if there's no reason to go on: it's too much
// for the device, or somebody has turned all of this off meanwhile.
func (r *reading) pause() bool {
	s, began := r.session, time.Now()
	wait := max(s.took, leastPause)
	if t := s.strain; t != nil && t.gentle {
		wait = max(wait, t.pause())
	}
	select {
	case <-time.After(wait):
	case <-r.ctx.Done():
	}
	took := time.Since(began)
	s.waited += took
	if s.strain != nil {
		s.strain.paused += took
	}
	if why := r.tooMuch(); why != nil && r.stopped == nil {
		r.closed = why
	}
	if !s.health.on.Load() {
		r.stopped = cmp.Or[error](r.stopped, errHealthOff)
	}
	return !r.over()
}

// slowly reads columns a few rows at a time, with pauses.
func (r *reading) slowly(rows uint32, read func()) {
	before := r.few
	r.few = rows
	read()
	r.few = before
}

// power reads which ports give power, and how much there is. Most switches have none to give, and are asked one question.
func (r *reading) power(interfaces map[uint32]*envelopev1.InterfaceRow) (ports []*envelopev1.PowerPortRow, units []*envelopev1.PowerUnitRow) {
	if !r.pause() {
		return nil, nil
	}
	has, err := r.session.has(r.ctx, pethPsePortTable)
	if err != nil {
		r.failed(pethPsePortTable, err)
		return nil, nil
	}
	var giving []*envelopev1.PowerPortRow
	var all, give []oid.OID // their indexes
	if has {
		r.slowly(fewValues, func() {
			r.each(pethPsePortTable, 6, func(index oid.OID, v value) bool {
				state, ok := enum(v, envelopev1.PowerPortState_POWER_PORT_STATE_OTHER_FAULT)
				if len(index) != 2 || !ok {
					return false
				}
				row := &envelopev1.PowerPortRow{Group: index[0], Port: index[1], State: state}
				ports, all = append(ports, row), append(all, index)
				if state == envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING {
					giving, give = append(giving, row), append(give, index)
				}
				return true
			})
		})
		r.single(all, nil, &picked{table: pethPsePortTable, column: 12, take: func(i int, v value) bool { return put(&ports[i].Denied)(v.uint32()) }})
		// A port that gives nothing still says the class of whoever was there before, or the lowest one.
		r.single(give, nil, &picked{table: pethPsePortTable, column: 10, take: func(i int, v value) bool {
			n, ok := v.uint32()
			if ok = ok && n > 0 && n <= mostPowerClass+1; ok { // class 0 is number 1
				n--
				giving[i].Class = &n
			}
			return ok
		}})
		units = r.powerUnits()
	}
	known := false
	for _, w := range wattsTables {
		if w.maker != r.enterprise() {
			continue
		}
		if known = true; r.over() {
			break
		}
		got := 0
		watts := func(row *envelopev1.PowerPortRow, v value) bool {
			n, ok := v.uint32()
			if ok = ok && n <= mostMilliwatts/w.milliwatts; ok {
				n *= w.milliwatts
				row.Milliwatts, got = &n, got+1
			}
			return ok
		}
		if w.by == byGroup {
			r.single(give, nil, &picked{table: w.table, column: w.column, take: func(i int, v value) bool { return watts(giving[i], v) }})
		} else {
			var of []oid.OID
			for _, i := range sortedKeys(interfaces) {
				switch {
				case !rules.Physical(interfaces[i]):
				case w.by == byInterface:
					of = append(of, oid.OID{i})
				default:
					of = append(of, oid.OID{uint32(len(of) + 1)}) //nolint:gosec // a switch has a few hundred
				}
			}
			r.single(of, nil, &picked{table: w.table, column: w.column, take: func(i int, v value) bool {
				row := &envelopev1.PowerPortRow{IfIndex: of[i][0]}
				if w.by == byNumber {
					row = &envelopev1.PowerPortRow{Group: 1, Port: of[i][0]}
				}
				ok := watts(row, v)
				if ok {
					ports = append(ports, row)
				}
				return ok
			}})
		}
		if got > 0 {
			break
		}
	}
	if !known && len(give) > 0 {
		r.askedFor()
	}
	return ports, units
}

// askedFor reads what the neighbors that speak LLDP-MED ask for. That's only of use if the switch doesn't say what it gives. Who they
// are is known from the last time that its neighbors were read, and they get it the next time. If the eye has started and not read them yet,
// what they asked for before still counts.
func (r *reading) askedFor() {
	h := r.session.health
	asks, who := map[string]uint32{}, h.who
	if len(who) == 0 {
		return
	}
	r.single(who, nil, &picked{table: lldpXMedRemXPoEPDTable, column: 1, take: func(i int, v value) bool {
		n, ok := v.uint32()
		if ok = ok && n <= mostMilliwatts/100; ok && n > 0 { // tenths of a watt
			asks[key(who[i])] = n * 100
		}
		return ok
	}})
	if !r.over() {
		h.asks = asks
		h.kept()
	}
}

// powerUnits reads how much power there is. The groups of the ports should be the same as those of the units, but aren't everywhere.
func (r *reading) powerUnits() []*envelopev1.PowerUnitRow {
	var units []*envelopev1.PowerUnitRow
	var indexes []oid.OID
	r.slowly(1, func() { // there are only a few, and nobody knows what comes after them
		r.each(pethMainPseTable, 2, func(index oid.OID, v value) bool {
			if len(index) != 1 {
				return false
			}
			row := &envelopev1.PowerUnitRow{Group: index[0]}
			units, indexes = append(units, row), append(indexes, index)
			return put(&row.CapacityWatts)(v.uint32())
		})
	})
	r.single(indexes, nil,
		&picked{table: pethMainPseTable, column: 3, take: func(i int, v value) (ok bool) {
			units[i].State, ok = enum(v, envelopev1.PowerUnitState_POWER_UNIT_STATE_FAULTY)
			return ok
		}},
		&picked{table: pethMainPseTable, column: 4, take: func(i int, v value) bool { return put(&units[i].UsedWatts)(v.uint32()) }},
	)
	return units
}
