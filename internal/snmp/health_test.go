package snmp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// port adds an interface to a view.
func port(v *view, index, kind int, name string) {
	i := fmt.Sprint(index)
	v.Row(ifTable.entry.String(), i, columns{2: snmptest.Str(name), 3: snmptest.Int(int64(kind))})
	v.Row(ifXTable.entry.String(), i, columns{1: snmptest.Str(name)})
}

// powered adds a row to the standard's table of ports with power. class is as people say it, from 0 on.
func powered(v *view, index string, state envelopev1.PowerPortState, class int64, denied uint32) {
	v.Row(pethPsePortTable.entry.String(), index, columns{
		3: snmptest.Int(1), 4: snmptest.Int(1), 5: snmptest.Int(1), 6: snmptest.Int(int64(state)), 7: snmptest.Int(3),
		10: snmptest.Int(class + 1), 11: snmptest.Counter(0), 12: snmptest.Counter(denied), 13: snmptest.Counter(0),
	})
}

func unit(v *view, index string, capacity, used uint32) {
	v.Row(pethMainPseTable.entry.String(), index, columns{2: snmptest.Gauge(capacity), 3: snmptest.Int(1), 4: snmptest.Gauge(used), 5: snmptest.Int(80)})
}

const (
	delivering = envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING
	searching  = envelopev1.PowerPortState_POWER_PORT_STATE_SEARCHING
)

// Each maker numbers the ports with power in a way of its own, and has a table of its own for what they give. These are switches
// that nobody has, in the form that each maker's have.
func TestPowerOfEachMaker(t *testing.T) {
	t.Parallel()
	watts := func(v *view, table, index string, column int, v32 uint32) {
		v.Row(table, index, columns{column: snmptest.Gauge(v32)})
	}
	for name, test := range map[string]struct {
		maker uint32
		serve func(*view)
		want  string // the ports with power, by the names of their interfaces, and the units
	}{
		"a stack of Cisco's": {penCisco, func(v *view) {
			for unitNo := range 2 {
				for p := range 4 {
					port(v, 10_101+unitNo*500+p, 6, fmt.Sprintf("Gi%d/0/%d", unitNo+1, p+1))
					powered(v, fmt.Sprintf("%d.%d", unitNo+1, p+1), searching, 0, 0)
				}
				port(v, 10_201+unitNo*500, 6, fmt.Sprintf("Te%d/0/1", unitNo+1)) // for fiber
				unit(v, fmt.Sprint(unitNo+1), 370, uint32(30*unitNo))
			}
			port(v, 1, 53, "Vl1")
			powered(v, "2.3", delivering, 4, 7)
			watts(v, "1.3.6.1.4.1.9.9.402.1.2.1", "2.3", 9, 25_900)
		}, `Gi1/0/1 SEARCHING
Gi1/0/2 SEARCHING
Gi1/0/3 SEARCHING
Gi1/0/4 SEARCHING
Gi2/0/1 SEARCHING
Gi2/0/2 SEARCHING
Gi2/0/3 DELIVERING class 4 denied 7 25900 mW
Gi2/0/4 SEARCHING
unit 1: 0 of 370 W
unit 2: 30 of 370 W`},
		"a small one of Cisco's": {penCisco, func(v *view) {
			for p := range 3 {
				port(v, 49+p, 6, fmt.Sprintf("gi%d", p+1))
				powered(v, fmt.Sprintf("1.%d", p+1), delivering, 3, 0)
				watts(v, "1.3.6.1.4.1.9.6.1.101.108.1.1", fmt.Sprintf("1.%d", p+1), 5, uint32(p)*2_100)
			}
			unit(v, "1", 60, 6)
		}, "gi1 DELIVERING class 3 0 mW\ngi2 DELIVERING class 3 2100 mW\ngi3 DELIVERING class 3 4200 mW\nunit 1: 6 of 60 W"},
		// Only the ports for copper have a row.
		"one of Extreme's": {penExtreme, func(v *view) {
			for p := range 12 {
				port(v, 1001+p, 6, fmt.Sprintf("1:%d", p+1))
			}
			for p := range 3 {
				powered(v, fmt.Sprintf("1.%d", p+1), searching, 0, 0)
			}
			powered(v, "1.2", delivering, 4, 0)
			watts(v, "1.3.6.1.4.1.1916.1.27.2.1.1", "1.2", 6, 5_200)
			unit(v, "1", 100, 5)
		}, "1:1 SEARCHING\n1:2 DELIVERING class 4 5200 mW\n1:3 SEARCHING\nunit 1: 5 of 100 W"},
		// The number is the interface's.
		"one of HP's with modules": {penHP, func(v *view) {
			for p := range 2 {
				port(v, 1+p, 6, fmt.Sprintf("A%d", p+1))
				port(v, 25+p, 6, fmt.Sprintf("B%d", p+1))
				powered(v, fmt.Sprintf("1.%d", 1+p), searching, 0, 0)
				powered(v, fmt.Sprintf("2.%d", 25+p), delivering, 2, 0)
				watts(v, "1.3.6.1.4.1.11.2.14.11.1.9.1.1.1", fmt.Sprintf("2.%d", 25+p), 8, 3_300)
			}
		}, "A1 SEARCHING\nA2 SEARCHING\nB1 DELIVERING class 2 3300 mW\nB2 DELIVERING class 2 3300 mW"},
		// It counts from 0 in its names, and has no table of its own that's known.
		"one of Juniper's": {penJuniper, func(v *view) {
			for p := range 3 {
				port(v, 501+p, 6, fmt.Sprintf("ge-0/0/%d", p))
				powered(v, fmt.Sprintf("1.%d", p+1), delivering, int64(p), 0)
			}
			port(v, 601, 6, "xe-0/1/0")
		}, "ge-0/0/0 DELIVERING class 0\nge-0/0/1 DELIVERING class 1\nge-0/0/2 DELIVERING class 2"},
		"two chassis of Alcatel's": {penAlcatel, func(v *view) {
			for chassis := range 2 {
				for p := range 2 {
					port(v, 1001+chassis*100_000+p, 6, fmt.Sprintf("%d/1/%d", chassis+1, p+1))
					index := fmt.Sprintf("%d.%d", 1+chassis*1000, p+1)
					powered(v, index, delivering, 3, 0)
					watts(v, "1.3.6.1.4.1.6486.801.1.2.1.27.1.1.1.1", index, 2, uint32(4_000+1000*chassis+p))
				}
			}
		}, "1/1/1 DELIVERING class 3 4000 mW\n1/1/2 DELIVERING class 3 4001 mW\n2/1/1 DELIVERING class 3 5000 mW\n2/1/2 DELIVERING class 3 5001 mW"},
		// These two list their ports by interface, and one of them has nothing else.
		"one of Huawei's": {penHuawei, func(v *view) {
			for p := range 2 {
				port(v, 5+p, 6, fmt.Sprintf("GigabitEthernet0/0/%d", p+1))
				powered(v, fmt.Sprintf("0.%d", 5+p), delivering, 3, 0)
				watts(v, "1.3.6.1.4.1.2011.5.25.195.3.1", fmt.Sprint(5+p), 10, 6_400)
			}
		}, "GigabitEthernet0/0/1 DELIVERING class 3 6400 mW\nGigabitEthernet0/0/2 DELIVERING class 3 6400 mW"},
		"one of MikroTik's": {penMikroTik, func(v *view) {
			for p := range 3 {
				port(v, 1+p, 6, fmt.Sprintf("ether%d", p+1))
			}
			watts(v, "1.3.6.1.4.1.14988.1.1.15.1.1", "2", 6, 45)
			watts(v, "1.3.6.1.4.1.14988.1.1.15.1.1", "3", 6, 0)
		}, "ether2 4500 mW\nether3 0 mW"},
		// Its table has the numbers of the ports, and no others.
		"one of TP-Link's": {penTPLink, func(v *view) {
			for p := range 2 {
				port(v, 49_153+p, 6, fmt.Sprintf("gigabitEthernet 1/0/%d", p+1))
				watts(v, "1.3.6.1.4.1.11863.6.56.1.1.2.1.1", fmt.Sprint(p+1), 7, 53)
			}
		}, "gigabitEthernet 1/0/1 5300 mW\ngigabitEthernet 1/0/2 5300 mW"},
		"numbers that fit nothing": {penExtreme, func(v *view) {
			for p := range 3 {
				port(v, 1001+p, 6, fmt.Sprintf("1:%d", p+1))
				powered(v, fmt.Sprintf("1.%d", p+2), delivering, 3, 0)
			}
			unit(v, "1", 100, 5)
		}, "unit 1: 5 of 100 W"},
		"numbers that make no sense": {penExtreme, func(v *view) {
			for p := range 2 {
				port(v, 1001+p, 6, fmt.Sprintf("1:%d", p+1))
			}
			powered(v, "1.1", delivering, 12, 0)
			watts(v, "1.3.6.1.4.1.1916.1.27.2.1.1", "1.1", 6, 4_000_000_000)
			powered(v, "1.2", 9, 3, 0)
		}, "1:1 DELIVERING"},
		"none at all": {penCisco, func(v *view) { port(v, 1, 6, "Gi0/1") }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				test.serve(v)
				d := testDevice()
				d.PortHealth = true
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, d, a)
				s.limits.setEnterprise(test.maker)
				chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
				rows := chunk.GetSnmpInterfaces()
				if !chunk.Header.Complete {
					t.Errorf("it's incomplete: %v", chunk.Header.Errors)
				}
				for _, r := range a.Requests() { // what comes after a maker's table can be anything
					if r.PDU == snmptest.GetBulk && r.OIDs[0].HasPrefix(enterprisePrefix) {
						t.Errorf("it's asked for whatever comes after %v", r.OIDs[0])
					}
				}
				var got []string
				ports := rules.PowerPorts(rows.PowerPorts, rows.Interfaces)
				for _, i := range rows.Interfaces {
					p := ports[i.IfIndex]
					if p == nil {
						continue
					}
					line := i.GetIfName()
					if p.State != 0 {
						line += " " + strings.TrimPrefix(p.State.String(), "POWER_PORT_STATE_")
					}
					if p.Class != nil {
						line += fmt.Sprintf(" class %d", *p.Class)
					}
					if p.GetDenied() > 0 {
						line += fmt.Sprintf(" denied %d", *p.Denied)
					}
					if p.Milliwatts != nil {
						line += fmt.Sprintf(" %d mW", *p.Milliwatts)
					}
					got = append(got, line)
				}
				for _, u := range rows.PowerUnits {
					got = append(got, fmt.Sprintf("unit %d: %d of %d W", u.Group, u.GetUsedWatts(), u.GetCapacityWatts()))
				}
				if diff := cmp.Diff(test.want, strings.Join(got, "\n")); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		})
	}
}

// largeStack is a stack with as many ports as there can be: 8 units of 48, which all give power, and 200 VLANs.
func largeStack() *view {
	v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100_000))
	for u := range 8 {
		for p := range 48 {
			index := 1001 + u*1000 + p
			port(v, index, 6, fmt.Sprintf("%d:%d", u+1, p+1))
			v.Row(ifTable.entry.String(), fmt.Sprint(index), columns{14: snmptest.Counter(uint32(index)), 20: snmptest.Counter(2)})
			v.Row(dot3StatsTable.entry.String(), fmt.Sprint(index), columns{3: snmptest.Counter(uint32(index - 1)), 19: snmptest.Int(3)})
			v.Row(ifXTable.entry.String(), fmt.Sprint(index), columns{19: snmptest.Ticks(0)})
			at := fmt.Sprintf("%d.%d", u+1, p+1)
			powered(v, at, delivering, 3, 0)
			v.Row("1.3.6.1.4.1.1916.1.27.2.1.1", at, columns{6: snmptest.Gauge(6_200)})
		}
		unit(v, fmt.Sprint(u+1), 740, 298)
	}
	// A telephone on each port, which says over LLDP-MED what it is, and what it asks for.
	for p := range 8 * 48 {
		at := fmt.Sprintf("%d.%d.1", 5000+p, p+1)
		v.Row(lldpRemTable.entry.String(), at, columns{4: snmptest.Int(7), 5: snmptest.Str("a"), 6: snmptest.Int(7), 7: snmptest.Str("1")})
		v.Row(lldpXMedRemCapabilitiesTable.entry.String(), at, columns{3: snmptest.Int(3)})
		v.Row(lldpXMedRemXPoEPDTable.entry.String(), at, columns{1: snmptest.Gauge(64)})
	}
	for vlan := range 200 {
		index := 1_000_001 + vlan
		port(v, index, 53, fmt.Sprintf("VLAN %d", vlan))
		v.Row(ifTable.entry.String(), fmt.Sprint(index), columns{14: snmptest.Counter(0), 20: snmptest.Counter(0)})
		v.Row(ifXTable.entry.String(), fmt.Sprint(index), columns{19: snmptest.Ticks(0)})
	}
	// What some switches mustn't be asked for, right after tables that they are.
	v.Row(entPhysicalTree.entry.String(), "1", columns{2: snmptest.Str("made up")})
	v.Row("1.3.6.1.4.1.1916.1.2.6.1.1", "1.1001.1", columns{1: snmptest.Bytes(1)})
	v.Row("1.3.6.1.4.1.1916.1.13.2.1", "1001.1", columns{3: snmptest.Str("made up")})
	return v
}

// A switch's processor has other things to do. So it's asked for a few values at a time, only for ports, and is left alone in
// between. This is also where the numbers come from that say what it costs.
func TestPortHealthIsGentle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const each = 9 * time.Millisecond // for every value
		a := testAgent(t, map[string]*view{"": largeStack()})
		var sent []snmptest.Var
		var busy, longest time.Duration
		a.SetFaults(func(_ snmptest.Request, r *snmptest.Reply) {
			r.Delay += each * time.Duration(len(r.Vars))
			busy += r.Delay
			longest = max(longest, r.Delay)
			sent = append(sent, r.Vars...)
		})
		read := func(health bool) (*envelopev1.SnmpInterfacesRows, time.Duration) {
			sent, busy, longest = nil, 0, 0
			d := testDevice()
			d.PortHealth, d.Timeout = health, 5*time.Second
			s := open(t, d, a)
			s.limits.setEnterprise(penExtreme)
			neighbors, _ := s.read(t.Context(), lldp, standard{}, place{})
			if n := len(neighbors.GetSnmpLldp().GetNeighbors()); n != 8*48 {
				t.Errorf("there are %d neighbors", n)
			}
			started := time.Now()
			chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
			if !chunk.Header.Complete {
				t.Errorf("it's incomplete: %v", chunk.Header.Errors)
			}
			return chunk.GetSnmpInterfaces(), time.Since(started)
		}
		rows, before := read(false)
		few, values, work := len(a.Requests()), len(sent), busy
		if len(rows.PowerPorts)+len(rows.PowerUnits) > 0 || rows.Interfaces[0].InErrors != nil {
			t.Error("it asks for errors and power, though it's off")
		}
		rows, after := read(true)
		all := a.Requests()[few:]
		more := all[few:]
		t.Logf("without: %d questions, %d values, %v of work in %v", few, values, work, before)
		t.Logf("more with it: %d questions, %d values, %v of work in %v", len(more), len(sent)-values, busy-work, after-before)
		if after-before > 2*healthTime {
			t.Errorf("it takes %v", after-before)
		}
		for _, i := range rows.Interfaces {
			is := i.IfIndex < 1_000_000
			if got := i.InErrors != nil && i.OutErrors != nil && i.FcsErrors != nil && i.CountersReset != nil; got != is {
				t.Fatalf("interface %d has all four: %v", i.IfIndex, got)
			}
			if is && (*i.InErrors != i.IfIndex || *i.OutErrors != 2 || *i.FcsErrors != i.IfIndex-1) {
				t.Errorf("interface %d: %v", i.IfIndex, i)
			}
		}
		power := rules.PowerPorts(rows.PowerPorts, rows.Interfaces)
		if len(power) != 8*48 || len(rows.PowerUnits) != 8 || power[8048].GetMilliwatts() != 6_200 || power[8048].GetClass() != 3 {
			t.Errorf("%d ports with power, %d units, the last port %v", len(power), len(rows.PowerUnits), power[8048])
		}
		var last snmptest.Request
		for n, r := range more {
			if r.PDU != snmptest.Get && r.PDU != snmptest.GetNext && r.PDU != snmptest.GetBulk {
				t.Fatalf("it sent a %v", r.PDU)
			}
			if got := max(len(r.OIDs), r.MaxRepetitions); got > 12 {
				t.Errorf("it asked for %d values at once", got)
			}
			// The answer to the one before took as long as this, and then came the pause.
			if n > 0 && r.At.Sub(last.At) < 2*each*time.Duration(max(len(last.OIDs), last.MaxRepetitions))-time.Millisecond {
				t.Errorf("only %v from one question to the next, which was for %d values", r.At.Sub(last.At), max(len(last.OIDs), last.MaxRepetitions))
			}
			last = r
		}
		for _, v := range sent[values:] {
			for _, not := range []string{"1.3.6.1.4.1.1916.1.2", "1.3.6.1.4.1.1916.1.13", entPhysicalTree.entry.String()} {
				if v.OID.HasPrefix(oid.MustParse(not)) {
					t.Errorf("it went into %s", not)
				}
			}
			if v.OID[len(v.OID)-1] >= 1_000_000 {
				t.Errorf("it asked for a VLAN: %v", v.OID)
			}
		}
	})
}

// The errors of a large stack take it some seconds. That doesn't make it a switch that has enough to do, or it would only be asked for
// its power once a day.
func TestPortHealthOfALargeStackEveryHour(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, map[string]*view{"": largeStack()})
		each, values := time.Duration(0), 0
		a.SetFaults(func(_ snmptest.Request, r *snmptest.Reply) {
			r.Delay += each * time.Duration(len(r.Vars))
			values += len(r.Vars)
		})
		d := testDevice()
		d.Timeout = 5 * time.Second
		open(t, d, a).read(t.Context(), interfaces, standard{}, place{})
		each = 17 * time.Second / time.Duration(values) // without the errors, it's just below what's hard
		d.PortHealth = true
		s := open(t, d, a)
		for i := range 3 {
			s.waited = 0 // as it is before each run
			chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
			if rows := chunk.GetSnmpInterfaces(); len(rows.PowerPorts) != 8*48 || rows.Interfaces[0].InErrors == nil {
				t.Errorf("reading %d has %d ports with power, and errors: %v", i, len(rows.PowerPorts), rows.Interfaces[0].InErrors != nil)
			}
			time.Sleep(time.Hour)
		}
	})
}

// silentTo is a fault: nothing is said to questions about what's under a name.
func silentTo(under oid.OID) snmptest.Fault {
	return func(r snmptest.Request, reply *snmptest.Reply) {
		reply.Silent = reply.Silent || slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(under) })
	}
}

// It's asked for once an hour, only if somebody has turned it on, and left alone if it can't.
func TestPortHealthIsAskedForSeldom(t *testing.T) {
	t.Parallel()
	const quarters = 9
	healthy := func(r snmptest.Request) string {
		for name, t := range map[string]oid.OID{
			"e": ifTable.entry.Append(14), "p": pethPsePortTable.entry, "P": pethPsePortTable.entry.Append(12),
		} {
			about := func(under oid.OID) bool {
				return slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(under) })
			}
			if about(t) && (name != "p" || !about(pethPsePortTable.entry.Append(12))) {
				return name
			}
		}
		return ""
	}
	for name, test := range map[string]struct {
		off     bool
		fault   snmptest.Fault
		again   int // before this reading, the switch starts again
		want    string
		errors  bool // whether the first reading has them
		powered bool
	}{
		"an ordinary switch": {want: "epP - - - epP - - - epP", errors: true, powered: true},
		"off":                {off: true, want: "- - - - - - - - -"},
		"one that is slow":   {fault: snmptest.Slow(2 * time.Second), want: "epP - - - - - - - -", errors: true, powered: true},
		// It has enough to do then, so that's an hour later at the earliest, also if it does that all the time.
		"one that has started again": {again: 2, want: "epP - - - - - epP - -", errors: true, powered: true},
		// One failed question ends it, and so does the second time.
		"one that is silent about power":  {fault: silentTo(pethPsePortTable.entry), want: "ep - - - ep - - - e", errors: true},
		"one that is silent about errors": {fault: silentTo(dot3StatsTable.entry.Append(3)), want: "epP - - - epP - - - pP", powered: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				start := time.Now().Add(-1000 * time.Hour)
				up := func() snmptest.Value { return snmptest.Ticks(uint32(time.Since(start) / (10 * time.Millisecond))) }
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", up())
				port(v, 1, 6, "Gi0/1")
				v.Row(ifTable.entry.String(), "1", columns{14: snmptest.Counter(5), 20: snmptest.Counter(0)})
				v.Row(dot3StatsTable.entry.String(), "1", columns{3: snmptest.Counter(4)})
				powered(v, "1.1", delivering, 3, 0)
				unit(v, "1", 100, 5)
				a := testAgent(t, map[string]*view{"": v})
				if test.fault != nil {
					a.SetFaults(test.fault)
				}
				d := testDevice()
				d.PortHealth, d.Timeout = !test.off, 5*time.Second
				s := open(t, d, a)
				var got []string
				before := 0
				for i := range quarters {
					if test.again > 0 && i == test.again {
						start = time.Now().Add(-time.Minute)
						v.Set("1.3.6.1.2.1.1.3.0", up())
						// That shows when its forwarding table is read, and then its interfaces come next.
						if _, r := s.read(t.Context(), fdb, standard{}, place{}); !errors.Is(r.stopped, errRestarted) {
							t.Fatalf("nobody noticed the start: %v", r.stopped)
						}
					}
					v.Set("1.3.6.1.2.1.1.3.0", up())
					chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
					s.limits.numbered = time.Now()
					if !chunk.Header.Complete || slices.ContainsFunc(chunk.Header.Errors, rules.Unread) {
						t.Errorf("reading %d: %v", i, chunk.Header.Errors)
					}
					rows := chunk.GetSnmpInterfaces()
					if i == 0 {
						if got := rows.Interfaces[0].InErrors != nil; got != test.errors {
							t.Errorf("it has errors: %v", got)
						}
						if got := len(rows.PowerPorts) == 1 && len(rows.PowerUnits) == 1; got != test.powered {
							t.Errorf("it has power: %v", got)
						}
					}
					asked := ""
					for _, r := range a.Requests()[before:] {
						if what := healthy(r); what != "" && !strings.Contains(asked, what) {
							asked += what
						}
					}
					if asked == "" {
						asked = "-"
					}
					got, before = append(got, asked), len(a.Requests())
					time.Sleep(15 * time.Minute)
				}
				if got := strings.Join(got, " "); got != test.want {
					t.Errorf("it asked for %q, want %q", got, test.want)
				}
			})
		})
	}
}

// Some devices can't put a dozen values into an answer.
func TestPortHealthInSmallAnswers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
		for p := range 20 {
			port(v, 1+p, 6, fmt.Sprintf("Gi0/%d", p+1))
			v.Row(ifTable.entry.String(), fmt.Sprint(1+p), columns{14: snmptest.Counter(uint32(100 + p)), 20: snmptest.Counter(uint32(200 + p))})
		}
		a := testAgent(t, map[string]*view{"": v})
		a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			if req.PDU == snmptest.Get && len(req.OIDs) > 5 {
				r.ErrorStatus, r.Vars = snmptest.TooBig, nil
			}
		})
		d := testDevice()
		d.PortHealth = true
		asked := map[string]int{}
		for _, i := range readOne(t, d, a, interfaces).GetSnmpInterfaces().Interfaces {
			if i.GetInErrors() != 99+i.IfIndex || i.GetOutErrors() != 199+i.IfIndex || i.FcsErrors != nil {
				t.Errorf("interface %d: %v", i.IfIndex, i)
			}
		}
		for _, r := range a.Requests() {
			for _, o := range r.OIDs {
				if o.HasPrefix(dot3StatsTable.entry.Append(3)) && r.PDU == snmptest.Get && len(r.OIDs) <= 5 {
					asked["damaged"]++
				}
			}
		}
		// It has none of those, and that shows after a few ports.
		if asked["damaged"] < noneOf || asked["damaged"] > noneOf+4 {
			t.Errorf("it was asked %d times for what it doesn't have", asked["damaged"])
		}
	})
}

// A telephone says how much power it wants. That's only asked about where nobody knows how much it gets, once an hour with the rest, and
// never with the neighbors themselves. So it's known the next time that those are read.
func TestPowerThatANeighborAsksFor(t *testing.T) {
	t.Parallel()
	const asks, plain = "{device_class=ENDPOINT_3 power_required=6400}", "{device_class=ENDPOINT_3}"
	for name, test := range map[string]struct {
		off   bool
		maker uint32
		want  []string // what the first one says each time that the neighbors are read
		asked int      // questions about it in all
	}{
		"nobody knows what it gets": {maker: penJuniper, want: []string{plain, asks, asks, asks, asks, asks}, asked: 2},
		"the switch measures it":    {maker: penExtreme, want: []string{plain, plain, plain, plain, plain, plain}},
		"it's off":                  {off: true, maker: penJuniper, want: []string{plain, plain, plain, plain, plain, plain}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				for i, power := range []uint32{64, 0, 40_000} {
					at := fmt.Sprintf("%d.%d.1", 700*i, i+1)
					v.Row(lldpRemTable.entry.String(), at, columns{4: snmptest.Int(7), 5: snmptest.Str("a"), 6: snmptest.Int(7), 7: snmptest.Str("1")})
					v.Row(lldpXMedRemCapabilitiesTable.entry.String(), at, columns{3: snmptest.Int(3)})
					v.Row(lldpXMedRemXPoEPDTable.entry.String(), at, columns{1: snmptest.Gauge(power), 2: snmptest.Int(2), 3: snmptest.Int(3)})
					port(v, i+1, 6, fmt.Sprintf("ge-0/0/%d", i))
					powered(v, fmt.Sprintf("1.%d", i+1), delivering, 3, 0)
				}
				d := testDevice()
				d.PortHealth = !test.off
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, d, a)
				s.limits.setEnterprise(test.maker)
				for n, first := range test.want {
					chunk, _ := s.read(t.Context(), lldp, standard{}, place{})
					for i, one := range chunk.GetSnmpLldp().Neighbors {
						want := first
						if i > 0 { // it wants none, or more than a port can give
							want = plain
						}
						if got := medText(one.System.Med); got != want {
							t.Errorf("reading %d, neighbor %d: %s, want %s", n, i, got, want)
						}
					}
					s.read(t.Context(), interfaces, standard{}, place{})
					time.Sleep(15 * time.Minute)
				}
				if n := about(a, lldpXMedRemXPoEPDTable.entry); n != test.asked {
					t.Errorf("it was asked %d times, want %d", n, test.asked)
				}
			})
		})
	}
}

// about counts the requests for what's under a name.
func about(a *snmptest.Agent, under oid.OID) int {
	return asked(a, func(r snmptest.Request) bool {
		return slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(under) })
	})
}

// If time runs out, or the switch says nothing any more, a port has all of its numbers or none. With only some of them, the next reading
// would find thousands of new errors.
func TestPortHealthThatBreaksOff(t *testing.T) {
	t.Parallel()
	for broken := range 25 {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
			for p := range 20 {
				i := fmt.Sprint(1 + p)
				port(v, 1+p, 6, "Gi0/"+i)
				v.Row(ifTable.entry.String(), i, columns{14: snmptest.Counter(7), 20: snmptest.Counter(8)})
				v.Row(dot3StatsTable.entry.String(), i, columns{3: snmptest.Counter(6)})
				v.Row(ifXTable.entry.String(), i, columns{19: snmptest.Ticks(0)})
			}
			a, n := testAgent(t, map[string]*view{"": v}), 0
			a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
				if !slices.ContainsFunc(req.OIDs, func(o oid.OID) bool {
					return o.HasPrefix(ifTable.entry.Append(14)) || o.HasPrefix(ifTable.entry.Append(20)) || o.HasPrefix(dot3StatsTable.entry.Append(3)) || o.HasPrefix(ifXTable.entry.Append(19))
				}) {
					return
				}
				if len(req.OIDs) > 3 { // so the numbers of a port don't come together
					r.ErrorStatus, r.Vars = snmptest.TooBig, nil
				} else if n++; n > broken {
					r.Silent = true
				}
			})
			d := testDevice()
			d.PortHealth = true
			rows := readOne(t, d, a, interfaces).GetSnmpInterfaces().Interfaces
			whole := 0
			for _, i := range rows {
				has := 0
				for _, n := range []*uint32{i.InErrors, i.OutErrors, i.FcsErrors, i.CountersReset} {
					if n != nil {
						has++
					}
				}
				if has == 4 {
					whole++
				} else if has > 0 {
					t.Errorf("after %d answers, port %d has %d of its 4 numbers", broken, i.IfIndex, has)
				}
			}
			// The first answer has the switch's uptime in it, and one of these numbers. The others have three each, but for the last one
			// about the first three ports.
			numbers := max(3*broken-2, 0)
			if broken > 4 {
				numbers--
			}
			if want := numbers / 4; whole != want {
				t.Errorf("after %d answers, %d ports have their numbers, want %d", broken, whole, want)
			}
		})
	}
}

// How long the switch has been up comes with the errors, or nobody could tell a restart from many errors. If it has started while its
// interfaces were read, the errors are of no use.
func TestPortHealthKnowsTheUptime(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		fault  func(uptimes *int) snmptest.Fault
		up     uint32
		errors bool
	}{
		"nobody else has asked for it": {func(*int) snmptest.Fault { return silentTo(ifTable.entry.Append(9)) }, 9000, true},
		"it has started meanwhile": {func(uptimes *int) snmptest.Fault {
			return func(r snmptest.Request, reply *snmptest.Reply) {
				for i, v := range reply.Vars {
					if slices.Equal(v.OID, sysUpTime) && r.PDU == snmptest.Get {
						if *uptimes++; *uptimes > 1 {
							reply.Vars[i].Value = snmptest.Ticks(12)
						}
					}
				}
			}
		}, 9000, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(9000))
				port(v, 1, 6, "Gi0/1")
				v.Row(ifTable.entry.String(), "1", columns{9: snmptest.Ticks(1), 14: snmptest.Counter(7), 20: snmptest.Counter(8)})
				a := testAgent(t, map[string]*view{"": v})
				a.SetFaults(test.fault(new(int)))
				d := testDevice()
				d.PortHealth = true
				rows := readOne(t, d, a, interfaces).GetSnmpInterfaces()
				if got := rows.Interfaces[0].InErrors != nil && rows.Interfaces[0].OutErrors != nil; got != test.errors || rows.GetUpTime() != test.up || rows.UpTimeReadAfter == nil {
					t.Errorf("it has errors: %v, and has been up for %d", got, rows.GetUpTime())
				}
			})
		})
	}
}

// healthBench is a poller with one switch that has errors and power.
func healthBench(t *testing.T, state string) (*bench, *snmptest.Agent, Device) {
	b := newBench(t, 0)
	b.holds = openHolds(state)
	v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1)).Set("1.3.6.1.2.1.1.1.0", snmptest.Str("a made-up switch"))
	for p := range 20 {
		i := fmt.Sprint(1 + p)
		port(v, 1+p, 6, "Gi0/"+i)
		v.Row(ifTable.entry.String(), i, columns{14: snmptest.Counter(7), 20: snmptest.Counter(8)})
		powered(v, "1."+i, delivering, 3, 0)
	}
	a := testAgent(t, map[string]*view{"": v})
	d := testDevice()
	d.ID, d.Off = "switch", []envelopev1.Method{lldp, fdb, neighbors, envelopev1.Method_METHOD_SNMP_ADDRESSES}
	b.agents["switch"] = a
	return b, a, d
}

// forErrors is whether a request asks for errors.
func forErrors(r snmptest.Request) bool {
	return r.PDU == snmptest.Get && slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(ifTable.entry.Append(14)) })
}

// healthTimes is when it was asked for errors. Questions that follow each other count once.
func healthTimes(a *snmptest.Agent) (all []time.Time) {
	var last time.Time
	for _, r := range a.Requests() {
		if !forErrors(r) {
			continue
		}
		if r.At.Sub(last) > 2*time.Minute {
			all = append(all, r.At)
		}
		last = r.At
	}
	return all
}

// healthAt is the same in minutes since a moment.
func healthAt(a *snmptest.Agent, since time.Time) (all []int) {
	for _, at := range healthTimes(a) {
		all = append(all, int(at.Sub(since).Round(time.Minute).Minutes()))
	}
	return all
}

// Turning it on or off leaves everything else as it is, and works at once. It's never asked more often than every 55 minutes, whatever anybody
// does.
func TestTurningPortHealthOnAndOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, a, d := healthBench(t, "")
		started := time.Now()
		turn := func(version uint64, on bool) {
			d.PortHealth = on
			b.apply(version, d)
		}
		turn(1, false)
		time.Sleep(100 * time.Minute)
		turn(2, true) // the next reading is after 105 minutes
		time.Sleep(10 * time.Minute)
		turn(3, false)
		turn(4, true)
		if _, _, err := b.PollNow("switch"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(70 * time.Minute)
		turn(5, false)
		time.Sleep(3 * time.Hour)
		// PollNow has moved the readings by a few minutes.
		got := healthAt(a, started)
		if len(got) != 2 || got[0] != 105 || got[1] < 160 || got[1] > 180 {
			t.Errorf("it was asked after %v minutes", got)
		}
		// Nothing was read anew because of it: what the switch is, once an hour.
		if n := about(a, oid.MustParse("1.3.6.1.2.1.1.1")); n < 6 || n > 8 {
			t.Errorf("it was asked %d times in six hours what it is", n)
		}
	})
}

// If somebody turns it off while it's asked, that ends with the answer that's on its way.
func TestTurningPortHealthOffMeanwhile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, a, d := healthBench(t, "")
		d.PortHealth = true
		off := d
		off.PortHealth = false
		var questions atomic.Int32
		done := make(chan struct{})
		a.SetFaults(func(r snmptest.Request, _ *snmptest.Reply) {
			if r.PDU == snmptest.Get && slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(ifTable.entry.Append(14)) }) {
				if questions.Add(1) == 2 {
					close(done)
				}
			}
		})
		b.apply(1, d)
		go func() {
			<-done
			_ = b.Apply(Config{Version: 2, Devices: []Device{off}})
		}()
		time.Sleep(3 * time.Hour)
		if n, power := questions.Load(), about(a, oid.MustParse("1.3.6.1.2.1.105")); n != 2 || power > 0 {
			t.Errorf("it was asked %d times for errors, and %d for power", n, power)
		}
		for _, r := range b.taken() {
			if rows := r.Snapshot.GetSnmpInterfaces(); rows != nil && !r.Snapshot.Header.Complete {
				t.Errorf("a reading isn't complete: %v", r.Snapshot.Header)
			}
		}
	})
}

// An eye that starts again and again doesn't ask each time, but it does get to ask, however often that is.
func TestPortHealthAfterTheEyeRestarts(t *testing.T) {
	t.Parallel()
	const hour = 60
	for name, test := range map[string]struct {
		runs  []int                  // how long the eye runs each time, in minutes
		off   time.Duration          // how long it doesn't in between
		file  func(is []byte) []byte // what becomes of its file then
		times int                    // how often it asks at least
		waits bool                   // whether it doesn't know after a start when it last asked
	}{
		"now and then":        {runs: []int{70, 20, 20, 20, 90}, times: 3},
		"every 20 minutes":    {runs: slices.Repeat([]int{20}, 12), times: 3},
		"every 10 minutes":    {runs: slices.Repeat([]int{10}, 24), times: 3},
		"after three hours":   {runs: []int{hour + 10, 10}, off: 3 * time.Hour, times: 2},
		"after two days":      {runs: []int{hour + 10, hour + 10}, off: 48 * time.Hour, times: 2, waits: true},
		"without its file":    {runs: []int{hour + 10, hour + 10}, file: func([]byte) []byte { return nil }, times: 2, waits: true},
		"with a damaged file": {runs: []int{hour + 10, hour + 10}, file: func(is []byte) []byte { return is[:len(is)/2] }, times: 2, waits: true},
		"and the clock is set back": {runs: []int{hour + 10, hour + 10}, times: 2, waits: true, file: func(is []byte) []byte {
			year := fmt.Sprint(time.Now().Year())
			return []byte(strings.ReplaceAll(string(is), `"at":"`+year, `"at":"2`+year[1:3]+"9"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := filepath.Join(t.TempDir(), "state")
			synctest.Test(t, func(t *testing.T) {
				var all []time.Time
				for i, minutes := range test.runs {
					if i > 0 {
						time.Sleep(test.off)
						is, err := os.ReadFile(state)
						if err != nil {
							t.Fatal(err)
						}
						if test.file != nil {
							if err := os.WriteFile(state, test.file(is), 0o600); err != nil {
								t.Fatal(err)
							}
						}
					}
					started := time.Now()
					b, a, d := healthBench(t, state)
					d.PortHealth = true
					b.apply(1, d)
					time.Sleep(time.Duration(minutes) * time.Minute)
					b.Stop()
					asked := healthTimes(a)
					if test.waits && len(asked) > 0 && asked[0].Sub(started) < healthEvery {
						t.Errorf("start %d: it asks after %v", i, asked[0].Sub(started))
					}
					all = append(all, asked...)
				}
				if len(all) < test.times {
					t.Errorf("it asked %d times: %v", len(all), all)
				}
				for i := 1; i < len(all); i++ {
					if gap := all[i].Sub(all[i-1]); gap < healthEvery || test.off == 0 && !test.waits && gap > healthEvery+20*time.Minute {
						t.Errorf("it asked again after %v", gap)
					}
				}
			})
		})
	}
}

// A switch that has enough to do is asked once a day. That's no different if the eye starts again and again.
func TestPortHealthOfASlowSwitchAfterTheEyeRestarts(t *testing.T) {
	t.Parallel()
	state := filepath.Join(t.TempDir(), "state")
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		var all []int
		for range 30 * 3 { // hours
			b, a, d := healthBench(t, state)
			a.SetFaults(snmptest.Slow(2 * time.Second))
			d.PortHealth, d.Timeout = true, 5*time.Second
			b.apply(1, d)
			time.Sleep(20 * time.Minute)
			b.Stop()
			all = append(all, healthAt(a, began)...)
		}
		if len(all) != 2 || all[1]-all[0] < 24*60 {
			t.Errorf("it was asked after %v minutes", all)
		}
	})
}

// If the eye is ended while it asks, without being able to do anything about it, that counts as asked. Otherwise, a switch that's too much
// for it would be asked again right away, over and over.
func TestPortHealthWhenTheEyeIsKilled(t *testing.T) {
	t.Parallel()
	state := filepath.Join(t.TempDir(), "state")
	synctest.Test(t, func(t *testing.T) {
		b, a, d := healthBench(t, state)
		d.PortHealth = true
		var then atomic.Pointer[[]byte] // its file, when it asks
		a.SetFaults(func(r snmptest.Request, _ *snmptest.Reply) {
			if is, err := os.ReadFile(state); err == nil && forErrors(r) {
				then.CompareAndSwap(nil, &is)
			}
		})
		b.apply(1, d)
		time.Sleep(70 * time.Minute)
		b.Stop()
		asked := healthTimes(a)
		if len(asked) != 1 || then.Load() == nil {
			t.Fatalf("it asked at %v", asked)
		}
		if err := os.WriteFile(state, *then.Load(), 0o600); err != nil {
			t.Fatal(err)
		}
		b, a, d = healthBench(t, state)
		d.PortHealth = true
		b.apply(1, d)
		time.Sleep(70 * time.Minute)
		b.Stop()
		if again := healthTimes(a); len(again) != 1 || again[0].Sub(asked[0]) < healthEvery {
			t.Errorf("it asked at %v, and again at %v", asked[0], again)
		}
	})
}

// What neighbors ask for is still known after a restart, until it's asked again.
func TestPowerThatANeighborAsksForAfterTheEyeRestarts(t *testing.T) {
	t.Parallel()
	state := filepath.Join(t.TempDir(), "state")
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("a made-up switch")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID(fmt.Sprintf("1.3.6.1.4.1.%d.1", penJuniper))).Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
		v.Row(lldpRemTable.entry.String(), "700.1.1", columns{4: snmptest.Int(7), 5: snmptest.Str("a"), 6: snmptest.Int(7), 7: snmptest.Str("1")})
		v.Row(lldpXMedRemCapabilitiesTable.entry.String(), "700.1.1", columns{3: snmptest.Int(3)})
		v.Row(lldpXMedRemXPoEPDTable.entry.String(), "700.1.1", columns{1: snmptest.Gauge(64), 2: snmptest.Int(2), 3: snmptest.Int(3)})
		port(v, 1, 6, "ge-0/0/0")
		powered(v, "1.1", delivering, 3, 0)
		for i, run := range []struct{ off, on time.Duration }{
			{0, 100 * time.Minute},
			{0, 10 * time.Minute},
			// Now the hour is over at the start already. The interfaces come first, and nobody knows yet who the neighbors are.
			{2 * time.Hour, 50 * time.Minute},
		} {
			time.Sleep(run.off)
			b := newBench(t, 0)
			b.holds = openHolds(state)
			d := testDevice()
			d.ID, d.Off, d.PortHealth = "switch", []envelopev1.Method{fdb, neighbors, envelopev1.Method_METHOD_SNMP_ADDRESSES}, true
			b.agents["switch"] = testAgent(t, map[string]*view{"": v})
			b.apply(1, d)
			time.Sleep(run.on)
			b.Stop()
			var asks []uint32
			for _, r := range b.taken() {
				for _, n := range r.Snapshot.GetSnmpLldp().GetNeighbors() {
					asks = append(asks, n.System.Med.GetPowerRequired())
				}
			}
			if len(asks) == 0 || asks[len(asks)-1] != 6400 || i > 0 && slices.Contains(asks, 0) {
				t.Errorf("start %d: the neighbor asks for %v", i, asks)
			}
		}
	})
}
