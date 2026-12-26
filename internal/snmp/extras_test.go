package snmp

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// extraNames are what a device is only asked for if it has time to spare.
var extraNames = map[string]oid.OID{
	"last change": ifTable.entry.Append(9), "duplex": dot3StatsTable.entry, "units": entPhysicalTree.entry,
}

// asksFor returns what a request is for, if it's for one of the extras.
func asksFor(r snmptest.Request) string {
	for name, under := range extraNames {
		if r.OIDs[0].HasPrefix(under) {
			return name
		}
	}
	return ""
}

// essentials returns a snapshot of the interfaces without the extras.
func essentials(c *envelopev1.SnapshotChunk) *envelopev1.SnmpInterfacesRows {
	rows := proto.CloneOf(c.GetSnmpInterfaces())
	rows.UpTime, rows.UpTimeReadAfter, rows.EngineTime = nil, nil, nil
	rows.StpBridgeMac, rows.StpRootMac, rows.StpRootPriority = nil, nil, nil
	rows.StpRootPort, rows.StpRootIfIndex, rows.StpTimeSinceTopologyChange = nil, nil, nil
	rows.StpTopologyChanges, rows.StpMultipleTrees, rows.StpPorts, rows.StpSkipped = nil, nil, nil, nil
	for _, i := range rows.Interfaces {
		i.LastChange, i.Duplex = nil, nil
	}
	return rows
}

// Whatever goes wrong with the extras, the interfaces are as good as without them, and nobody is bothered
// with an error. After two failures, the device has its peace for a day.
func TestExtrasAreOptional(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	// Only what's asked for the extra itself goes wrong, and not a table whose end is right before it.
	broken := func(name string, how snmptest.Fault) snmptest.Fault {
		return func(r snmptest.Request, reply *snmptest.Reply) {
			if asksFor(r) == name {
				how(r, reply)
			}
		}
	}
	for name, tt := range map[string]struct {
		faults []snmptest.Fault
		has    string // what there is after a day
		// asked is how many runs asked for each extra in the first day, at most and at least once.
		asked map[string]int
	}{
		"an ordinary switch": {has: "last change, duplex, units", asked: map[string]int{"last change": 97, "duplex": 97, "units": 1}},
		"silence": {
			faults: []snmptest.Fault{broken("last change", snmptest.Silence()), broken("duplex", snmptest.Silence()), broken("units", snmptest.Silence())},
			asked:  map[string]int{"last change": 2, "duplex": 2, "units": 2},
		},
		"errors": {
			faults: []snmptest.Fault{broken("duplex", snmptest.Garbled()), broken("units", snmptest.Unauthorized())},
			has:    "last change", asked: map[string]int{"last change": 97, "duplex": 2, "units": 2},
		},
		"no clock": {
			faults: []snmptest.Fault{func(r snmptest.Request, reply *snmptest.Reply) {
				if r.PDU == snmptest.Get && len(r.OIDs) == 2 {
					reply.Vars[0].Value = snmptest.Value{Type: snmptest.NoSuchObject}
				}
			}},
			has: "duplex, units", asked: map[string]int{"last change": 2, "duplex": 97, "units": 1},
		},
		// More than 30 requests for the interfaces take it more than hardRun.
		"a slow switch": {
			faults: []snmptest.Fault{snmptest.Slow(1500 * time.Millisecond)},
			has:    "last change, duplex, units", asked: map[string]int{"last change": 1, "duplex": 1, "units": 1},
		},
		"without end": {
			faults: []snmptest.Fault{snmptest.Endless(ifTable.entry.String()+".9", func(n uint32) oid.OID { return oid.OID{n + 1} }, func(uint32) snmptest.Value { return snmptest.Ticks(1) })},
			has:    "duplex, units", asked: map[string]int{"last change": 2, "duplex": 97, "units": 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				plain := recorded(t, "access-switch")
				for _, under := range extraNames {
					plain[""].Delete(under.String())
				}
				want := essentials(readOne(t, testDevice(), testAgent(t, plain), interfaces))

				b := newBench(t, 0)
				b.apply(1, b.add("switch", "access-switch"))
				a := b.agents["switch"]
				a.SetFaults(tt.faults...)
				time.Sleep(day - time.Minute)
				has := map[string]bool{}
				for _, r := range b.taken() {
					c := r.Snapshot
					if !c.Header.Complete || errorsOf(c) != "" && c.Header.Method != envelopev1.Method_METHOD_SNMP_ADDRESSES && c.Header.Method != neighbors {
						t.Fatalf("%v: complete is %v, with %q", c.Header.Method, c.Header.Complete, errorsOf(c))
					}
					if len(c.GetSnmpSystem().GetUnits()) > 0 {
						has["units"] = true
					}
					if rows := c.GetSnmpInterfaces(); rows != nil {
						if got := essentials(c); !proto.Equal(want, got) {
							t.Fatalf("the interfaces are\n%v\nwant\n%v", got, want)
						}
						has["last change"] = has["last change"] || rows.Interfaces[0].LastChange != nil
						has["duplex"] = has["duplex"] || rows.Interfaces[0].Duplex != nil
						if (rows.Interfaces[0].LastChange != nil) != (rows.UpTime != nil) {
							t.Errorf("there's a last change without a clock, or the other way around: %v", rows)
						}
					}
				}
				for extra := range extraNames {
					if want := strings.Contains(tt.has, extra); has[extra] != want {
						t.Errorf("it has %s: %v, want %v", extra, has[extra], want)
					}
				}
				asked, last := map[string]int{}, map[string]time.Time{}
				for _, r := range a.Requests() {
					if what := asksFor(r); what != "" {
						if r.At.Sub(last[what]) > 5*time.Minute { // a new run
							asked[what]++
						}
						last[what] = r.At
					}
				}
				for what, most := range tt.asked {
					if n := asked[what]; n == 0 || n > most {
						t.Errorf("%d runs asked for %s, want at most %d", n, what, most)
					}
				}
				// The next day, it gets another chance.
				time.Sleep(2 * time.Hour)
				again := map[string]bool{}
				for _, r := range a.Requests() {
					if r.At.Sub(b.started) > day {
						again[asksFor(r)] = true
					}
				}
				if len(again) != 4 { // the three, and all else
					t.Errorf("a day later, it's asked for %v", again)
				}
			})
		})
	}
}

// It adds little to the time that a run takes, and to what a device has to answer.
func TestExtrasAreCheap(t *testing.T) {
	t.Parallel()
	for _, answer := range []time.Duration{0, 5 * time.Millisecond, 100 * time.Millisecond, 700 * time.Millisecond} {
		t.Run(fmt.Sprint(answer), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				run := func(without bool) (time.Duration, int) {
					views := recorded(t, "access-switch")
					for i := range 300 { // a large one
						index := fmt.Sprint(100 + i)
						views[""].Row(ifTable.entry.String(), index, snmptest.Columns{2: snmptest.Str("port"), 3: snmptest.Int(6), 6: snmptest.Str(""), 7: snmptest.Int(1), 8: snmptest.Int(1), 9: snmptest.Ticks(1)}).
							Row(ifXTable.entry.String(), index, snmptest.Columns{1: snmptest.Str(index), 15: snmptest.Gauge(1000), 18: snmptest.Str("")}).
							Row(dot3StatsTable.entry.String(), index, snmptest.Columns{19: snmptest.Int(3)})
					}
					a := testAgent(t, views)
					a.SetFaults(snmptest.Slow(answer))
					s := open(t, testDevice(), a)
					if without {
						s.limits.extras = map[string]*extra{"last change": {failures: maxExtraFailures}, "duplex mode": {failures: maxExtraFailures}, "spanning tree": {failures: maxExtraFailures}}
					}
					started := time.Now()
					if chunk, _ := s.read(t.Context(), interfaces, standard{}, place{}); !chunk.Header.Complete {
						t.Errorf("it's incomplete: %v", chunk.Header.Errors)
					}
					return time.Since(started), len(a.Requests())
				}
				before, few := run(true)
				after, many := run(false)
				t.Logf("%v and %d requests, instead of %v and %d", after, many, before, few)
				if most := before + 2*max(before/extraShare, minExtra) + answer; after > most {
					t.Errorf("it takes %v instead of %v, want at most %v", after, before, most)
				}
				if many > few+few/3 {
					t.Errorf("it takes %d requests instead of %d", many, few)
				}
			})
		})
	}
}

// A device that had a hard time with its interfaces is asked for less. But a list without its modules would say that somebody has
// taken them out. So it's all of them, or if that takes too long, none.
func TestUnitsOfADeviceThatHasAHardTime(t *testing.T) {
	t.Parallel()
	const chassis, module = 3, 9
	for name, test := range map[string]struct {
		each time.Duration // for an answer
		want string
	}{
		"it answers in time": {100 * time.Millisecond, "1 in 7, 7 in 0, 8 in 1, 9 in 1"},
		"it takes too long":  {1900 * time.Millisecond, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.5.0", snmptest.Str("made up"))
				// A chassis in a module of another one, as in some blade centers.
				for i, part := range map[int][2]int64{1: {chassis, 7}, 7: {module, 0}, 8: {module, 1}, 9: {module, 1}} {
					v.Row(entPhysicalTree.entry.String(), fmt.Sprint(i), snmptest.Columns{4: snmptest.Int(part[1]), 5: snmptest.Int(part[0]), 11: snmptest.Str(fmt.Sprint("EXAMPLE", i))})
				}
				a := testAgent(t, map[string]*snmptest.View{"": v})
				a.SetFaults(snmptest.Slow(test.each))
				s := open(t, testDevice(), a)
				s.limits.tried, s.limits.strained = true, true
				chunk, _ := s.read(t.Context(), systemInfo, standard{}, place{})
				var got []string
				for _, u := range chunk.GetSnmpSystem().GetUnits() {
					got = append(got, fmt.Sprintf("%d in %d", u.Index, u.GetContainedIn()))
				}
				if !chunk.Header.Complete || strings.Join(got, ", ") != test.want {
					t.Errorf("complete is %v, and it's made of %q, want %q", chunk.Header.Complete, got, test.want)
				}
			})
		})
	}
}

// Whichever single question gets no answer, or an error, once or whenever it's asked: a device is made of all of its units, or
// nothing is said about them. It's never a part of the list, for a device that has a hard time as little as for any other.
func TestUnitsWithoutOneAnswer(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 6) {
		synctest.Test(t, func(t *testing.T) {
			d := makeUp(randomFor(seed))
			read := func(strained bool, fault snmptest.Fault) (*envelopev1.SnapshotChunk, *snmptest.Agent) {
				a := testAgent(t, map[string]*snmptest.View{"": d.view})
				a.SetFaults(fault)
				s := open(t, testDevice(), a)
				defer s.close()
				s.limits.tried, s.limits.strained = true, strained
				chunk, _ := s.read(t.Context(), systemInfo, standard{}, place{})
				return chunk, a
			}
			_, a := read(false, func(snmptest.Request, *snmptest.Reply) {})
			asked := map[string]bool{}
			for _, req := range a.Requests() {
				if req.OIDs[0].HasPrefix(entPhysicalTree.entry) {
					asked[fmt.Sprint(req.OIDs)] = true
				}
			}
			all, none := 0, 0
			for question := range asked {
				for _, strained := range []bool{false, true} {
					for _, times := range []int{1, 1000} {
						for what, fault := range map[string]snmptest.Fault{"no answer": snmptest.Silence(), "an error": func(_ snmptest.Request, r *snmptest.Reply) {
							r.ErrorStatus, r.ErrorIndex, r.Vars = snmptest.GenErr, 1, nil
						}} {
							n := 0
							chunk, _ := read(strained, func(req snmptest.Request, r *snmptest.Reply) {
								if fmt.Sprint(req.OIDs) == question && n < times {
									n++
									fault(req, r)
								}
							})
							units := chunk.GetSnmpSystem().GetUnits()
							if len(units) == 0 {
								none++
								continue
							}
							all++
							if diff := cmp.Diff(d.system.Units, units, protocmp.Transform()); diff != "" {
								t.Fatalf("seed %d, %s to %s %d times, a hard time is %v (-want +got):\n%s", seed, what, question, times, strained, diff)
							}
						}
					}
				}
			}
			if len(d.system.Units) > 0 && (all == 0 || none == 0) {
				t.Errorf("seed %d: it was made of everything %d times, and of nothing %d times", seed, all, none)
			}
		})
	}
}

// A chassis with hundreds of parts isn't asked about all of them, and one that can only send a little at
// once is asked for less.
func TestUnitsOfALargeChassis(t *testing.T) {
	t.Parallel()
	const chassis, module, sensor = 3, 9, 8
	part := func(v *snmptest.View, i, in, class int, serial string) {
		v.Row(entPhysicalTree.entry.String(), fmt.Sprint(i), snmptest.Columns{
			2: snmptest.Str(strings.Repeat("a long description ", 10)), 4: snmptest.Int(int64(in)), 5: snmptest.Int(int64(class)),
			7: snmptest.Str(fmt.Sprintf("Part %d %s", i, strings.Repeat("x", 150))), 11: snmptest.Str(serial), 13: snmptest.Str(strings.Repeat("m", 100)),
		})
	}
	synctest.Test(t, func(t *testing.T) {
		views := recorded(t, "access-switch")
		v := views[""].Delete(entPhysicalTree.entry.String())
		part(v, 1, 0, chassis, "EXAMPLE1")
		for i := range 300 {
			part(v, 10+i, 1, module, fmt.Sprint("EXAMPLE-M", i))
		}
		for i := range 500 {
			part(v, 1000+i, 10+i%300, sensor, "")
		}
		// The least that an agent has to take.
		a := snmptest.New(t, snmptest.Options{Community: testCommunity, Contexts: views, MaxMessage: 484})
		s := open(t, testDevice(), a)
		s.limits.tried = true
		units := func() int {
			chunk, _ := s.read(t.Context(), systemInfo, standard{}, place{})
			if !chunk.Header.Complete || errorsOf(chunk) != "" {
				t.Errorf("complete is %v, with %q", chunk.Header.Complete, errorsOf(chunk))
			}
			for _, u := range chunk.GetSnmpSystem().Units {
				if u.SerialNumber == nil || len(u.GetName()) < 150 || len(u.GetModel()) != 100 || u.GetDescription() == "" || u.Index != 1 && u.GetContainedIn() != 1 {
					t.Errorf("a unit is %v", u)
				}
			}
			return len(chunk.GetSnmpSystem().Units)
		}
		if n := units(); n != 1+maxModules {
			t.Errorf("there are %d units", n)
		}
		if n := len(a.Requests()); n > 1200 {
			t.Errorf("that took %d requests", n)
		}
		if n := units(); n != 0 {
			t.Errorf("the second time, there are %d", n)
		}

		// It's all of them or none: a member that doesn't answer hasn't left the stack.
		s.limits.forget()
		a.SetFaults(snmptest.SilentUnder(entPhysicalTree.entry.Append(11, 200).String()))
		if n := units(); n != 0 {
			t.Errorf("there are %d units of a list with a hole", n)
		}
	})
}

// Whoever wants a device read now also gets what's only read once a day.
func TestReadNowReadsUnits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		b.apply(1, b.add("switch", "cisco-switch"))
		units := func() (n int) {
			for _, r := range b.taken() {
				n += len(r.Snapshot.GetSnmpSystem().GetUnits())
			}
			return n
		}
		time.Sleep(3 * time.Hour)
		if n := units(); n != 4 {
			t.Errorf("there are %d units", n)
		}
		if _, _, err := b.PollNow("switch"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		if n := units(); n != 4 {
			t.Errorf("after asking for it, there are %d", n)
		}
		time.Sleep(3 * time.Hour)
		if n := units(); n != 0 {
			t.Errorf("without asking, there are %d", n)
		}
		// After a restart, it can be made of something else.
		b.agents["switch"].SetFaults(running(booted(time.Now())))
		time.Sleep(10 * time.Minute)
		if n := units(); n != 4 {
			t.Errorf("after a restart, there are %d", n)
		}
	})
}
