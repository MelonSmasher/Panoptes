package snmp

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// nexus is a made-up Cisco Nexus. It has devices in each of some VLANs, and keeps those of each in a context of its own.
// Without one, it only shows VLAN 1. It has VTP's list of VLANs, and no Q-BRIDGE-MIB. That's how a public recording of a
// Nexus 3000 looks, and how SNMP::Info describes one with NX-OS 10.6(2):
//
//	https://github.com/librenms/librenms/blob/master/tests/snmpsim/nxos_n3k-3064pq.snmprec
//	https://github.com/netdisco/snmp-info/blob/master/lib/SNMP/Info/Layer3/Nexus.pm
//	https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/system-management/cisco-nexus-9000-series-nx-os-system-management-configuration-guide-101x/m-configuring-snmp.html
func nexus(devices int, vlans ...int) map[string]*snmptest.View {
	const port, tick = 436207616, 100_000 // Ethernet1/1
	v := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(tick)).
		Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), RELEASE SOFTWARE")).
		Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.12.3.1.3.1467")).Set(vtpVersion.entry.String()+".0", snmptest.Int(3))
	v.Row(ifTable.entry.String(), fmt.Sprint(port), columns{2: snmptest.Str("Ethernet1/1"), 3: snmptest.Int(typeEthernet)})
	v.Row(vlanTrunkPortTable.entry.String(), fmt.Sprint(port), columns{5: snmptest.Int(1), 14: snmptest.Int(1)})
	carried := map[int][]byte{4: make([]byte, 128), 17: make([]byte, 128), 18: make([]byte, 128), 19: make([]byte, 128)}
	out := map[string]*snmptest.View{"": v}
	for _, vlan := range slices.Concat(vlans, []int{1002}) {
		kind := 1
		if vlan == 1002 {
			kind = 2 // for FDDI
		}
		v.Row(vtpVlanTable.entry.String(), fmt.Sprint("1.", vlan), columns{2: snmptest.Int(1), 3: snmptest.Int(int64(kind)), 4: snmptest.Str(fmt.Sprintf("made-up %d", vlan))})
		list := carried[[]int{4, 17, 18, 19}[vlan/1024]]
		list[vlan%1024/8] |= 0x80 >> (vlan % 8)
		of := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(tick)).Set(dot1dTpAgingTime.entry.String()+".0", snmptest.Int(1800))
		of.Row(dot1dBasePortTable.entry.String(), "1", columns{2: snmptest.Int(port)})
		for i := range devices {
			of.Row(dot1dTpFdbTable.entry.String(), fmt.Sprintf("2.0.94.%d.%d.%d", vlan/256, vlan%256, i), columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		}
		if kind == 1 {
			out[fmt.Sprint("vlan-", vlan)] = of
		}
		if vlan == 1 {
			for _, x := range of.Vars() {
				v.Set(x.OID.String(), x.Value)
			}
		}
	}
	for column, list := range carried {
		v.Row(vlanTrunkPortTable.entry.String(), fmt.Sprint(port), columns{column: snmptest.Bytes(list...)})
	}
	return out
}

func upTo(n int) (all []int) {
	for i := range n {
		all = append(all, 1+10*i)
	}
	return all
}

// nexusBench reads only the interfaces and the forwarding tables of a switch.
func nexusBench(t *testing.T, a *snmptest.Agent, v3 bool, edit ...func(*Device)) *bench {
	b := newBench(t, 0)
	d := testDevice()
	if v3 {
		d = overV3(d)
	}
	d.ID, d.Profile = "switch", ProfileAuto
	d.Off = []envelopev1.Method{lldp, envelopev1.Method_METHOD_SNMP_CDP, neighbors, envelopev1.Method_METHOD_SNMP_ADDRESSES}
	for _, f := range edit {
		f(&d)
	}
	b.agents["switch"] = a
	b.apply(1, d)
	return b
}

// says gives a switch another version, or makes it another one altogether.
func says(views map[string]*snmptest.View, descr string) map[string]*snmptest.View {
	views[""].Set("1.3.6.1.2.1.1.1.0", snmptest.Str(descr))
	return views
}

func nxos(platform, version string) string {
	return "Cisco NX-OS(tm) " + platform + ", Software (" + platform + "-dk9), Version " + version + ", RELEASE SOFTWARE"
}

// saysNothingAbout is a fault: nothing is said about these contexts.
func saysNothingAbout(contexts ...string) snmptest.Fault {
	return func(r snmptest.Request, reply *snmptest.Reply) {
		reply.Silent = reply.Silent || slices.Contains(contexts, r.Context)
	}
}

// roundsAreWhole checks that as many tables come from each round as it says. Ingest waits for all of them.
func roundsAreWhole(t *testing.T, results []Result) {
	t.Helper()
	type round struct {
		began time.Time
		count uint32
	}
	came := map[round]uint32{}
	for _, r := range results {
		if h := r.Snapshot.Header; h.Method == fdb && h.Complete && h.Target.GetDevice().Context.GetVlanCount() > 0 {
			c := h.Target.GetDevice().Context
			came[round{c.VlanRound.AsTime(), c.VlanCount}]++
		}
	}
	if len(came) == 0 {
		t.Error("there's no round")
	}
	for r, n := range came {
		if n != r.count {
			t.Errorf("the round at %v says %d tables, and %d came", r.began, r.count, n)
		}
	}
}

// tablesOf are the forwarding tables that were read to their end, by VLAN, with how often. 0 is the one without a context.
func tablesOf(results []Result) map[uint32]int {
	all := map[uint32]int{}
	for _, r := range results {
		if h := r.Snapshot.Header; h.Method == fdb && h.Complete {
			all[h.Target.GetDevice().Context.GetVlanId()]++
		}
	}
	return all
}

// hosts are the MAC addresses in forwarding tables, by the VLAN that they're from.
func hosts(results []Result) map[uint32]map[string]bool {
	all := map[uint32]map[string]bool{}
	for _, r := range results {
		vlan := r.Snapshot.Header.Target.GetDevice().Context.GetVlanId()
		for _, e := range r.Snapshot.GetSnmpFdb().GetEntries() {
			if all[vlan] == nil {
				all[vlan] = map[string]bool{}
			}
			all[vlan][fmt.Sprintf("%x", e.Mac)] = true
		}
	}
	return all
}

func count(all map[uint32]map[string]bool) (n int) {
	for _, macs := range all {
		n += len(macs)
	}
	return n
}

func fdbHealth(t *testing.T, b *bench) MethodHealth {
	t.Helper()
	all := b.health("switch").Methods
	i := slices.IndexFunc(all, func(m MethodHealth) bool { return m.Method == fdb })
	if i < 0 {
		t.Fatal("nobody has read the forwarding tables")
	}
	return all[i]
}

// inContext counts the requests about the contexts of VLANs.
func inContext(a *snmptest.Agent) int {
	return asked(a, func(r snmptest.Request) bool { return r.Context != "" })
}

// The devices in all VLANs of a Nexus are found, with SNMPv2c and with SNMPv3.
func TestNexusKeepsEachVLANApart(t *testing.T) {
	t.Parallel()
	for name, v3 := range map[string]bool{"v2c": false, "v3": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := nexusBench(t, testAgent(t, nexus(25, upTo(12)...)), v3)
				time.Sleep(10 * time.Minute)
				results := b.taken()
				all := hosts(results)
				if count(all) != 300 || len(all) != 12 || len(all[111]) != 25 {
					t.Errorf("there are %d devices in %d VLANs, want 300 in 12", count(all), len(all))
				}
				different := map[string]bool{}
				for _, macs := range all {
					maps.Copy(different, macs)
				}
				if len(different) != 300 {
					t.Errorf("only %d of the devices are different ones", len(different))
				}
				// People are told once that nobody has tried this on a real one.
				if h := fdbHealth(t, b); !h.Complete || len(h.Errors) != 1 || !strings.HasPrefix(h.Errors[0].Message, "read VLAN by VLAN") {
					t.Errorf("health %+v", h)
				}
				for _, r := range results {
					if rows := r.Snapshot.GetSnmpInterfaces(); rows != nil && (len(rows.Vlans) != 12 || len(rows.Vlans[3].GetPorts().GetEgressIfIndexes()) != 1) {
						t.Errorf("its VLANs are %v", rows.Vlans)
					}
				}
			})
		})
	}
}

// If it doesn't answer for its VLANs, what it does show is read, and somebody is told. Over SNMPv3, it says no, and over SNMPv2c,
// it says nothing, which can also mean that it's busy. It isn't asked for them all the time: some log each question.
func TestNexusThatRefuses(t *testing.T) {
	t.Parallel()
	for name, v3 := range map[string]bool{"v2c": false, "v3": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, map[string]*snmptest.View{"": nexus(25, upTo(12)...)[""]})
				b := nexusBench(t, a, v3)
				time.Sleep(55 * time.Minute)
				if all := hosts(b.taken()); count(all) != 25 || len(all[0]) != 25 {
					t.Errorf("there are %d devices in %d tables, want the 25 of VLAN 1", count(all), len(all))
				}
				h, word := fdbHealth(t, b), "didn't answer for the community string with @11 after it. Either it was busy"
				if v3 {
					word = "refused the context vlan-11"
				}
				if !h.Complete || len(h.Errors) != 1 || !strings.HasPrefix(h.Errors[0].Message, "only the devices of VLAN 1 can be read") || !strings.Contains(h.Errors[0].Message, word) {
					t.Errorf("health %+v", h)
				}
				if n := inContext(a); n > noneAnswer {
					t.Errorf("it was asked %d times in an hour for what it refuses", n)
				}
				if h.Finished.Sub(h.Started) > time.Second {
					t.Errorf("a run still takes %v", h.Finished.Sub(h.Started))
				}
				// Somebody allows it, and has it read again.
				a.SetViews(nexus(25, upTo(12)...))
				if _, _, err := b.PollNow("switch"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(3 * time.Minute) // over SNMPv2c, it takes two rounds to be sure
				if all := hosts(b.taken()); count(all) != 300 || len(all[0]) > 0 {
					t.Errorf("once it's allowed, there are %d devices", count(all))
				}
			})
		})
	}
}

// Once a switch has answered for its VLANs, its table without a context is never read as if it were all: ingest would take
// all other devices for gone. Nor is a table read as empty that the switch only doesn't show. Whatever stops working, for
// however long, and also when somebody has it read again.
func TestNexusThatChangesItsMind(t *testing.T) {
	t.Parallel()
	vlans := []uint32{1, 11, 21}
	for name, test := range map[string]struct {
		change func(map[string]*snmptest.View) map[string]*snmptest.View
		faults []snmptest.Fault
		goesOn bool // its VLANs are still read
	}{
		"it turns its VLANs down": {change: func(all map[string]*snmptest.View) map[string]*snmptest.View {
			return map[string]*snmptest.View{"": all[""]}
		}},
		"it's silent about its VLANs": {faults: []snmptest.Fault{saysNothingAbout("vlan-1", "vlan-11", "vlan-21")}},
		"VTP is empty": {goesOn: true, change: func(all map[string]*snmptest.View) map[string]*snmptest.View {
			all[""].Delete(vtpVlanTable.entry.String())
			return all
		}},
		"VTP times out": {goesOn: true, faults: []snmptest.Fault{func(r snmptest.Request, reply *snmptest.Reply) {
			reply.Silent = reply.Silent || slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(vtpVlanTable.entry) })
		}}},
		"its VLANs are empty": {change: func(all map[string]*snmptest.View) map[string]*snmptest.View {
			for _, vlan := range vlans {
				all[fmt.Sprint("vlan-", vlan)] = snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
			}
			return all
		}},
		// VLAN 1 is what it shows anyway, so that says nothing about the others.
		"all but VLAN 1 are empty": {change: func(all map[string]*snmptest.View) map[string]*snmptest.View {
			for _, vlan := range vlans[1:] {
				all[fmt.Sprint("vlan-", vlan)] = snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
			}
			return all
		}},
	} {
		for how, again := range map[string]bool{"by itself": false, "and somebody has it read again": true} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					a := testAgent(t, nexus(5, upTo(3)...))
					b := nexusBench(t, a, true)
					time.Sleep(10 * time.Minute)
					if n := count(hosts(b.taken())); n != 15 {
						t.Fatalf("there are %d devices at first", n)
					}
					if test.change != nil {
						a.SetViews(test.change(nexus(5, upTo(3)...)))
					}
					a.SetFaults(test.faults...)
					if again {
						if _, _, err := b.PollNow("switch"); err != nil {
							t.Fatal(err)
						}
					}
					for range 13 { // and what's been learned about it is learned anew
						time.Sleep(2 * time.Hour)
						results := b.taken()
						tables := tablesOf(results)
						if tables[0] > 0 || !test.goesOn && len(tables) > 0 || test.goesOn && count(hosts(results)) != 15 {
							t.Fatalf("these tables were read: %v", tables)
						}
						if h := fdbHealth(t, b); h.Complete != test.goesOn || !test.goesOn && len(h.Errors) == 0 {
							t.Fatalf("health %+v", h)
						}
						// Ingest keeps the VLANs that it knows if they're missing and this is said.
						for _, r := range results {
							if rows := r.Snapshot.GetSnmpInterfaces(); rows != nil && (!r.Snapshot.Header.Complete || len(rows.Vlans) == 0 &&
								!slices.ContainsFunc(r.Snapshot.Header.Errors, func(e *envelopev1.SnapshotError) bool { return e.GetSubject() == vtpVlanTable.name })) {
								t.Fatalf("the interfaces: %v", r.Snapshot.Header)
							}
						}
					}
					// Once it's as before, everything is read again.
					a.SetFaults()
					a.SetViews(nexus(5, upTo(3)...))
					time.Sleep(4 * time.Hour)
					if n := count(hosts(b.taken())); n != 15 {
						t.Errorf("there are %d devices in the end", n)
					}
				})
			})
		}
	}
}

// An eye that starts anew knows nothing of what a switch has answered. It says that some of it is missing.
func TestNexusAfterTheEyeRestarts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, nexus(5, upTo(3)...))
		a.SetFaults(saysNothingAbout("vlan-1", "vlan-11", "vlan-21"))
		b := nexusBench(t, a, true)
		time.Sleep(50 * time.Minute)
		if tables := tablesOf(b.taken()); len(tables) != 1 || tables[0] == 0 {
			t.Errorf("these tables were read: %v", tables)
		}
		if h := fdbHealth(t, b); len(h.Errors) != 1 || !strings.Contains(h.Errors[0].Message, "Either it was busy") {
			t.Errorf("health %+v", h)
		}
		a.SetFaults()
		time.Sleep(time.Hour)
		if all := hosts(b.taken()); count(all) != 5+15 { // those of VLAN 1 were read without a context at first
			t.Errorf("there are %d devices once it answers", count(all))
		}
	})
}

// Many VLANs are spread over some rounds, each often enough that nobody takes its devices for gone. There's a limit to that,
// and people are told once it's reached.
func TestManyVLANsTakeTurns(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		vlans, most int
		longest     time.Duration
		platform    string
		version     string
	}{
		{40, 40, 20 * time.Minute, "n9000", "9.3(8)"},
		{200, 67, 50 * time.Minute, "n9000", "9.3(8)"},
		{400, 128, 65 * time.Minute, "n9000", "9.3(8)"},
		{100, 32, 65 * time.Minute, "n5000", "7.3(8)N1(1)"},
	} {
		t.Run(fmt.Sprint(test.vlans, " on ", test.platform), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, says(nexus(1, upTo(test.vlans)...), nxos(test.platform, test.version)))
				b := nexusBench(t, a, true)
				time.Sleep(4 * time.Hour)
				last, longest, rounds := map[uint32]time.Time{}, time.Duration(0), map[time.Time]int{}
				var round, before time.Time
				results := b.taken()
				roundsAreWhole(t, results)
				for _, r := range results {
					h := r.Snapshot.Header
					if h.Method != fdb || !h.Complete {
						continue
					}
					at, vlan := h.StartedAt.AsTime(), h.Target.GetDevice().Context.GetVlanId()
					if at.Sub(before) > time.Minute {
						round = at
					}
					before = at
					rounds[round]++
					if was, again := last[vlan]; again {
						longest = max(longest, at.Sub(was))
					}
					last[vlan] = at
				}
				if len(last) != test.vlans || longest > test.longest {
					t.Errorf("%d of %d VLANs were read, and one had to wait for %v", len(last), test.vlans, longest)
				}
				for _, n := range rounds {
					if n > test.most {
						t.Errorf("a round has %d VLANs, want at most %d", n, test.most)
					}
				}
				if told := strings.Contains(fdbHealth(t, b).Errors[0].Message, "minutes until all have been"); told != (test.longest > time.Hour) {
					t.Errorf("health %+v", fdbHealth(t, b))
				}
				// How long it's left alone between two questions about VLANs.
				var was time.Time
				least := time.Hour
				for _, r := range a.Requests() {
					if r.Context != "" && !was.IsZero() {
						least = min(least, r.At.Sub(was))
					}
					if was = r.At; r.Context == "" {
						was = time.Time{}
					}
				}
				want := 100 * time.Millisecond
				if test.platform == "n5000" {
					want = 1100 * time.Millisecond
				}
				if least != want {
					t.Errorf("there are %v between two questions, want %v", least, want)
				}
			})
		})
	}
}

// Some VLANs that say nothing don't keep the others from being read, however low their numbers are. And they aren't asked for all
// the time: with SNMPv2c, a switch can log that.
func TestSilentVLANsAreInNobodysWay(t *testing.T) {
	t.Parallel()
	for name, v3 := range map[string]bool{"v2c": false, "v3": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				views := nexus(5, upTo(30)...)
				quiet := []string{"vlan-11", "vlan-21", "vlan-31", "vlan-51", "vlan-61"} // the lowest ones among them
				for _, vlan := range quiet {
					delete(views, vlan)
				}
				a := testAgent(t, views)
				b := nexusBench(t, a, v3)
				time.Sleep(time.Hour)
				if all := hosts(b.taken()); len(all) != 25 {
					t.Errorf("%d of the 25 VLANs that answer were read in an hour", len(all))
				}
				if h := fdbHealth(t, b); !slices.ContainsFunc(h.Errors, func(e *envelopev1.SnapshotError) bool {
					return strings.Contains(e.Message, "didn't answer for 5 of its 30 VLANs, such as 11")
				}) {
					t.Errorf("health %+v", h)
				}
				before := len(a.Refused())
				if before > 12 { // two for each, and some for finding out whether it keeps them apart
					t.Errorf("it was asked %d times for what it doesn't have", before)
				}
				time.Sleep(10 * time.Hour)
				if n := len(a.Refused()) - before; n > 11*2*len(quiet) {
					t.Errorf("it was asked %d times for what it doesn't have in ten hours", n)
				}
				last := map[uint32]time.Time{}
				for _, r := range b.taken() {
					if h := r.Snapshot.Header; h.Method == fdb && h.Complete {
						vlan := h.Target.GetDevice().Context.GetVlanId()
						if was := last[vlan]; !was.IsZero() && h.StartedAt.AsTime().Sub(was) > 50*time.Minute {
							t.Errorf("VLAN %d had to wait for %v", vlan, h.StartedAt.AsTime().Sub(was))
						}
						last[vlan] = h.StartedAt.AsTime()
					}
				}
			})
		})
	}
}

// While somebody changes its login, only a few messages in a row may go unanswered, or the switch could lock the user out. Silence about a
// VLAN isn't one of those.
func TestNexusWhileItsLoginChanges(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, nexus(5, upTo(10)...))
		a.SetFaults(saysNothingAbout("vlan-11", "vlan-21", "vlan-31", "vlan-61"))
		b := nexusBench(t, a, true, func(d *Device) { d.Change = &Change{ID: "a change"} }) // the new one is kept back for now
		for hour := range 3 {
			time.Sleep(time.Hour)
			if all := hosts(b.taken()); len(all) != 6 {
				t.Errorf("hour %d: %d of the 6 VLANs that answer were read", hour, len(all))
			}
			if h := b.Health(); len(h) != 1 || h[0].Failure != nil || !h[0].Change.ReadsWithOld {
				t.Errorf("hour %d: health %+v", hour, h)
			}
		}
	})
}

// The same if many fall silent at once, while the others go on. However many they are, those that answer are read in time. Among
// them is the one that has shown until then that the switch keeps its VLANs apart, and all with low numbers.
func TestManySilentVLANs(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		vlans, silent int
		settled       time.Duration // how long it may take until the others are read in time again
	}{{40, 15, 0}, {100, 70, 4 * time.Hour}} {
		t.Run(fmt.Sprint(test.silent, " of ", test.vlans), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, nexus(1, upTo(test.vlans)...))
				b := nexusBench(t, a, true)
				time.Sleep(2 * time.Hour)
				last := map[uint32]time.Time{}
				note := func(results []Result, most time.Duration) {
					for _, r := range results {
						h := r.Snapshot.Header
						if h.Method != fdb || !h.Complete {
							continue
						}
						at, vlan := h.StartedAt.AsTime(), h.Target.GetDevice().Context.GetVlanId()
						if waited := at.Sub(last[vlan]); most > 0 && waited > most {
							t.Errorf("VLAN %d had to wait for %v", vlan, waited)
						}
						last[vlan] = at
					}
				}
				note(b.taken(), 0)
				var quiet []string
				for _, vlan := range upTo(test.vlans)[:test.silent] {
					quiet = append(quiet, fmt.Sprint("vlan-", vlan))
				}
				a.SetFaults(saysNothingAbout(quiet...))
				if _, _, err := b.PollNow("switch"); err != nil { // so it has to show again that it keeps them apart
					t.Fatal(err)
				}
				time.Sleep(test.settled)
				note(b.taken(), 0)
				time.Sleep(10 * time.Hour)
				note(b.taken(), 50*time.Minute)
				for i, vlan := range upTo(test.vlans) {
					if since := time.Since(last[uint32(vlan)]); i >= test.silent && since > 50*time.Minute { //nolint:gosec // it's small
						t.Errorf("nobody has read VLAN %d for %v", vlan, since)
					}
				}
			})
		})
	}
}

// Only a Nexus whose own answers say so is asked for each VLAN.
func TestWhoIsAskedForEachVLAN(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change  func(map[string]*snmptest.View)
		devices int
		tables  string
		// It isn't asked for VTP or for a VLAN at all.
		never bool
		told  string // why there's only VLAN 1
	}{
		"it has one table for all VLANs": {change: func(all map[string]*snmptest.View) {
			all[""].Row(dot1qTpFdbTable.entry.String(), "11.2.0.94.0.0.10", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		}, devices: 1, tables: "[0]"},
		"it has no list of VLANs": {change: func(all map[string]*snmptest.View) {
			all[""].Delete(vtpVlanTable.entry.String())
		}, devices: 5, tables: "[0]", told: "only the devices of VLAN 1 are read, because the switch doesn't list its VLANs"},
		"another maker's": {change: func(all map[string]*snmptest.View) {
			all[""].Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.8072.3.2.10"))
		}, devices: 5, tables: "[0]", never: true},
		"a small switch of Cisco's":  {change: func(all map[string]*snmptest.View) { says(all, "28-Port Gigabit Managed Switch") }, devices: 5, tables: "[0]", never: true},
		"a firewall":                 {change: func(all map[string]*snmptest.View) { says(all, "Cisco Adaptive Security Appliance Version 1.2(3)") }, devices: 5, tables: "[0]", never: true},
		"a controller":               {change: func(all map[string]*snmptest.View) { says(all, "Cisco Controller") }, devices: 5, tables: "[0]", never: true},
		"a fabric interconnect":      {change: func(all map[string]*snmptest.View) { says(all, nxos("ucs", "1.2(3)N2(4.5)")) }, devices: 5, tables: "[0]", never: true},
		"a switch for storage":       {change: func(all map[string]*snmptest.View) { says(all, nxos("m9100", "9.4(1)")) }, devices: 5, tables: "[0]", never: true},
		"a version with a known bug": {change: func(all map[string]*snmptest.View) { says(all, nxos("n7000", "6.2(8)")) }, devices: 5, tables: "[0]", never: true},
		// It takes any context for the default one, so all VLANs would seem to have the same devices.
		"it answers for a VLAN that it doesn't have": {change: func(all map[string]*snmptest.View) {
			for vlan := range 4095 {
				all[fmt.Sprint("vlan-", vlan)] = all[""]
			}
		}, devices: 5, tables: "[0]"},
		// The same, and it hasn't seen anybody yet.
		"it answers for a VLAN that it doesn't have, and nobody is there": {change: func(all map[string]*snmptest.View) {
			all[""].Delete(dot1dTpFdbTable.entry.String())
			for vlan := range 4095 {
				all[fmt.Sprint("vlan-", vlan)] = all[""]
			}
		}, devices: 0, tables: "[]"},
		// It knows the context, says how long it has been up, and shows nothing else.
		"it shows nothing in its VLANs": {change: func(all map[string]*snmptest.View) {
			for vlan := range 4095 {
				all[fmt.Sprint("vlan-", vlan)] = snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
			}
		}, devices: 5, tables: "[0]", told: "only the devices of VLAN 1 are read, because the switch shows nothing for any other"},
		"VLAN 1 is empty": {change: func(all map[string]*snmptest.View) {
			all[""].Delete(dot1dTpFdbTable.entry.String())
			all["vlan-1"].Delete(dot1dTpFdbTable.entry.String())
		}, devices: 10, tables: "[11 21]"},
		"VLAN 21 isn't on any port": {change: func(all map[string]*snmptest.View) {
			list := make([]byte, 128)
			list[0], list[1] = 0x40, 0x10 // 1 and 11
			all[""].Row(vlanTrunkPortTable.entry.String(), "436207616", columns{4: snmptest.Bytes(list...)})
		}, devices: 10, tables: "[1 11]"},
		"it doesn't say which ports are trunks": {change: func(all map[string]*snmptest.View) {
			all[""].Delete(vlanTrunkPortTable.entry.String() + ".14")
		}, devices: 15, tables: "[1 11 21]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				all := nexus(5, upTo(3)...)
				test.change(all)
				a := testAgent(t, all)
				b := nexusBench(t, a, true)
				time.Sleep(10 * time.Minute)
				results := b.taken()
				found := hosts(results)
				var tables []uint32
				for vlan := range found {
					tables = append(tables, vlan)
				}
				slices.Sort(tables)
				if fmt.Sprint(tables) != test.tables || count(found) != test.devices {
					t.Errorf("%d devices in the tables %v, want %d in %s", count(found), tables, test.devices, test.tables)
				}
				if test.tables == "[]" && tablesOf(results)[0] == 0 {
					t.Error("its one table wasn't read")
				}
				if n := about(a, vtpVlanTable.entry) + inContext(a); test.never && n > 0 {
					t.Errorf("it was asked for VLANs %d times", n)
				}
				told := ""
				for _, e := range fdbHealth(t, b).Errors {
					if strings.HasPrefix(e.Message, "only the devices of VLAN 1") {
						told += e.Message
					}
				}
				if told != test.told {
					t.Errorf("it's told that %q, want %q", told, test.told)
				}
			})
		})
	}
}

// If only VLAN 1 is in use, there's nothing to ask for, and nothing is missing.
func TestNexusWithOneVLAN(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, nexus(5, 1))
		b := nexusBench(t, a, false)
		time.Sleep(3 * time.Hour)
		if h := fdbHealth(t, b); count(hosts(b.taken())) != 5 || inContext(a) > 0 || len(h.Errors) > 0 {
			t.Errorf("it was asked %d times about VLANs, health %+v", inContext(a), h)
		}
	})
}

// A switch that turns VTP down, or says nothing about it, still has interfaces and a forwarding table.
func TestNexusWithoutVTP(t *testing.T) {
	t.Parallel()
	for name, fault := range map[string]func(*snmptest.Reply){
		"it says no":      func(r *snmptest.Reply) { r.ErrorStatus, r.ErrorIndex, r.Vars = 16, 1, nil },
		"it fails":        func(r *snmptest.Reply) { r.ErrorStatus, r.ErrorIndex, r.Vars = 5, 1, nil },
		"it says nothing": func(r *snmptest.Reply) { r.Silent = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, nexus(5, upTo(3)...))
				a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
					if slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(oid.MustParse("1.3.6.1.4.1.9.9.46")) }) {
						fault(reply)
					}
				})
				b := nexusBench(t, a, true)
				time.Sleep(50 * time.Minute)
				results := b.taken()
				if tables := tablesOf(results); len(tables) != 1 || tables[0] < 2 {
					t.Errorf("these tables were read: %v", tables)
				}
				for _, r := range results {
					if h := r.Snapshot.Header; !h.Complete {
						t.Errorf("a reading isn't complete: %v", h)
					}
				}
			})
		})
	}
}

// The first question is whether it has one table for all VLANs. Without an answer to that, nothing is read, and asked again.
func TestNexusThatSkipsAQuestion(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, nexus(5, upTo(3)...))
		a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
			reply.Silent = reply.Silent || r.Context == "" && slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return o.HasPrefix(dot1qTpFdbTable.entry) })
		})
		b := nexusBench(t, a, true)
		time.Sleep(20 * time.Minute)
		if tables := tablesOf(b.taken()); len(tables) > 0 || inContext(a) > 0 {
			t.Errorf("these tables were read: %v", tables)
		}
		a.SetFaults()
		time.Sleep(2 * time.Hour)
		if n := count(hosts(b.taken())); n != 15 {
			t.Errorf("there are %d devices once it answers", n)
		}
	})
}

// Somebody can say whether a Nexus is read VLAN by VLAN, whatever its version is.
func TestNexusThatSomebodyDecidedAbout(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		careful Careful
		version string
		devices int
		told    string
	}{
		"never":                    {CarefulNever, "9.3(8)", 5, "not asked, because somebody has turned it off"},
		"an old version":           {CarefulAuto, "7.0(3)I7(8)", 5, "not asked, because version 7.0(3)I7(8) of NX-OS has bugs"},
		"an old version, anyway":   {CarefulAnyway, "7.0(3)I7(8)", 15, "read VLAN by VLAN"},
		"it doesn't say which one": {CarefulAuto, "", 5, "it isn't known"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := testDevice()
				d.ID, d.Profile, d.Careful = "switch", ProfileAuto, test.careful
				a := testAgent(t, says(nexus(5, upTo(3)...), nxos("n9000", test.version)))
				b.agents["switch"] = a
				b.apply(1, d)
				time.Sleep(50 * time.Minute)
				h := fdbHealth(t, b)
				if test.version == "" {
					test.told = "doesn't say which version"
				}
				if n := count(hosts(b.taken())); n != test.devices || !h.Complete || len(h.Errors) != 1 || !strings.Contains(h.Errors[0].Message, test.told) {
					t.Errorf("there are %d devices, health %+v", n, h)
				}
				if n := inContext(a) + about(a, vtpVlanTable.entry); (n > 0) != (test.careful == CarefulAnyway) {
					t.Errorf("it was asked about VLANs %d times", n)
				}
			})
		})
	}
}

// A Nexus was read VLAN by VLAN, and then it isn't any more: it got a version of which nobody knows whether it's safe, or somebody has
// turned it off. Its list of VLANs isn't asked for then, and it says so each time. Without that, ingest would take them for gone.
func TestNexusThatIsNotAskedAnyMore(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]bool{"another version": false, "somebody has turned it off": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, says(nexus(5, upTo(3)...), nxos("n7000", "8.2(5)")))
				var device Device
				b := nexusBench(t, a, true, func(d *Device) { device = *d })
				time.Sleep(2 * time.Hour)
				if n := count(hosts(b.taken())); n != 15 {
					t.Fatalf("there are %d devices at first", n)
				}
				if off {
					device.Careful = CarefulNever
					b.apply(2, device)
				} else {
					a.SetViews(says(nexus(5, upTo(3)...), nxos("n7000", "8.4(3)")))
				}
				time.Sleep(90 * time.Minute)
				b.taken()
				time.Sleep(5 * time.Hour)
				read := 0
				for _, r := range b.taken() {
					h := r.Snapshot.Header
					if vlan := h.Target.GetDevice().Context.GetVlanId(); vlan != 0 {
						t.Errorf("VLAN %d was read", vlan)
					}
					rows := r.Snapshot.GetSnmpInterfaces()
					if rows == nil {
						continue
					}
					if read++; !h.Complete || len(rows.Vlans) > 0 || !slices.ContainsFunc(h.Errors, func(e *envelopev1.SnapshotError) bool {
						return e.GetSubject() == vtpVlanTable.name && e.GetMessage() == "not asked, because only the devices of VLAN 1 are read"
					}) {
						t.Errorf("it doesn't say that its VLANs are missing: %v", h)
					}
				}
				if read == 0 {
					t.Error("its interfaces weren't read")
				}
			})
		})
	}
}

// The switch goes back to a version with a bug, or somebody puts an older one in its place, right after its version was read. No
// question about a VLAN goes to it, and none about VTP. It's asked for its version together with its uptime, and either gives it away.
// The uptime can be shorter or longer, go on as if nothing had happened, always be the same, or not be said at all. If it doesn't say its
// version any more, and its uptime tells nothing, that's as if it had another one.
func TestNexusThatWentBack(t *testing.T) {
	t.Parallel()
	const silent, goesOn, still, stillAndSilent = -1, -2, -3, -4
	for name, up := range map[string]time.Duration{
		"an older version": 0, "an older switch that has been up for a year": 365 * 24 * time.Hour, "an older switch that doesn't say how long it has been up": silent,
		"an older version, and its uptime goes on": goesOn, "an older version, and its uptime stands still": still, "its uptime stands still, and it doesn't say its version": stillAndSilent,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				views := nexus(5, upTo(3)...)
				a := testAgent(t, views)
				began := booted(time.Now().Add(-time.Hour))
				if up != still && up != stillAndSilent {
					a.SetFaults(running(began))
				}
				nexusBench(t, a, true)
				time.Sleep(3*time.Hour + 5*time.Minute)
				harmful := func() int {
					return inContext(a) + about(a, oid.MustParse("1.3.6.1.4.1.9.9.46")) + about(a, vmMembershipTable.entry)
				}
				before := harmful()
				says(views, nxos("n7000", "6.2(8)"))
				switch up {
				case silent:
					a.SetFaults()
					views[""].Delete(sysUpTime.String())
				case stillAndSilent:
					views[""].Delete("1.3.6.1.2.1.1.1")
				case goesOn, still:
				default:
					began.set(time.Now().Add(-up))
				}
				time.Sleep(26 * time.Hour)
				if n := harmful(); before == 0 || n > before {
					t.Errorf("it was asked %d times before, and %d times after", before, n-before)
				}
			})
		})
	}
}

// A switch that takes any context for the default one would seem to have the same devices in all VLANs. If just the answer gets lost
// that would show it, nobody goes by that.
func TestNexusThatLosesOneAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		all := nexus(5, upTo(3)...)
		for vlan := range 4095 {
			all[fmt.Sprint("vlan-", vlan)] = all[""]
		}
		a := testAgent(t, all)
		var asked atomic.Int32
		a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
			reply.Silent = reply.Silent || r.Context == "vlan-4094" && asked.Add(1) == 1
		})
		b := nexusBench(t, a, false)
		time.Sleep(3 * time.Hour)
		if tables := tablesOf(b.taken()); asked.Load() < 2 || len(tables) != 1 || tables[0] == 0 {
			t.Errorf("these tables were read: %v, and it was asked %d times for the VLAN that it doesn't have", tables, asked.Load())
		}
	})
}

// A small switch has only one VLAN that can show that it keeps them apart. An answer about it gets lost, or a few of them do, because it's
// busy. That's no reason to leave it alone for an hour: it's asked again in the same round, and then in a minute. If it stays silent, it isn't
// asked every minute for good.
func TestSmallNexusThatLosesAnswers(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		from    int32         // how many questions about VLAN 11 are answered first
		lost    int32         // and how many after them aren't
		within  time.Duration // until it's read again
		minutes time.Duration // how often its forwarding tables are read
	}{
		"one": {0, 1, 6 * time.Minute, 5 * time.Minute}, "three": {0, 3, 8 * time.Minute, 5 * time.Minute}, "three, read rarely": {0, 3, 18 * time.Minute, 15 * time.Minute},
		"two, while it's being read": {1, 2, 11 * time.Minute, 5 * time.Minute}, "all": {0, 1 << 30, 0, 5 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, nexus(5, 1, 11))
				b := nexusBench(t, a, false, func(d *Device) { d.Intervals = map[envelopev1.Method]time.Duration{fdb: test.minutes} })
				time.Sleep(3*time.Hour + 30*time.Second)
				b.taken()
				var asked atomic.Int32
				a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
					if r.Context == "vlan-11" {
						n := asked.Add(1)
						reply.Silent = reply.Silent || n > test.from && n <= test.from+test.lost
					}
				})
				began, read := time.Now(), time.Duration(0)
				for time.Since(began) < 10*time.Hour {
					time.Sleep(10 * time.Second)
					results := b.taken()
					tables := tablesOf(results)
					if tables[0] > 0 || tables[11] > 0 && len(hosts(results)[11]) != 5 {
						t.Fatalf("these tables were read: %v", tables)
					}
					if read == 0 && asked.Load() > test.from+test.lost && tables[11] > 0 {
						read = time.Since(began)
						break
					}
				}
				if test.within > 0 && (read == 0 || read > test.within) {
					t.Errorf("it's read again after %v", read)
				}
				if n := asked.Load(); test.within == 0 && (n < 5 || n > 25) {
					t.Errorf("it was asked %d times in ten hours for a VLAN about which it says nothing", n)
				}
			})
		})
	}
}

// What was true of a switch can change: with a start, or because somebody has set it up differently. Then it takes any context for the
// default one. That shows right after a start, and within a day without one.
func TestNexusThatTakesAnyContext(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		starts bool
		at     time.Duration // since the last round. What it is, is asked for a minute after that one.
	}{
		"after a start": {true, 10 * time.Minute}, "without one": {false, 10 * time.Minute},
		"after a start, and it's asked first what it is": {true, 30 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, nexus(5, upTo(3)...))
				began := booted(time.Now().Add(-1000 * time.Hour))
				a.SetFaults(running(began))
				b := nexusBench(t, a, true)
				time.Sleep(2*time.Hour + tt.at) // between two rounds: at the same moment as one, the test can come before it or after it
				if n := count(hosts(b.taken())); n != 15 {
					t.Fatalf("there are %d devices at first", n)
				}
				all := nexus(5, upTo(3)...)
				for vlan := range 4095 {
					all[fmt.Sprint("vlan-", vlan)] = all[""]
				}
				a.SetViews(all)
				if tt.starts {
					began.set(time.Now())
				} else {
					time.Sleep(25 * time.Hour)
					b.taken()
				}
				time.Sleep(3 * time.Hour)
				if tables := tablesOf(b.taken()); len(tables) != 1 || tables[0] == 0 {
					t.Errorf("these tables were read: %v", tables)
				}
			})
		})
	}
}

// Whether a Nexus keeps its VLANs apart isn't looked at again each time that it's asked what it is, also if it doesn't say for how long it has
// been up.
func TestNexusThatHasNotStarted(t *testing.T) {
	t.Parallel()
	for name, says := range map[string]bool{"its clock goes on": true, "it doesn't say for how long it has been up": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				views := nexus(5, upTo(3)...)
				if !says {
					for _, v := range views {
						v.Delete(sysUpTime.String())
					}
				}
				a := testAgent(t, views)
				a.SetFaults(running(booted(time.Now().Add(-1000 * time.Hour))))
				b := nexusBench(t, a, true)
				proofs := func() int {
					return asked(a, func(r snmptest.Request) bool { return r.Context == "" && r.OIDs[0].HasPrefix(dot1qTpFdbTable.entry) })
				}
				time.Sleep(2*time.Hour + 10*time.Minute)
				b.taken()
				before := proofs()
				time.Sleep(10 * time.Hour)
				results := b.taken()
				if n := proofs() - before; before == 0 || n > 0 {
					t.Errorf("that was looked at %d times at first, and %d times after that", before, n)
				}
				systems := 0
				for _, r := range results {
					if r.Snapshot.Header.Method == envelopev1.Method_METHOD_SNMP_SYSTEM {
						systems++
					}
				}
				if n := count(hosts(results)); n != 15 || systems < 9 {
					t.Errorf("there are %d devices, and it was asked %d times what it is", n, systems)
				}
			})
		})
	}
}

// Another Nexus in the same place has other VLANs, and so has one whose VLANs got new numbers. None of the old ones can show any
// more that it keeps them apart.
func TestNexusWithOtherVLANs(t *testing.T) {
	t.Parallel()
	for name, starts := range map[string]bool{"another switch": true, "new numbers": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, nexus(5, 11, 21, 31))
				began := booted(time.Now().Add(-1000 * time.Hour))
				a.SetFaults(running(began))
				b := nexusBench(t, a, true)
				time.Sleep(2 * time.Hour)
				if n := count(hosts(b.taken())); n != 15 {
					t.Fatalf("there are %d devices at first", n)
				}
				a.SetViews(nexus(5, 41, 51))
				if starts {
					began.set(time.Now())
				}
				time.Sleep(3 * time.Hour)
				if all := hosts(b.taken()); len(all) != 2 || len(all[41]) != 5 || len(all[51]) != 5 {
					t.Errorf("there are %d devices in %d VLANs", count(all), len(all))
				}
			})
		})
	}
}

// If a VLAN that had something shows nothing at all, that's looked at once more before it's told. Everybody can have left. But some
// versions show empty tables after some weeks.
func TestNexusWithAVLANThatEmpties(t *testing.T) {
	t.Parallel()
	for name, back := range map[string]bool{"for good": false, "only once": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, nexus(5, upTo(3)...))
				b := nexusBench(t, a, true)
				time.Sleep(2 * time.Hour)
				b.taken()
				views := nexus(5, upTo(3)...)
				views["vlan-21"] = snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
				a.SetViews(views)
				changed, rounds := time.Now(), 0
				var told []string
				for time.Since(changed) < 2*time.Hour {
					time.Sleep(time.Minute)
					if h := fdbHealth(t, b); !h.Complete {
						t.Fatalf("health %+v", h)
					}
					results := b.taken()
					tables := tablesOf(results) // a round only takes seconds
					if tables[11] > 0 {
						rounds++
						roundsAreWhole(t, results)
					}
					if tables[21] > 0 {
						told = append(told, fmt.Sprintf("round %d: %d", rounds, len(hosts(results)[21])))
					}
					if back && rounds == 1 {
						a.SetViews(nexus(5, upTo(3)...))
					}
				}
				want := "round 2: 0"
				if back {
					want = "round 2: 5"
				}
				if len(told) == 0 || told[0] != want {
					t.Errorf("it's told that VLAN 21 has these devices: %v, want %s first", told, want)
				}
			})
		})
	}
}

// The table of devices can stop working, while the ports are still listed. If that's so in one VLAN, it's looked at once more, as above. If
// none of those that had devices shows one, nothing is believed, however long that lasts, and it's said. A VLAN that never had any says
// nothing about that.
func TestNexusWithPortsAndNoDevices(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		empty []int
		all   bool
	}{"one VLAN": {[]int{21}, false}, "all that had devices": {[]int{1, 11, 21}, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				// VLAN 31 has a port and has never had a device.
				network := func(empty ...int) map[string]*snmptest.View {
					views := nexus(5, upTo(4)...)
					for _, vlan := range append(empty, 31) {
						views[fmt.Sprint("vlan-", vlan)].Delete(dot1dTpFdbTable.entry.String())
					}
					return views
				}
				a := testAgent(t, network())
				b := nexusBench(t, a, true)
				time.Sleep(2*time.Hour + 30*time.Second) // which is between two rounds
				if all := hosts(b.taken()); count(all) != 15 {
					t.Fatalf("there are %d devices at first", count(all))
				}
				a.SetViews(network(test.empty...))
				told := map[uint32][]int{} // how many devices each table has that's told, by VLAN
				for range 26 * 60 {
					time.Sleep(time.Minute)
					results := b.taken()
					for vlan := range tablesOf(results) {
						told[vlan] = append(told[vlan], len(hosts(results)[vlan]))
					}
				}
				h := fdbHealth(t, b)
				switch {
				case test.all && (len(told) > 0 || h.Complete || len(h.Errors) == 0 || !strings.Contains(h.Errors[0].Message, "nothing in the tables of its VLANs any more")):
					t.Errorf("these tables were believed: %v, health %+v", told, h)
				case !test.all && (!h.Complete || len(told[21]) == 0 || slices.Max(told[21]) > 0 || len(told[21]) != len(told[11])-1 || slices.Min(told[11]) != 5):
					t.Errorf("tables told: VLAN 11 %d times, VLAN 21 %d times, health %+v", len(told[11]), len(told[21]), h)
				}
				// Once it works again, everybody is there again.
				a.SetViews(network())
				time.Sleep(10 * time.Hour)
				if all := hosts(b.taken()); count(all) != 15 {
					t.Errorf("there are %d devices in the end", count(all))
				}
			})
		})
	}
}

// Many ports that let through all VLANs there can be are more than a run may take. That's no reason to lose the interfaces.
func TestNexusWithManyTrunks(t *testing.T) {
	t.Parallel()
	all := make([]int, 4094)
	for i := range all {
		all[i] = i + 1
	}
	for name, test := range map[string]struct {
		vlans   []int
		devices int
		tables  string
	}{
		"few VLANs":   {upTo(3), 15, "[1 11 21]"},
		"all of them": {all, 0, "[0]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				views := nexus(test.devices/len(test.vlans), test.vlans...)
				every := slices.Repeat([]byte{0xff}, 128)
				for p := range 256 {
					port := fmt.Sprint(436211712 + 4096*p)
					views[""].Row(ifTable.entry.String(), port, columns{2: snmptest.Str("Ethernet1/" + fmt.Sprint(p+2)), 3: snmptest.Int(typeEthernet)})
					views[""].Row(vlanTrunkPortTable.entry.String(), port, columns{
						4: snmptest.Bytes(every...), 5: snmptest.Int(1), 14: snmptest.Int(1), 17: snmptest.Bytes(every...), 18: snmptest.Bytes(every...), 19: snmptest.Bytes(every...),
					})
				}
				b := nexusBench(t, testAgent(t, views), true)
				time.Sleep(50 * time.Minute)
				results := b.taken()
				for _, r := range results {
					if rows := r.Snapshot.GetSnmpInterfaces(); rows != nil && (!r.Snapshot.Header.Complete || len(rows.Interfaces) != 257) {
						t.Errorf("there are %d interfaces, with %v", len(rows.Interfaces), r.Snapshot.Header.Errors)
					}
				}
				tables := slices.Sorted(maps.Keys(tablesOf(results)))
				if fmt.Sprint(tables) != test.tables || count(hosts(results)) != test.devices {
					t.Errorf("%d devices in the tables %v, want %d in %s", count(hosts(results)), tables, test.devices, test.tables)
				}
			})
		})
	}
}

// If a switch doesn't say which of its ports are trunks, it isn't known who carries a VLAN. That's not the same as nobody.
func TestNexusThatHidesItsTrunks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		views := nexus(5, upTo(3)...)
		views[""].Delete(vlanTrunkPortTable.entry.String()+".14").
			Row(ifTable.entry.String(), "436211712", columns{2: snmptest.Str("Ethernet1/2"), 3: snmptest.Int(typeEthernet)}).
			Row(vmMembershipTable.entry.String(), "436211712", columns{2: snmptest.Int(11)})
		b := nexusBench(t, testAgent(t, views), true)
		time.Sleep(20 * time.Minute)
		read := 0
		for _, r := range b.taken() {
			rows := r.Snapshot.GetSnmpInterfaces()
			if rows == nil {
				continue
			}
			read++
			if len(rows.Vlans) != 3 || rows.Vlans[2].GetName() != "made-up 21" || rows.Vlans[2].Ports != nil {
				t.Errorf("its VLANs are %v", rows.Vlans)
			}
			if !slices.ContainsFunc(r.Snapshot.Header.Errors, func(e *envelopev1.SnapshotError) bool { return e.GetSubject() == vlanTrunkPortTable.name }) {
				t.Errorf("nobody is told: %v", r.Snapshot.Header)
			}
		}
		if read == 0 {
			t.Error("its interfaces weren't read")
		}
	})
}

// A switch with one table for all VLANs can have its list of VLANs only in VTP. It's there in every reading.
func TestNexusKeepsItsListOfVLANs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		all := nexus(5, upTo(3)...)
		all[""].Row(dot1qTpFdbTable.entry.String(), "11.2.0.94.0.0.10", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		b := nexusBench(t, testAgent(t, all), true)
		time.Sleep(5 * time.Hour)
		read := 0
		for _, r := range b.taken() {
			if rows := r.Snapshot.GetSnmpInterfaces(); rows != nil {
				if read++; len(rows.Vlans) != 3 {
					t.Errorf("reading %d has the VLANs %v", read, rows.Vlans)
				}
			}
		}
		if read < 2 {
			t.Errorf("its interfaces were read %d times", read)
		}
	})
}

// A round with many pauses takes minutes. If somebody wants one every minute, the others still get their turn.
func TestASlowNexusLeavesTimeForOthers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 1)
		slow, other := testDevice(), testDevice()
		slow.ID, slow.Profile, slow.Intervals = "slow", ProfileAuto, map[envelopev1.Method]time.Duration{fdb: time.Minute}
		other.ID, other.Profile = "other", ProfileAuto
		b.agents["slow"] = testAgent(t, says(nexus(1, upTo(30)...), nxos("n5000", "7.3(8)N1(1)"))) // all of them in each round
		b.agents["other"] = testAgent(t, nexus(5, 1))
		b.apply(1, slow, other)
		time.Sleep(4 * time.Hour)
		read := map[string]map[envelopev1.Method]int{"slow": {}, "other": {}}
		var began, ended time.Time // a round of the slow one
		inRound := map[uint32]bool{}
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if !h.Complete {
				continue
			}
			read[h.Target.GetDevice().InfrastructureDeviceId][h.Method]++
			at, vlan := h.StartedAt.AsTime(), h.Target.GetDevice().Context.GetVlanId()
			if h.Method != fdb || h.Target.GetDevice().InfrastructureDeviceId != "slow" || vlan == 0 {
				continue
			}
			if inRound[vlan] || ended.IsZero() { // that's another round
				if free, lasted := at.Sub(ended), ended.Sub(began); free < lasted*9/10 {
					t.Errorf("a round of %v is followed by the next one after %v", lasted, free)
				}
				began, inRound = at, map[uint32]bool{}
			}
			inRound[vlan], ended = true, h.CompletedAt.AsTime()
		}
		if n := read["other"]; n[fdb] < 8 || n[interfaces] < 3 {
			t.Errorf("the other switch was read this often: %v", n)
		}
		if n := read["slow"]; n[fdb] < 200 || n[interfaces] < 3 {
			t.Errorf("the slow one was read this often: %v", n)
		}
	})
}

// A slow Nexus gets a pause before each question, and takes its time for each answer. That the eye leaves it alone doesn't make its tables too
// much for it: only what the answers take counts.
func TestNexusWithPausesIsNotTooSlow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, says(nexus(1, upTo(16)...), nxos("n5000", "7.3(8)N1(1)")))
		a.SetFaults(func(_ snmptest.Request, r *snmptest.Reply) { r.Delay += slowAnswer + 10*time.Millisecond })
		b := watchedNexus(t, a)
		time.Sleep(4 * time.Hour)
		results := b.taken()
		if less := b.less("switch"); less != "" || slices.ContainsFunc(results, wasCut) {
			t.Errorf("it was cut off, and it says %q", less)
		}
		tables := tablesOf(results)
		for _, vlan := range upTo(16) {
			if n := tables[uint32(vlan)]; n < 15 { //nolint:gosec // it's small. It keeps them for half an hour, so it's read every 15 minutes
				t.Errorf("VLAN %d was read %d times in four hours", vlan, n)
			}
		}
	})
}

// watchedNexus reads a switch, and looks at what that does to it, which the other tests here do without.
func watchedNexus(t *testing.T, a *snmptest.Agent) *bench {
	b := newBench(t, 0)
	b.opts.unwatched = false
	d := overV3(testDevice())
	d.ID, d.Profile = "switch", ProfileAuto
	b.agents["switch"] = a
	b.apply(1, d)
	return b
}

// A Nexus is watched like any other switch. If its CPU gets too busy while its VLANs are read, the round ends, and nobody asks about a VLAN until
// it's clear whether that was from reading. Then it's read gently, with a pause before each question, also before those that only find out
// what there is. What was read until then is told, and in the end all of them are.
func TestNexusUnderStrain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const answer, vlans = 200 * time.Millisecond, 40
		a := testAgent(t, nexus(2, upTo(vlans)...))
		var mu sync.Mutex
		var asked []time.Time // about a VLAN
		a.SetFaults(func(q snmptest.Request, r *snmptest.Reply) {
			mu.Lock()
			defer mu.Unlock()
			if isLoad(q.OIDs[len(q.OIDs)-1]) {
				load := int64(20)
				if n := len(asked); n >= 25 && q.At.Sub(asked[n-25]) < 10*time.Second { // it can't take as many as that
					load = 90
				}
				r.Vars[1].Value = snmptest.Int(load)
				return
			}
			if r.Delay += answer; q.Context != "" {
				asked = append(asked, q.At)
			}
		})
		b := watchedNexus(t, a)
		time.Sleep(5 * time.Minute)
		results := b.taken()
		i := slices.IndexFunc(results, wasCut)
		if i < 0 {
			t.Fatal("it wasn't cut off")
		}
		if first := tablesOf(results); len(first) == 0 || len(first) >= vlans {
			t.Errorf("%d tables came from the round that was cut off", len(first))
		}
		if less := b.less("switch"); !strings.Contains(less, "its CPU went from 20 to 90 % while its MAC table was read") {
			t.Errorf("it says %q", less)
		}
		cut := results[i].Snapshot.Header.CompletedAt.AsTime()
		time.Sleep(3 * time.Hour)
		all := append(results, b.taken()...)
		if tables, there := tablesOf(all), hosts(all); tables[0] > 0 || len(there) != vlans || count(there) != 2*vlans {
			t.Errorf("there are %d devices in %d VLANs, and it was read %d times without one", count(there), len(there), tables[0])
		}
		mu.Lock()
		defer mu.Unlock()
		quickest := map[bool]time.Duration{false: time.Hour, true: time.Hour} // from one question to the next, before it was cut off and in the round after that
		var again time.Time
		for i, at := range asked[1:] {
			before, gently := asked[i], at.After(cut)
			if gently && at.Before(cut.Add(lookAfter)) {
				t.Fatalf("it's asked about a VLAN %v after it was cut off", at.Sub(cut))
			}
			if gently && again.IsZero() {
				again = at
				continue
			}
			if gap := at.Sub(before); !gently || at.Sub(again) < time.Minute {
				quickest[gently] = min(quickest[gently], gap)
			}
		}
		if quickest[false] >= 2*answer || quickest[true] < 2*answer {
			t.Errorf("from one question to the next, it took %v at least, and %v once it's read gently", quickest[false], quickest[true])
		}
	})
}

func TestNXOSVersions(t *testing.T) {
	t.Parallel()
	for descr, want := range map[string]struct {
		is   bool
		told string // or nothing if it's asked
	}{
		nxos("n9000", "9.3(8)"):       {true, ""},
		nxos("n9000", "9.3(5)"):       {true, ""},
		nxos("n9000", "9.3(4)"):       {true, "CSCvu31150"},
		nxos("n9000", "9.2(1)I9(1)"):  {true, "CSCvu31150"},
		nxos("n9000", "6.1(2)I2(2b)"): {true, "9.3(5)"},
		nxos("n3000", "6.0(2)U6(10)"): {true, "9.3(5)"},
		nxos("n3500", "6.0(2)A8(11)"): {true, "9.3(5)"},
		"Cisco NX-OS(tm) nxos.7.0.3.I7.8.bin, Software (nxos), Version 7.0(3)I7(8), RELEASE SOFTWARE":                                      {true, "7.0(3)I7(8)"},
		"Cisco NX-OS(tm) nxos.9.3.12.bin, Software (nxos), Version 9.3(12), RELEASE SOFTWARE":                                              {true, ""},
		"Cisco NX-OS(tm) Nexus9000 C0000X-Y2, Software (NXOS 64-bit), Version 10.2(4), Interim version 10.2(4)IC10(0.1), RELEASE SOFTWARE": {true, ""},
		nxos("n5000", "7.3(4)N1(1)"):                              {true, ""},
		nxos("n6000", "7.3(14)N1(1)"):                             {true, ""},
		nxos("n5000", "7.3(3)N1(1)"):                              {true, "CSCvj24868"},
		nxos("n5000", "5.0(3)N2(1)"):                              {true, "7.3(4)N1(1)"},
		nxos("n7000", "7.3(5)D1(1)"):                              {true, ""},
		nxos("n7700", "7.3(4)D1(1)"):                              {true, "CSCvj24868"},
		nxos("n7000", "8.2(5)"):                                   {true, ""},
		nxos("n7000", "8.2(11)"):                                  {true, ""},
		nxos("n7000", "8.2(4)"):                                   {true, "CSCui46891"},
		nxos("n7000", "6.2(24a)"):                                 {true, "8.2(5)"},
		nxos("n7000", "8.4(3)"):                                   {true, "it isn't known whether 8.4(3) is one"},
		nxos("n9000", "7.0(3)X1(1)"):                              {true, "it isn't known"},
		nxos("n9000", "made up"):                                  {true, "doesn't say which version"},
		nxos("ucs", "1.2(3)N2(4.5)"):                              {false, ""},
		nxos("n1000v", "5.2(1)SV3(4)"):                            {false, ""},
		nxos("m9100", "9.4(1)"):                                   {false, ""},
		"Cisco IOS Software, Version 15.9(9)E9, RELEASE SOFTWARE": {false, ""},
	} {
		v := nxosVersionOf(penCisco, descr)
		if v.is != want.is || v.is && (want.told == "") != (v.trouble() == "") || v.is && !strings.Contains(v.trouble(), want.told) {
			t.Errorf("%q: %+v, %q", descr, v, v.trouble())
		}
	}
	if nxosVersionOf(penExtreme, nxos("n9000", "9.3(8)")).is {
		t.Error("another maker's counts as a Nexus")
	}
}

// Whoever chose the standard profile by hand gets that.
func TestNexusReadByTheStandardOnly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, nexus(5, upTo(3)...))
		b := newBench(t, 0)
		d := testDevice()
		d.ID, d.Profile = "switch", ProfileStandard
		b.agents["switch"] = a
		b.apply(1, d)
		time.Sleep(10 * time.Minute)
		if n := inContext(a); n > 0 {
			t.Errorf("it was asked about VLANs %d times", n)
		}
	})
}

// Trying out a login says it too, without a command for IOS.
func TestTryingANexus(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(map[string]*snmptest.View) map[string]*snmptest.View
		state  CheckState
		says   string
	}{
		"it works": {func(all map[string]*snmptest.View) map[string]*snmptest.View { return all }, CheckOK, ""},
		"it refuses": {func(all map[string]*snmptest.View) map[string]*snmptest.View {
			return map[string]*snmptest.View{"": all[""]}
		}, CheckFailed, "Only the devices of VLAN 1 can be read"},
		"it has no forwarding table at all": {func(all map[string]*snmptest.View) map[string]*snmptest.View {
			all[""].Delete(dot1dTpFdbTable.entry.String()).Delete(dot1dBasePortTable.entry.String()).Delete(dot1dTpAgingTime.entry.String())
			return map[string]*snmptest.View{"": all[""]}
		}, CheckMissing, "It has no forwarding table"},
		"an old version": {func(all map[string]*snmptest.View) map[string]*snmptest.View {
			return says(all, nxos("n7000", "6.2(8)"))
		}, CheckOK, "Version 6.2(8) of NX-OS has bugs"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := nexusBench(t, testAgent(t, test.change(nexus(5, upTo(3)...))), true)
				b.sharing = true // with the poller
				report, err := b.Test(t.Context(), "switch")
				if err != nil {
					t.Fatal(err)
				}
				i := slices.IndexFunc(report.Checks, func(c Check) bool { return c.Method == fdb })
				if i < 0 || report.Checks[i].State != test.state || !strings.Contains(report.Checks[i].Message, test.says) || strings.Contains(report.Checks[i].Message, "snmp-server") {
					t.Errorf("%+v", report.Checks)
				}
			})
		})
	}
}
