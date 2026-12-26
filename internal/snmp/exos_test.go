package snmp

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestEXOSVersions(t *testing.T) {
	t.Parallel()
	const old = "entPhysicalTable ifStackTable extremeVlanOpaqueTable extremeEdpTable impossible"
	for descr, want := range map[string]struct {
		version string
		not     string // what it mustn't be asked
	}{
		"ExtremeXOS (X000-24t) version 16.2.5.99 16.2.5.99-patch1-21 by release-manager on Sun Jan 5 2020":           {"16.2.5-patch1-21", "extremeVlanOpaqueTable extremeEdpTable impossible"},
		"ExtremeXOS (Stack) version 16.2.5.99 16.2.5.99-patch1-22 by release-manager on Sun Jan 5 2020":              {"16.2.5-patch1-22", "extremeEdpTable impossible"},
		"ExtremeXOS (X000-24t) version 22.5.1.99 22.5.1.99 by release-manager on Sun Jan 5 2020":                     {"22.5.1", old},
		"ExtremeXOS (X000-24t) version 22.7.2.99 22.7.2.99-patch1-3 by release-manager on Sun Jan 5 2020":            {"22.7.2-patch1-3", "extremeEdpTable impossible"},
		"ExtremeXOS (X000-24t) version 32.5.1.99 32.5.1.99 by release-manager on Sun Jan 5 2020":                     {"32.5.1", "extremeEdpTable impossible"},
		"ExtremeXOS (X000-24t) version 32.7.5.99 32.7.5.99 by release-manager on Sun Jan 5 2020":                     {"32.7.5", ""},
		"ExtremeXOS version 12.4.3.99 v1243b99 by release-manager on Sun Jan 5 2020":                                 {"12.4.3", "extremeVlanOpaqueTable extremeEdpTable impossible"},
		"Extreme Networks Switch Engine (0000-24T) version 33.4.2.99 33.4.2.99 by release-manager on Sun Jan 5 2020": {"33.4.2", "impossible"},
		"ExtremeXOS (X000-24t) version 33.6.1.99 33.6.1.99 by release-manager on Sun Jan 5 2020":                     {"33.6.1", ""},
		"ExtremeXOS, and nobody knows which": {"", old},
		"Example Router OS version 1.2.3.4":  {"", ""},
	} {
		v := exosVersionOf(penExtreme, descr)
		var not []string
		for _, t := range []table{entPhysicalTree, ifStackTable, ipNetToPhysicalTable, ipAddressTable, extremeVlanOpaqueTable, extremeEdpTable} {
			if !v.mayAsk(t) {
				not = append(not, t.name)
			}
		}
		if !v.mayAsk(impossible) {
			not = append(not, "impossible")
		}
		if v.String() != want.version || strings.Join(not, " ") != want.not || !v.mayAsk(ifTable) {
			t.Errorf("%s: %v, and not %v", descr, v, not)
		}
	}
	if v := exosVersionOf(penCisco, "ExtremeXOS version 1.2.3.4"); v != nil {
		t.Errorf("another company's has %v", v)
	}
	if b := exosVersionOf(penExtreme, "ExtremeXOS version 32.5.1.99").bug(ipNetToPhysicalTable); b == nil || !slices.Equal(b.columns, []uint32{4}) || b.rows != 10 {
		t.Errorf("neighbors are asked for as %+v", b)
	}
	b := exosBug{table: ipNetToPhysicalTable, fixed: exosVersion{32, 7, 1}, id: "CFD-10300", missing: "its IPv6 neighbors"}
	if want := "not asked, because this version of EXOS can crash when it's asked for this (CFD-10300); update the switch to 32.7.1 or newer to see its IPv6 neighbors"; b.note().GetMessage() != want {
		t.Errorf("people would be told %q", b.note().GetMessage())
	}
	for _, b := range exosBugs {
		if !strings.HasPrefix(b.notes, "https://documentation.extremenetworks.com/") || b.id == "" || !b.since.before(b.fixed) || (len(b.columns) > 0) != (b.rows > 0) {
			t.Errorf("an entry isn't complete: %+v", b)
		}
	}
}

// Walking ENTITY-MIB can end a process of a switch with EXOS 22 before 22.7.2, if there's a certain adapter in it. So it's only
// asked for the chassis and the modules in them, and never for what's plugged into a port.
func TestEXOSUnitsWithoutWalks(t *testing.T) {
	t.Parallel()
	entity := func(v *view, first int, class []int64, descr, part, serial string) {
		for n, c := range class {
			d := columns{2: snmptest.Str(descr), 4: snmptest.Int(int64(first + n - 1)), 5: snmptest.Int(c), 7: snmptest.Str("")}
			if c == 3 || c == 9 {
				d[11], d[13] = snmptest.Str(serial), snmptest.Str(part)
			}
			v.Row(entPhysicalTree.entry.String(), fmt.Sprint(first+n), d)
		}
	}
	one := []int64{3, 5, 9, 10, 10, 5, 9} // chassis, slot, module, two ports, and an adapter with what's in it
	const x000 = `class=%s description="X000-24t" model="800999-00-01" serial_number="EXAMPLE1"`
	chassis, module := "index=1 "+fmt.Sprintf(x000, "CHASSIS"), "index=3 "+strings.Replace(fmt.Sprintf(x000, "MODULE"), "class=MODULE", "class=MODULE contained_in=1", 1)
	for name, test := range map[string]struct {
		descr string
		serve func(*view)
		walks bool
		want  []string
		held  bool // for half an hour, because a member is down
	}{
		"22.5": {"ExtremeXOS (X000-24t) version 22.5.1.99 22.5.1.99 by release-manager", func(v *view) {
			entity(v, 1, one, "X000-24t", "800999-00-01", "EXAMPLE1")
		}, false, []string{chassis, module}, false},
		"22.5, without a serial number in there": {"ExtremeXOS (X000-24t) version 22.5.1.99 22.5.1.99 by release-manager", func(v *view) {
			v.Set(extremeSystemID.String(), snmptest.Str("800999-00-01 1234N-56789"))
			entity(v, 1, one, "X000-24t", "", "")
		}, false, []string{`index=1 class=CHASSIS description="X000-24t" model="800999-00-01" serial_number="1234N-56789"`}, false},
		"22.5, a stack with a member that's down": {"ExtremeXOS (Stack) version 22.5.1.99 22.5.1.99 by release-manager", func(v *view) {
			for slot, i := range []int64{1, 200, 0} {
				v.Row(extremeStackMemberTable.entry.String(), fmt.Sprint(slot+1), columns{5: snmptest.Int(i)})
			}
			entity(v, 1, one, "X000-24t", "800999-00-01", "EXAMPLE1")
			entity(v, 200, one[:1], "X000-48t", "800999-00-02", "EXAMPLE2")
		}, false, []string{chassis, module, `index=200 class=CHASSIS description="X000-48t" model="800999-00-02" serial_number="EXAMPLE2"`}, true},
		"a version that nobody knows": {"ExtremeXOS (X000-24t)", func(v *view) {
			entity(v, 1, one, "X000-24t", "800999-00-01", "EXAMPLE1")
		}, false, []string{chassis, module}, false},
		"16.2": {"ExtremeXOS (X000-24t) version 16.2.5.99 16.2.5.99-patch1-22 by release-manager", func(v *view) {
			entity(v, 1, one[:3], "X000-24t", "800999-00-01", "EXAMPLE1")
		}, true, []string{chassis, module}, false},
		"32.5": {"ExtremeXOS (X000-24t) version 32.5.1.99 32.5.1.99 by release-manager", func(v *view) {
			entity(v, 1, one[:3], "X000-24t", "800999-00-01", "EXAMPLE1")
		}, true, []string{chassis, module}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str(test.descr)).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.1916.2.999"))
				test.serve(v)
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, testDevice(), a)
				s.limits.tried = true
				chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, extremeEXOS{}, place{})
				if test.held {
					if n := len(chunk.GetSnmpSystem().GetUnits()); n > 0 {
						t.Errorf("a member is down, and it says at once that it's made of %d units", n)
					}
					time.Sleep(stillMissing)
					chunk, _ = s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, extremeEXOS{}, place{})
				}
				var got []string
				for _, u := range chunk.GetSnmpSystem().GetUnits() {
					got = append(got, message(u.ProtoReflect()))
				}
				same(t, got, test.want...)
				walks := false
				for _, req := range a.Requests() {
					for _, o := range req.OIDs {
						if o.HasPrefix(entPhysicalTree.entry) {
							walks = walks || req.PDU != snmptest.Get
							if i := o[len(o)-1]; !test.walks && i > 3 && i < 200 {
								t.Errorf("it's asked for %v", o)
							}
						}
					}
				}
				if walks != test.walks {
					t.Errorf("it's walked: %v", walks)
				}
			})
		})
	}
}

// Extreme's own list of a VLAN's ports is only asked for if it's needed, where that can end a process of the switch.
func TestOldEXOSVLANs(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		version string
		lists   bool // whether each VLAN has a standard list
		asks    bool
	}{
		"old, with standard lists":  {"16.2.5.99 16.2.5.99-patch1-21", true, false},
		"old, and one is missing":   {"16.2.5.99 16.2.5.99-patch1-21", false, true},
		"mended":                    {"16.2.5.99 16.2.5.99-patch1-23", true, true},
		"a version of 22 before it": {"22.5.1.99 22.5.1.99", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("ExtremeXOS (X000-24t) version "+test.version+" by release-manager")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.1916.2.999"))
				v.Row(ifTable.entry.String(), "1001", columns{3: snmptest.Int(typeEthernet)})
				v.Row(dot1dBasePortTable.entry.String(), "1", columns{2: snmptest.Int(1001)})
				v.Row(extremeVlanIfTable.entry.String(), "1000005", columns{10: snmptest.Int(30)})
				v.Row(extremeVlanIfTable.entry.String(), "1000006", columns{10: snmptest.Int(40)})
				v.Row(dot1qVlanStaticTable.entry.String(), "30", columns{2: snmptest.Bytes(0x80), 4: snmptest.Bytes(0x80)})
				if test.lists {
					v.Row(dot1qVlanStaticTable.entry.String(), "40", columns{2: snmptest.Bytes(0x80), 4: snmptest.Bytes(0)})
				}
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, testDevice(), a)
				s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, extremeEXOS{}, place{})
				chunk, _ := s.read(t.Context(), interfaces, extremeEXOS{}, place{})
				if !strings.Contains(text(chunk), "vlan_id=30 ports={egress_bridge_ports=[1] untagged_bridge_ports=[1]}") {
					t.Errorf("got %s", text(chunk))
				}
				asks := slices.ContainsFunc(a.Requests(), func(r snmptest.Request) bool { return r.OIDs[0].HasPrefix(extremeVlanOpaqueTable.entry) })
				if asks != test.asks {
					t.Errorf("it's asked for its own lists: %v", asks)
				}
			})
		})
	}
}

// Whatever is read from a switch with a bug, and however, it's never asked for what sets that off. That includes what a
// GETBULK takes along from the next table, the short look at a device, and what's asked after something went wrong.
func TestNeverAsksForWhatEndsAProcess(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"16.2.5.99 16.2.5.99-patch1-22", "22.5.1.99 22.5.1.99", "32.5.1.99 32.5.1.99", "33.4.2.99 33.4.2.99", "that nobody knows"} {
		for name, faults := range map[string][]snmptest.Fault{"": nil, ", with errors": {
			snmptest.ErrorUnder(dot1dBasePortTable.entry.Append(2).String(), snmptest.GenErr), snmptest.ErrorUnder(extremePortLoadshare2Table.entry.String(), snmptest.GenErr),
		}} {
			t.Run(version+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					descr := "ExtremeXOS (Stack) version " + version + " by release-manager"
					v := recorded(t, "exos-stack")[""].Set("1.3.6.1.2.1.1.1.0", snmptest.Str(descr))
					// The recorded one has only the columns of ifXTable that are read. There are 19.
					for _, one := range v.Vars() {
						if under := ifXTable.entry.Append(1); one.OID.HasPrefix(under) {
							for column := uint32(2); column <= 19; column++ {
								if name := ifXTable.entry.Append(column).Append(one.OID[len(under):]...).String(); column != 15 && column != 18 {
									v.Set(name, snmptest.Counter(0))
								}
							}
						}
					}
					for i := range 60 {
						v.Row(entPhysicalTree.entry.String(), fmt.Sprint(i+1), columns{2: snmptest.Str("made up"), 4: snmptest.Int(0), 5: snmptest.Int(10)})
						v.Row(ipNetToPhysicalTable.entry.String(), fmt.Sprintf("7.1.4.192.0.2.%d", i+1), columns{4: macA, 6: snmptest.Int(3)})
						v.Row(ipNetToPhysicalTable.entry.String(), fmt.Sprintf("7.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.%d", i+1), columns{4: macA, 6: snmptest.Int(3)})
						v.Row(ipNetToMediaTable.entry.String(), fmt.Sprintf("7.192.0.2.%d", i+1), columns{2: macA, 4: snmptest.Int(3)})
						v.Row(ipAddressTable.entry.String(), fmt.Sprintf("1.4.198.51.100.%d", i+1), columns{3: snmptest.Int(3), 4: snmptest.Int(1), 5: snmptest.OID("0.0"), 6: snmptest.Int(1)})
					}
					b := newBench(t, 0)
					b.sharing = true
					d := b.add("switch", "exos-stack")
					a := testAgent(t, map[string]*view{"": v})
					b.agents["switch"] = a
					exos := exosVersionOf(penExtreme, descr)
					var harm []string
					requests, failed, absent := 0, 0, 0
					a.SetFaults(append(slices.Clone(faults), func(req snmptest.Request, r *snmptest.Reply) {
						requests++
						if r.ErrorStatus != 0 {
							failed++
						}
						for _, one := range r.Vars {
							if one.Value.Type == snmptest.NoSuchObject || one.Value.Type == snmptest.NoSuchInstance {
								absent++
							}
							if one.OID.HasPrefix(entPhysicalTree.entry) && !exos.mayAsk(entPhysicalTree) && req.PDU != snmptest.Get {
								harm = append(harm, fmt.Sprintf("%v gets %v", req.OIDs, one.OID))
							}
						}
						if o := req.OIDs[0]; o.HasPrefix(ipNetToPhysicalTable.entry) && exos.bug(ipNetToPhysicalTable) != nil {
							if len(o) > len(ipNetToPhysicalTable.entry) && o[len(ipNetToPhysicalTable.entry)] != 4 || req.MaxRepetitions > 10 {
								harm = append(harm, fmt.Sprintf("%d rows of %v", req.MaxRepetitions, o))
							}
						}
						for _, o := range req.OIDs {
							if !exos.mayAsk(impossible) && slices.Contains(o, 1<<32-1) {
								harm = append(harm, fmt.Sprint(o))
							}
						}
					})...)
					b.apply(1, d)
					time.Sleep(26 * time.Hour)
					if _, err := b.Test(t.Context(), "switch"); err != nil {
						t.Error(err)
					}
					a.SetFaults() // from here on, nobody writes to these
					if len(harm) > 0 {
						t.Errorf("%d times, first: %s", len(harm), harm[0])
					}
					t.Logf("%d requests in 26 hours, %d with an error status, and %d single values that aren't there", requests, failed, absent)
					v6 := false
					for _, r := range b.taken() {
						for _, e := range r.Snapshot.GetSnmpNeighbors().GetEntries() {
							v6 = v6 || len(e.Ip) == 16
						}
						for _, e := range r.Snapshot.Header.Errors {
							if strings.HasPrefix(e.GetMessage(), rules.NotAsked) && e.GetSubject() != extremeEdpTable.name {
								t.Errorf("nothing is missing, and people are told %q", e.GetMessage())
							}
						}
					}
					if !v6 {
						t.Error("it has no IPv6 neighbors")
					}
				})
			})
		}
	}
}
