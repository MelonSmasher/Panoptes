package snmp

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// What real switches do that the standards, or the recorded ones, don't.

// has is whether a device has anything in a column.
func has(v *snmptest.View, t table, column uint32) bool {
	under := t.entry.Append(column)
	for _, x := range v.Vars() {
		if x.OID.HasPrefix(under) {
			return true
		}
	}
	return false
}

// A switch that can't say how fast its ports are, or what a VLAN is called, still says who's on them.
func TestInterfacesWithoutWhatIsMinor(t *testing.T) {
	t.Parallel()
	columns := []struct {
		table  table
		column []uint32
		minor  bool
	}{
		{ifTable, []uint32{4, 5, 7, 8}, true}, {ifXTable, []uint32{15, 18}, true},
		{dot1qPortVlanTable, []uint32{1}, true}, {dot1qVlanCurrentTable, []uint32{4, 5}, true}, {dot1qVlanStaticTable, []uint32{1, 2, 4}, true},
		{vtpVlanTable, []uint32{4}, true}, {vlanTrunkPortTable, []uint32{4, 5, 13, 14, 17, 18, 19}, true}, {vmMembershipTable, []uint32{2}, true}, {vmVoiceVlanTable, []uint32{1}, true},
		{extremeVlanIfTable, []uint32{2, 10}, true}, {extremeVlanOpaqueTable, []uint32{1, 2}, true},
		{extremeMlagPeerTable, []uint32{7}, true}, {extremeMlagPortTable, []uint32{2, 3}, true},

		{ifTable, []uint32{2, 3, 6}, false}, {ifXTable, []uint32{1}, false}, {dot1dBasePortTable, []uint32{2}, false},
		{vtpVlanTable, []uint32{2, 3}, false}, {extremePortLoadshare2Table, []uint32{4}, false},
	}
	for device, profile := range map[string]Profile{"access-switch": ProfileStandard, "old-switch": ProfileStandard, "cisco-switch": ProfileCiscoIOS, "exos-stack": ProfileExtremeEXOS, "exos-old": ProfileExtremeEXOS} {
		for _, c := range columns {
			for _, column := range c.column {
				for how, fault := range map[string]func(string) snmptest.Fault{
					"an error": func(name string) snmptest.Fault { return snmptest.ErrorUnder(name, snmptest.GenErr) }, "silence": snmptest.SilentUnder,
				} {
					v := recorded(t, device)[""]
					if !has(v, c.table, column) || c.table.name == dot1qVlanStaticTable.name && column != 1 && has(v, dot1qVlanCurrentTable, 4) {
						continue // that isn't read
					}
					t.Run(fmt.Sprintf("%s: %s for %s.%d", device, how, c.table.name, column), func(t *testing.T) {
						t.Parallel()
						synctest.Test(t, func(t *testing.T) {
							a, d := testAgent(t, recorded(t, device)), testDevice()
							d.Profile = profile
							good := readOne(t, d, a, interfaces)
							a.SetFaults(fault(c.table.entry.Append(column).String()))
							got := readOne(t, d, a, interfaces)
							if got.Header.Complete != c.minor {
								t.Fatalf("complete is %v, with %v", got.Header.Complete, got.Header.Errors)
							}
							if !c.minor {
								return
							}
							if !slices.ContainsFunc(got.Header.Errors, func(e *envelopev1.SnapshotError) bool { return rules.Unread(e) && e.GetSubject() == c.table.name }) {
								t.Errorf("nothing says that it's missing: %v", got.Header.Errors)
							}
							// What places hosts on ports is all there.
							essence := func(chunk *envelopev1.SnapshotChunk) []any {
								rows := chunk.GetSnmpInterfaces()
								var out []any
								for _, i := range rows.Interfaces {
									out = append(out, &envelopev1.InterfaceRow{IfIndex: i.IfIndex, IfName: i.IfName, IfDescr: i.IfDescr, IfType: i.IfType, Mac: i.Mac})
								}
								for _, p := range rows.BridgePorts {
									out = append(out, &envelopev1.BridgePortRow{BridgePort: p.BridgePort, IfIndex: p.IfIndex})
								}
								return append(out, rows.LagMembers, rows.Stack)
							}
							if diff := cmp.Diff(essence(good), essence(got), protocmp.Transform()); diff != "" {
								t.Errorf("(-want +got):\n%s", diff)
							}
							// And what's there of the VLANs is right: a port is never said to be tagged because
							// nobody could tell.
							vlans := map[uint32]*envelopev1.VlanRow{}
							for _, v := range good.GetSnmpInterfaces().Vlans {
								vlans[v.VlanId] = v
							}
							for _, v := range got.GetSnmpInterfaces().Vlans {
								if diff := cmp.Diff(vlans[v.VlanId].GetPorts(), v.Ports, protocmp.Transform()); v.Ports != nil && diff != "" {
									t.Errorf("the ports of VLAN %d (-want +got):\n%s", v.VlanId, diff)
								}
							}
						})
					})
				}
			}
		}
	}
}

// many is a Cisco switch with VLANs 101 to 150 that doesn't say which ports are in them. It only shows
// the forwarding tables of some.
func many(shown ...int) map[string]*snmptest.View {
	v := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000)).Set(vtpVersion.entry.String()+".0", snmptest.Int(2)).
		Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Cisco IOS Software")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.1.8"))
	v.Row(ifTable.entry.String(), "1", snmptest.Columns{2: snmptest.Str("Gi0/1"), 3: snmptest.Int(typeEthernet)})
	for vlan := 101; vlan <= 150; vlan++ {
		v.Row(vtpVlanTable.entry.String(), fmt.Sprint("1.", vlan), snmptest.Columns{2: snmptest.Int(1), 3: snmptest.Int(1)})
	}
	out := map[string]*snmptest.View{"": v}
	for _, vlan := range shown {
		out[fmt.Sprintf("vlan-%d", vlan)] = snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000)).Set(dot1dTpAgingTime.entry.String()+".0", snmptest.Int(300)).
			Row(dot1dBasePortTable.entry.String(), "1", snmptest.Columns{2: snmptest.Int(1)}).
			Row(dot1dTpFdbTable.entry.String(), "2.0.94.0.0.10", snmptest.Columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
	}
	return out
}

// asked counts the requests about contexts other than the default one, or about a name.
func asked(a *snmptest.Agent, what func(snmptest.Request) bool) (n int) {
	for _, r := range slices.Concat(a.Requests(), a.Refused()) {
		if what(r) {
			n++
		}
	}
	return n
}

// A switch that turns down the contexts of its VLANs isn't asked for each of them all the time. But one
// that it shows is found, wherever it is among them: some switches need a line of configuration for
// each.
func TestRefusedContexts(t *testing.T) {
	t.Parallel()
	for how, agent := range map[string]func(t *testing.T) *snmptest.Agent{
		"unknown": func(t *testing.T) *snmptest.Agent { return testAgent(t, many(150)) },
		"unavailable": func(t *testing.T) *snmptest.Agent {
			_, u := testUser()
			o := snmptest.Options{Users: []snmptest.User{u}, Contexts: many(150)}
			for vlan := 101; vlan < 150; vlan++ {
				o.Unavailable = append(o.Unavailable, fmt.Sprintf("vlan-%d", vlan))
			}
			return snmptest.New(t, o)
		},
		"unauthorized": func(t *testing.T) *snmptest.Agent {
			var vlans []int
			for vlan := 101; vlan <= 150; vlan++ {
				vlans = append(vlans, vlan)
			}
			a := testAgent(t, many(vlans...))
			var faults []snmptest.Fault
			for _, vlan := range vlans[:49] {
				faults = append(faults, snmptest.InContext(fmt.Sprintf("vlan-%d", vlan), snmptest.Unauthorized()))
			}
			a.SetFaults(faults...)
			return a
		},
	} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := overV3(testDevice())
				d.ID, d.Profile, d.Off = "switch", ProfileCiscoIOS, []envelopev1.Method{lldp, envelopev1.Method_METHOD_SNMP_CDP, neighbors, envelopev1.Method_METHOD_SNMP_ADDRESSES}
				b.agents["switch"] = agent(t)
				b.apply(1, d)
				refused := func() int {
					return asked(b.agents["switch"], func(r snmptest.Request) bool { return r.Context != "" && r.Context != "vlan-150" })
				}
				time.Sleep(59 * time.Minute)
				if n := refused(); n != 49 {
					t.Errorf("49 VLANs that it refuses were asked for %d times in an hour", n)
				}
				tables, complete := map[string]int{}, map[string]int{}
				for _, r := range b.taken() {
					if h := r.Snapshot.Header; h.Method == fdb {
						at := h.Target.GetDevice().Context
						if at.GetVlanCount() != 0 || at.GetVlanRound() != nil {
							t.Errorf("the one VLAN that answers must stand alone, got %v", at)
						}
						vlan := fmt.Sprint(at.GetVlanId())
						tables[vlan]++
						if h.Complete {
							complete[vlan]++
						} else if len(h.Errors) != 1 || h.Errors[0].Code != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
							t.Errorf("VLAN %s says %v", vlan, h.Errors)
						}
					}
				}
				if len(tables) != 50 || tables["101"] != 12 || len(complete) != 1 || complete["150"] != 12 {
					t.Errorf("there were tables of %v, and complete ones of %v", tables, complete)
				}
				if h := b.health("switch"); !slices.ContainsFunc(h.Methods, func(m MethodHealth) bool { return m.Method == fdb && !m.Complete && len(m.Errors) == 49 }) {
					t.Errorf("health %+v", h)
				}

				// Somebody who has fixed it finds out by reading the switch by hand.
				if _, _, err := b.PollNow("switch", fdb); err != nil {
					t.Fatal(err)
				}
				settle()
				if n := refused(); n != 2*49 {
					t.Errorf("after reading it by hand, they were asked for %d times", n)
				}
				time.Sleep(3 * time.Hour)
				if n := refused(); n < 4*49 || n > 6*49 {
					t.Errorf("four hours later, they were asked for %d times", n)
				}
			})
		})
	}
}

// The tables that say which VLANs there are and which ports carry them take a switch with many VLANs a
// while. They're read with the interfaces, and not again for the forwarding tables.
func TestVLANTablesAreReadOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "cisco-switch")
		b.apply(1, d)
		time.Sleep(59 * time.Minute)
		runs := map[envelopev1.Method]int{}
		for _, r := range b.taken() {
			runs[r.Snapshot.Header.Method]++
		}
		if runs[interfaces] != 4 || runs[fdb] != 3*12 { // of three VLANs
			t.Fatalf("there were %v runs", runs)
		}
		starts := asked(b.agents["switch"], func(r snmptest.Request) bool {
			return slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return slices.Equal(o, vtpVlanTable.entry.Append(2)) })
		})
		if starts != runs[interfaces] {
			t.Errorf("the table of VLANs was read %d times", starts)
		}

		// Without the interfaces, nobody else reads them.
		d.Off = []envelopev1.Method{interfaces}
		b.agents["switch"] = testAgent(t, recorded(t, "cisco-switch"))
		b.apply(2, d)
		time.Sleep(119 * time.Minute)
		if runs := b.runs(b.taken(), "switch"); !slices.ContainsFunc(runs, func(s string) bool { return strings.HasSuffix(s, "fdb") }) {
			t.Errorf("without the interfaces, there's %v", runs)
		}
		if n := asked(b.agents["switch"], func(r snmptest.Request) bool {
			return slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return slices.Equal(o, vtpVlanTable.entry.Append(2)) })
		}); n != 2 {
			t.Errorf("in two hours without the interfaces, the table of VLANs was read %d times", n)
		}
	})
}

// After a restart, a switch can number its interfaces anew. The tables of its VLANs don't show that. It can have another
// version as well, so that comes before.
func TestInterfacesComeFirstAfterARestart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "cisco-switch")
		d.Off = []envelopev1.Method{lldp, envelopev1.Method_METHOD_SNMP_CDP, neighbors, envelopev1.Method_METHOD_SNMP_ADDRESSES}
		b.apply(1, d)
		time.Sleep(6 * time.Minute)
		b.taken()
		after := recorded(t, "cisco-switch")
		after[""].Set(sysUpTime.String(), snmptest.Ticks(6000))
		b.agents["switch"].SetViews(after)
		time.Sleep(10 * time.Minute)
		same(t, slices.Compact(b.runs(b.taken(), "switch")), "10m0s system", "10m0s interfaces", "10m0s fdb", "15m0s fdb")
		for _, m := range b.health("switch").Methods {
			if !m.Complete {
				t.Errorf("health %+v", m)
			}
		}
	})
}

// A switch that can't keep up is asked less often. That there are sweeps all the time doesn't change that.
func TestSweepsSpareAStrugglingSwitch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		b.apply(1, d)
		time.Sleep(time.Minute)
		b.agents["switch"].SetFaults(snmptest.ErrorUnder(dot1qTpFdbTable.entry.String(), snmptest.GenErr))
		forwarding := func() []string {
			return slices.DeleteFunc(b.runs(b.taken(), "switch"), func(s string) bool { return !strings.HasSuffix(s, "fdb") })
		}
		sweeps := func(minutes int) {
			for range minutes {
				time.Sleep(time.Minute)
				b.AfterSweep(Sweep{VLAN: 30})
			}
		}
		sweeps(118)
		same(t, forwarding(), "0s fdb", "5m0s fdb", "15m0s fdb", "35m0s fdb", "1h15m0s fdb", "1h55m0s fdb")
		// Once it works again, everything is as before.
		b.agents["switch"].SetFaults()
		sweeps(50)
		same(t, forwarding(), "2h35m0s fdb", "2h40m0s fdb", "2h45m0s fdb")
	})
}

// silentFor makes the agent say nothing for a while, from the first answer on that has something under a
// name.
func silentFor(d time.Duration, name string) snmptest.Fault {
	prefix := oid.MustParse(name)
	var since time.Time
	return func(_ snmptest.Request, r *snmptest.Reply) {
		if since.IsZero() && slices.ContainsFunc(r.Vars, func(v snmptest.Var) bool { return v.OID.HasPrefix(prefix) }) {
			since = time.Now()
		}
		r.Silent = r.Silent || !since.IsZero() && time.Since(since) < d
	}
}

// A switch that says nothing for a while, in the middle of a list, hasn't come to the end of it. However
// long that is, a list that's cut off never counts as complete.
func TestSilenceInTheMiddleOfAList(t *testing.T) {
	t.Parallel()
	for device, profile := range map[string]Profile{"exos-stack": ProfileExtremeEXOS, "access-switch": ProfileStandard, "cisco-switch": ProfileCiscoIOS} {
		for _, table := range []table{extremePortLoadshare2Table, dot3adAggPortTable, dot1dBasePortTable, ifStackTable, pagpEtherChannelTable} {
			// All tries take 18 seconds, and the look at what comes after the list takes 6 more.
			for _, seconds := range []int{1, 9, 17, 18, 19, 23, 24, 25, 26, 27, 30, 41, 60} {
				if v := recorded(t, device)[""]; !has(v, table, 2) && !has(v, table, 3) && !has(v, table, 4) && !has(v, table, 8) && !has(v, table, 13) {
					continue
				}
				t.Run(fmt.Sprintf("%s, %s, %d s", device, table.name, seconds), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						a, d := testAgent(t, recorded(t, device)), testDevice()
						d.Profile, d.MaxRepetitions = profile, 1
						good := readOne(t, d, a, interfaces).GetSnmpInterfaces()
						// The first row comes through, and the second one doesn't.
						n := 0
						silent := silentFor(time.Duration(seconds)*time.Second, table.entry.String())
						a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
							if slices.ContainsFunc(r.Vars, func(v snmptest.Var) bool { return v.OID.HasPrefix(table.entry) }) {
								n++
							}
							if n > 1 {
								silent(req, r)
							}
						})
						got := readOne(t, d, a, interfaces)
						if rows := got.GetSnmpInterfaces(); got.Header.Complete {
							if diff := cmp.Diff([]any{good.LagMembers, good.BridgePorts, good.Stack}, []any{rows.LagMembers, rows.BridgePorts, rows.Stack}, protocmp.Transform()); diff != "" {
								t.Errorf("it's complete (-want +got):\n%s", diff)
							}
						}
					})
				})
			}
		}
	}
}

// After a restart, nobody can tell a forwarding table before the interfaces have been read again, and all
// of them. That can take more than one try.
func TestForwardingWaitsForTheInterfaces(t *testing.T) {
	t.Parallel()
	for device, profile := range map[string]Profile{"cisco-switch": ProfileCiscoIOS, "access-switch": ProfileStandard} {
		for name, faulty := range map[string]int{"at once": 0, "at the second try": 1, "at the fourth try": 3, "never": 1000} {
			t.Run(device+", "+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b := newBench(t, 0)
					d := b.add("switch", device)
					d.Profile = profile
					d.Off = []envelopev1.Method{lldp, envelopev1.Method_METHOD_SNMP_CDP, neighbors, envelopev1.Method_METHOD_SNMP_ADDRESSES}
					b.apply(1, d)
					// It has been up for long, and so has the eye. Once a day, that starts anew with what it has
					// learned, and that's just what happens next.
					const before = relearn - 2*time.Minute
					time.Sleep(before)
					b.taken()
					// Then it restarts, and the same numbers are other ports: 1 is what 2 was.
					after := recorded(t, device)
					after[""].Set(sysUpTime.String(), snmptest.Ticks(500))
					first, second := after[""].Clone(), after[""]
					var indexes []string
					for _, v := range first.Vars() {
						if under := ifXTable.entry.Append(1); v.OID.HasPrefix(under) && len(indexes) < 2 {
							indexes = append(indexes, v.OID[len(under):].String())
						}
					}
					for _, v := range first.Vars() {
						for n, index := range indexes {
							if v.OID.String() == ifXTable.entry.Append(1).String()+"."+index {
								second.Set(ifXTable.entry.Append(1).String()+"."+indexes[1-n], v.Value)
							}
						}
					}
					b.agents["switch"].SetViews(after)
					failed := map[time.Time]bool{}
					broken := snmptest.ErrorUnder(ifXTable.entry.Append(1).String(), snmptest.GenErr)
					b.agents["switch"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
						if at := req.At.Truncate(time.Second); len(failed) < faulty || failed[at] {
							if before := r.ErrorStatus; before == 0 {
								if broken(req, r); r.ErrorStatus != 0 {
									failed[at] = true
								}
							}
						}
					})
					time.Sleep(3 * time.Hour)
					known, tables := false, 0
					var tries []string
					for _, r := range b.taken() {
						switch h := r.Snapshot.Header; h.Method {
						case interfaces:
							if !known {
								tries = append(tries, fmt.Sprint(h.StartedAt.AsTime().Sub(b.started.Add(before)).Round(time.Second)))
							}
							known = known || h.Complete
						case fdb:
							if tables++; !known {
								t.Fatalf("at %v, there's a forwarding table before the interfaces are known", h.StartedAt.AsTime().Sub(b.started))
							}
						}
					}
					if (tables > 0) != (name != "never") || known != (name != "never") {
						t.Errorf("there are %d forwarding tables, and the interfaces are known: %v", tables, known)
					}
					if name == "never" && len(tries) > 12 {
						t.Errorf("a switch that can't say what its interfaces are is asked at %v", tries)
					}
					// The first one is on schedule, before the restart shows. Then there's one right away.
					if name == "at the second try" && !slices.Equal(slices.Compact(tries), []string{"2m0s", "3m0s"}) {
						t.Errorf("the interfaces were read at %v", tries)
					}
				})
			})
		}
	}
}

// The eye doesn't know what happened before it started.
func TestForwardingWaitsWhenTheEyeStarts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		d.Profile = ProfileStandard
		b.agents["switch"].SetFaults(snmptest.ErrorUnder(ifXTable.entry.Append(1).String(), snmptest.GenErr))
		b.apply(1, d)
		time.Sleep(10 * time.Second)
		if runs := b.runs(b.taken(), "switch"); slices.ContainsFunc(runs, func(s string) bool { return strings.HasSuffix(s, "fdb") }) {
			t.Errorf("without its interfaces, there's %v", runs)
		}
		// Somebody who wants the forwarding table has the interfaces read, too.
		b.agents["switch"].SetFaults()
		if _, _, err := b.PollNow("switch", fdb); err != nil {
			t.Fatal(err)
		}
		settle()
		same(t, b.runs(b.taken(), "switch"), "10s interfaces", "10s fdb")
	})
}
