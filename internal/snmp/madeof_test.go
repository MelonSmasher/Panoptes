package snmp

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Two versions of EXOS, each of which is asked in another way for what it's made of. See exosBugs.
var stackVersions = map[string]string{
	"by number": "ExtremeXOS (Stack) version 22.5.1.99 22.5.1.99 by release-manager",
	"by a walk": "ExtremeXOS (Stack) version 30.9.8.7 30.9.8.7 by release-manager",
}

// setMembers makes a view a stack with these members up, out of three.
func setMembers(v *view, up ...int) {
	v.Delete(entPhysicalTree.entry.String()).Delete(extremeStackMemberTable.entry.String())
	for slot := 1; slot <= 3; slot++ {
		first := int64(0)
		if slices.Contains(up, slot) {
			first = int64(slot*100 - 99) // the first member is where a single switch would be
			serial := snmptest.Str(fmt.Sprintf("EXAMPLE%d", slot))
			for n, class := range []int64{3, 5, 9, 10} { // chassis, slot, module and a port
				d := columns{4: snmptest.Int(first + int64(n) - 1), 5: snmptest.Int(class)}
				if n == 0 {
					d[4] = snmptest.Int(0)
				}
				if class == 3 || class == 9 {
					d[2], d[11], d[13] = snmptest.Str("X000-24t"), serial, snmptest.Str("800999-00-01")
				}
				v.Row(entPhysicalTree.entry.String(), fmt.Sprint(first+int64(n)), d)
			}
		} else { // it has a place, with nothing in it
			v.Row(entPhysicalTree.entry.String(), fmt.Sprint(slot*100-99), columns{4: snmptest.Int(0), 5: snmptest.Int(3)})
		}
		v.Row(extremeStackMemberTable.entry.String(), fmt.Sprint(slot), columns{5: snmptest.Int(first)})
	}
}

func stackView(descr string, up ...int) *view {
	v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str(descr)).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.1916.2.999")).Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
	v.Row(ifTable.entry.String(), "1001", columns{2: snmptest.Str("made up"), 3: snmptest.Int(6)})
	setMembers(v, up...)
	return v
}

// membersOf are the chassis in a reading, by serial number, or "" if it doesn't say what the device is made of.
func membersOf(units []*envelopev1.PhysicalUnitRow) string {
	var all []string
	for _, u := range units {
		if u.Class == envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS {
			all = append(all, strings.TrimPrefix(u.GetSerialNumber(), "EXAMPLE"))
		}
	}
	return strings.Join(all, " ")
}

// Whichever single question isn't answered, once or always: it's all members with all of their parts, or nothing. The center
// would take whatever isn't in the list for gone.
func TestAStackIsWholeOrNothing(t *testing.T) {
	t.Parallel()
	for how, descr := range stackVersions {
		synctest.Test(t, func(t *testing.T) {
			read := func(v *view, fault snmptest.Fault) ([]*envelopev1.PhysicalUnitRow, *snmptest.Agent) {
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, testDevice(), a)
				defer s.close()
				s.limits.tried = true
				s.limits.enterprise, s.limits.enterpriseSet, s.limits.exos = penExtreme, true, exosVersionOf(penExtreme, descr)
				a.SetFaults(fault)
				chunk, _ := s.read(t.Context(), systemInfo, extremeEXOS{}, place{})
				a.SetFaults()
				return chunk.GetSnmpSystem().GetUnits(), a
			}
			whole, a := read(stackView(descr, 1, 2, 3), func(snmptest.Request, *snmptest.Reply) {})
			if membersOf(whole) != "1 2 3" || len(whole) != 6 { // each has a module
				t.Fatalf("%s: it's made of %v", how, whole)
			}
			questions := map[string]bool{}
			for _, req := range a.Requests() {
				questions[fmt.Sprint(req.OIDs)] = true
			}
			all, none := 0, 0
			for question := range questions {
				for _, times := range []int{1, 1000} {
					for what, spoil := range map[string]func(*snmptest.Reply){"no answer": func(r *snmptest.Reply) { r.Silent = true }, "an error": func(r *snmptest.Reply) {
						r.ErrorStatus, r.ErrorIndex, r.Vars = snmptest.GenErr, 1, nil
					}} {
						n := 0
						got, _ := read(stackView(descr, 1, 2, 3), func(req snmptest.Request, r *snmptest.Reply) {
							if fmt.Sprint(req.OIDs) == question && n < times {
								n++
								spoil(r)
							}
						})
						switch {
						case len(got) == 0:
							none++
						case membersOf(got) == "1 2 3" && len(got) == len(whole):
							all++
						default:
							t.Errorf("%s, %s to %s %d times: it's made of %q, with %d parts of %d", how, what, question, times, membersOf(got), len(got), len(whole))
						}
					}
				}
			}
			if all == 0 || none == 0 {
				t.Errorf("%s: all of them %d times, and none %d times", how, all, none)
			}
			if how == "by number" {
				v := stackView(descr, 1, 2, 3)
				v.Delete(extremeStackMemberTable.entry.String())
				if got, _ := read(v, func(snmptest.Request, *snmptest.Reply) {}); len(got) != 0 {
					t.Errorf("a stack that doesn't list its members is made of %q", membersOf(got))
				}
			}
		})
	}
}

// A member that restarts while the switch is asked what it's made of isn't gone, whether the eye knew it or has only just started. One
// that has really left is, within two hours.
func TestAMemberThatRestarts(t *testing.T) {
	t.Parallel()
	for how, descr := range stackVersions {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := testDevice()
				d.ID, d.Profile = "switch", ProfileExtremeEXOS
				d.Off = []envelopev1.Method{lldp, edp, fdbMethod, neighbors, addrs}
				v := stackView(descr, 1, 2, 3)
				said := func(b *bench) (all []string) {
					for _, r := range b.taken() {
						if m := membersOf(r.Snapshot.GetSnmpSystem().GetUnits()); m != "" {
							all = append(all, m)
						}
					}
					return slices.Compact(all)
				}
				begin := func() *bench {
					b := newBench(t, 0)
					b.agents["switch"] = testAgent(t, map[string]*view{"": v})
					b.apply(1, d)
					return b
				}
				b := begin()
				time.Sleep(23*time.Hour + 50*time.Minute)
				same(t, said(b), "1 2 3")
				setMembers(v, 1, 3) // its daily reading is in the middle of that
				time.Sleep(25 * time.Minute)
				setMembers(v, 1, 2, 3)
				time.Sleep(22 * time.Hour)
				same(t, said(b), "1 2 3")
				b.Stop()

				setMembers(v, 1, 3)
				b = begin()
				time.Sleep(20 * time.Minute)
				same(t, said(b))
				setMembers(v, 1, 2, 3)
				time.Sleep(2 * time.Hour)
				same(t, said(b), "1 2 3")

				time.Sleep(20 * time.Hour)
				setMembers(v, 1, 3)
				time.Sleep(4 * time.Hour)
				same(t, said(b), "1 3")
				time.Sleep(48 * time.Hour) // it stays that way, and is said once a day, without waiting again
				same(t, said(b), "1 3")
			})
		})
	}
}
