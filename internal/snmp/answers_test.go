package snmp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Something that nobody has asked for, and nobody may get to see.
const madeUpKey = "made-up key"

// Each value has to be the one that was asked for. If one isn't, nothing of the answer is used.
func TestAnswersAreComparedWithWhatWasAsked(t *testing.T) {
	t.Parallel()
	const name, contact, location = "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.4.0", "1.3.6.1.2.1.1.6.0"
	key := snmptest.Str(madeUpKey)
	view := func() *snmptest.View {
		return snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1)).Set(name, snmptest.Str("sw-1")).Set("1.3.6.1.2.1.1.6.0.1", key).Set("1.3.6.1.2.1.1.7.0", key)
	}
	at := func(o string, v snmptest.Value) snmptest.Var { return snmptest.Var{OID: oid.MustParse(o), Value: v} }
	answers := func(vars ...snmptest.Var) snmptest.Fault {
		return func(r snmptest.Request, reply *snmptest.Reply) {
			if r.PDU == snmptest.Get && len(r.OIDs) == len(vars) {
				reply.Vars = slices.Clone(vars)
			}
		}
	}
	gone := snmptest.Value{Type: snmptest.NoSuchInstance}
	v := view()
	for what, tt := range map[string]struct {
		fault snmptest.Fault
		want  string // the name and the location, "-" for one that's missing, or "" if nothing is used
	}{
		"as it should be":                    {answers(at(name, snmptest.Str("sw-1")), at(location, snmptest.Str("rack 4"))), "sw-1, rack 4"},
		"it doesn't have the location":       {func(snmptest.Request, *snmptest.Reply) {}, "sw-1, -"},
		"it calls what's missing otherwise":  {answers(at(name, snmptest.Str("sw-1")), at("1.3.6.1.2.1.1.6", gone)), "sw-1, -"},
		"its next object instead":            {snmptest.NextInstead(v), ""},
		"always its next object":             {snmptest.Shifted(v), ""},
		"in another order":                   {answers(at(location, snmptest.Str("rack 4")), at(name, snmptest.Str("sw-1"))), ""},
		"the first is right, the second not": {answers(at(name, snmptest.Str("sw-1")), at(contact, key)), ""},
		"a shorter name":                     {answers(at(name, snmptest.Str("sw-1")), at("1.3.6.1.2.1.1.6", key)), ""},
		"a longer name":                      {answers(at(name, snmptest.Str("sw-1")), at(location+".1", key)), ""},
		"the same one twice":                 {answers(at(name, snmptest.Str("sw-1")), at(name, snmptest.Str("sw-1"))), ""},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			a := testAgent(t, map[string]*snmptest.View{"": view()})
			s := open(t, testDevice(), a)
			a.SetFaults(tt.fault)
			vars, err := s.get(t.Context(), oid.MustParse(name), oid.MustParse(location))
			var got []string
			for _, v := range vars {
				text, _ := v.value.text()
				if v.value.missing() {
					text = "-"
				}
				got = append(got, text)
			}
			if strings.Join(got, ", ") != tt.want || (err == nil) != (tt.want != "") || err != nil && !errors.Is(err, errOther) {
				t.Errorf("it's %q with %v, want %q", got, err, tt.want)
			}
			if strings.Contains(fmt.Sprint(err), madeUpKey) {
				t.Errorf("the error tells it: %v", err)
			}
			// Whether it's still there is another question.
			if err := s.probe(t.Context(), place{}); err != nil {
				t.Errorf("it isn't there: %v", err)
			}
		})
	}
}

// For a whole day, a device answers with its next object. Whatever else it says, that's never in what the eye sends, neither in the rows
// nor in the errors. And it's still read: only what it can't say is missing.
func TestADeviceThatAnswersSomethingElse(t *testing.T) {
	t.Parallel()
	const location = "1.3.6.1.2.1.1.6.0"
	for _, recordedAs := range []string{"access-switch", "cisco-switch", "router", "old-switch", "exos-stack"} {
		for name, fault := range map[string]func(*snmptest.View) snmptest.Fault{"for what it doesn't have": snmptest.NextInstead, "for everything": snmptest.Shifted} {
			t.Run(recordedAs+", "+name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b := newBench(t, 0)
					d := b.add("device", recordedAs)
					// Behind everything that's asked for one by one, there's a key.
					views := recorded(t, recordedAs)
					v := views[""]
					v.Delete(location)
					v.Set(location+".1", snmptest.Str(madeUpKey)).Set(sysUpTime.String()+".1", snmptest.Str(madeUpKey)).Set(snmpEngineTime.String()+".1", snmptest.Str(madeUpKey))
					serials := entPhysicalTree.entry.Append(11)
					for _, x := range v.Vars() {
						if x.OID.HasPrefix(serials) {
							v.Delete(x.OID.String()).Set(x.OID.String()+".1", snmptest.Str(madeUpKey))
						}
					}
					a := testAgent(t, views)
					a.SetFaults(fault(v))
					b.agents["device"] = a
					b.apply(1, d)
					time.Sleep(25 * time.Hour)
					var interfaces, described, units int
					for _, r := range b.taken() {
						all := fmt.Sprintf("%v %v", r.Snapshot, r)
						if strings.Contains(all, madeUpKey) {
							t.Fatalf("it's in the %v: %.600s", r.Snapshot.GetHeader().GetMethod(), all)
						}
						interfaces += len(r.Snapshot.GetSnmpInterfaces().GetInterfaces())
						units += len(r.Snapshot.GetSnmpSystem().GetUnits())
						if s := r.Snapshot.GetSnmpSystem(); s.GetSysDescr() != "" {
							described++
							if s.SysLocation != nil {
								t.Fatalf("it's at %q", s.GetSysLocation())
							}
						}
					}
					if h := b.health("device"); h.Failure != nil && h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER {
						t.Errorf("it isn't read any more: %v", h.Failure)
					}
					if interfaces == 0 {
						t.Error("nobody has read its interfaces")
					}
					// Its units have models without the serial numbers.
					if recordedAs == "cisco-switch" && (units > 0) != (name == "for what it doesn't have") {
						t.Errorf("it's made of %d units", units)
					}
					if (described > 0) != (name == "for what it doesn't have") {
						t.Errorf("it has described itself %d times", described)
					}
				})
			})
		}
	}
}

// What a GETBULK brings is only used if it's below the column that it was about.
func TestNothingFromOutsideTheColumn(t *testing.T) {
	t.Parallel()
	column := ifTable.entry.Append(2)
	for what, other := range map[string]oid.OID{"from before it": ifTable.entry.Append(1, 7), "what was asked": column, "from behind it": ifTable.entry.Append(3, 7), "from elsewhere": oid.MustParse("1.2.840.10036.1.3.1.2.5.1")} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			v := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(1))
			for i := range uint32(3) {
				v.Set(column.Append(i+1).String(), snmptest.Str("port"))
			}
			a := testAgent(t, map[string]*snmptest.View{"": v})
			a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
				if r.PDU == snmptest.GetBulk {
					reply.Vars = slices.Insert(slices.Clone(reply.Vars), min(1, len(reply.Vars)), snmptest.Var{OID: other, Value: snmptest.Str(madeUpKey)})
				}
			})
			chunk := readOne(t, testDevice(), a, envelopev1.Method_METHOD_SNMP_INTERFACES)
			if strings.Contains(fmt.Sprint(chunk), madeUpKey) {
				t.Errorf("it's in %v", chunk)
			}
		})
	}
}
