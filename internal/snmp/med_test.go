package snmp

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// What telephones say over LLDP-MED comes with the neighbors, and never keeps anybody from hearing of those.
func TestLLDPMED(t *testing.T) {
	t.Parallel()
	neighbor := func(v *view, at, name string) {
		v.Row(lldpRemTable.entry.String(), at, columns{4: snmptest.Int(7), 5: snmptest.Str(name), 6: snmptest.Int(7), 7: snmptest.Str("1")})
	}
	class := func(v *view, at string, n int64) {
		v.Row(lldpXMedRemCapabilitiesTable.entry.String(), at, columns{1: snmptest.Bytes(0x84), 2: snmptest.Bytes(0x84), 3: snmptest.Int(n)})
	}
	inventory := func(v *view, at, maker, model, software, serial string) {
		v.Row(lldpXMedRemInventoryTable.entry.String(), at, columns{
			1: snmptest.Str(""), 2: snmptest.Str(" "), 3: snmptest.Str(software), 4: snmptest.Str(serial), 5: snmptest.Str(maker), 6: snmptest.Str(model), 7: snmptest.Str(""),
		})
	}
	const medTree = "1.0.8802.1.1.2.1.5.4795"
	silentAt := func(column table, n uint32) snmptest.Fault {
		return func(r snmptest.Request, reply *snmptest.Reply) {
			reply.Silent = reply.Silent || r.OIDs[0].HasPrefix(column.entry.Append(n))
		}
	}
	for name, test := range map[string]struct {
		serve func(*view)
		fault snmptest.Fault
		want  string // each neighbor, and what it says
		notes string // the subjects of tables that weren't read
		asked int    // at most, for the two tables
	}{
		"two telephones, and a switch that has none of it": {serve: func(v *view) {
			for _, at := range []string{"500.1.1", "700.2.4", "900.3.1"} {
				neighbor(v, at, "n"+at)
			}
			class(v, "500.1.1", 3)
			class(v, "700.2.4", 0)
			inventory(v, "500.1.1", "Example Phones", "EX 411", "5.9.7", "02005E000001")
			inventory(v, "700.2.4", "Example Phones\x00", "EX 311\x00\x00", "5.9.6", "")
		}, want: `n500.1.1 {device_class=ENDPOINT_3 manufacturer="Example Phones" model="EX 411" software_revision="5.9.7" serial_number="02005E000001"}
n700.2.4 {device_class=NOT_DEFINED manufacturer="Example Phones" model="EX 311" software_revision="5.9.6"}
n900.3.1`, asked: 8},
		"only what they are": {serve: func(v *view) {
			neighbor(v, "0.1.1", "a")
			class(v, "0.1.1", 1)
		}, want: `a {device_class=ENDPOINT_1}`, asked: 3},
		"only the inventory": {serve: func(v *view) {
			neighbor(v, "0.1.1", "a")
			inventory(v, "0.1.1", "", "EX 411", "", "")
		}, want: `a {model="EX 411"}`, asked: 8},
		"neither table": {serve: func(v *view) { neighbor(v, "0.1.1", "a") }, want: "a", asked: 2},
		"nobody there":  {serve: func(v *view) { inventory(v, "0.1.1", "Example Phones", "EX 411", "", "") }},
		// The telephone on port 1 was unplugged, and something else got its number.
		"rows of nobody who's there": {serve: func(v *view) {
			neighbor(v, "500.1.1", "a")
			neighbor(v, "500.2.1", "b")
			inventory(v, "400.1.1", "Example Phones", "gone", "", "")
			inventory(v, "500.2.2", "Example Phones", "another number", "", "")
			inventory(v, "500.3.1", "Example Phones", "another port", "", "")
			class(v, "400.1.1", 3)
			class(v, "500.2.1", 9)
		}, want: "a\nb", asked: 8},
		// It says more a while after it came, or the switch only notes it later.
		"rows that came later": {serve: func(v *view) {
			neighbor(v, "500.1.1", "a")
			inventory(v, "900.1.1", "Example Phones", "EX 411", "", "")
			class(v, "501.1.1", 1)
		}, want: `a {device_class=ENDPOINT_1 manufacturer="Example Phones" model="EX 411"}`, asked: 8},
		// Two telephones were unplugged, and what came after them has nothing to say.
		"only rows from before": {serve: func(v *view) {
			for _, at := range []string{"500.1.1", "500.2.1"} {
				neighbor(v, at, "n"+at)
			}
			inventory(v, "400.1.1", "Example Phones", "EX 411", "", "old-1")
			inventory(v, "400.2.1", "Example Phones", "EX 311", "", "old-2")
		}, want: "n500.1.1\nn500.2.1", asked: 8},
		// The switch still has the telephone from before as a neighbor. Both go by a name, so some columns are the same.
		"an old neighbor next to the new one": {serve: func(v *view) {
			neighbor(v, "400.1.1", "a")
			neighbor(v, "500.1.1", "b")
			inventory(v, "400.1.1", "Example Phones", "EX 411", "", "old-1")
			class(v, "400.1.1", 3)
		}, want: "b", asked: 8},
		"the clock has started over": {serve: func(v *view) {
			neighbor(v, "1000.1.1", "new")
			neighbor(v, "4294000000.2.1", "old")
			inventory(v, "4294000000.1.1", "Example Phones", "gone", "", "")
			inventory(v, "900.2.1", "Example Phones", "said later", "", "")
		}, want: `new
old {manufacturer="Example Phones" model="said later"}`, asked: 8},
		// The switch has both, and lists the one from before the clock started over last.
		"an old neighbor next to the new one, after the clock has started over": {serve: func(v *view) {
			neighbor(v, "1000.1.1", "new")
			neighbor(v, "4294000000.1.1", "old")
			inventory(v, "1000.1.1", "Example Phones", "EX 411", "", "new-1")
			inventory(v, "4294000000.1.1", "Example Phones", "EX 311", "", "old-1")
		}, want: `new {manufacturer="Example Phones" model="EX 411" serial_number="new-1"}`, asked: 8},
		// Without a time in one column, the others still say when it came.
		"no time in one of the columns": {serve: func(v *view) {
			v.Row(lldpRemTable.entry.String(), "500.1.1", columns{4: snmptest.Int(7), 5: snmptest.Str("a"), 6: snmptest.Int(7)})
			v.Row(lldpRemTable.entry.String(), "0.1.1", columns{7: snmptest.Str("1")})
			inventory(v, "400.1.1", "Example Phones", "gone", "", "old-1")
		}, want: "a", asked: 8},
		"no time in one of the tables": {serve: func(v *view) {
			neighbor(v, "160691385.1.1", "a")
			inventory(v, "0.1.1", "Example Phones", "EX 411", "", "")
		}, want: `a {manufacturer="Example Phones" model="EX 411"}`, asked: 8},
		"an old row next to the new one": {serve: func(v *view) {
			neighbor(v, "400.1.1", "a")
			neighbor(v, "500.1.1", "b")
			inventory(v, "400.1.1", "Example Phones", "old", "", "")
			inventory(v, "500.1.1", "Example Phones", "new", "", "")
		}, want: `b {manufacturer="Example Phones" model="new"}`, asked: 8},
		"the second table goes silent": {serve: func(v *view) {
			neighbor(v, "0.1.1", "a")
			class(v, "0.1.1", 3)
			inventory(v, "0.1.1", "Example Phones", "EX 411", "5.9.7", "1")
		}, fault: silentAt(lldpXMedRemInventoryTable, 3), want: `a {device_class=ENDPOINT_3 manufacturer="Example Phones" model="EX 411"}`, notes: "lldpXMedRemInventoryTable", asked: 8},
		"both go silent": {serve: func(v *view) { neighbor(v, "0.1.1", "a") },
			fault: silentAt(lldpXMedRemCapabilitiesTable, 3), want: "a", notes: "lldpXMedRemInventoryTable", asked: 8},
		"without end": {serve: func(v *view) { neighbor(v, "0.1.1", "a") },
			fault: snmptest.Endless(lldpXMedRemCapabilitiesTable.entry.String()+".3", func(n uint32) oid.OID { return oid.OID{0, n + 1, 1} }, func(uint32) snmptest.Value { return snmptest.Int(1) }),
			want:  "a", notes: "lldpXMedRemInventoryTable"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				v.Row(lldpLocPortTable.entry.String(), "1", columns{2: snmptest.Int(7), 3: snmptest.Str("1")})
				test.serve(v)
				a := testAgent(t, map[string]*view{"": v})
				if test.fault != nil {
					a.SetFaults(test.fault)
				}
				chunk := readOne(t, testDevice(), a, lldp)
				if !chunk.Header.Complete || len(chunk.GetSnmpLldp().LocalPorts) != 1 {
					t.Errorf("the neighbors aren't complete, with %v", chunk.Header.Errors)
				}
				var got, notes []string
				for _, n := range chunk.GetSnmpLldp().Neighbors {
					got = append(got, strings.TrimSpace(string(n.System.ChassisId.Value)+" "+medText(n.System.Med)))
				}
				for _, e := range chunk.Header.Errors {
					if rules.Unread(e) {
						notes = append(notes, e.GetSubject())
					}
				}
				if diff := cmp.Diff(test.want, strings.Join(got, "\n")); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
				if got := strings.Join(notes, " "); got != test.notes {
					t.Errorf("it says that %q weren't read, want %q", got, test.notes)
				}
				asked := 0
				for _, r := range a.Requests() {
					if r.OIDs[0].HasPrefix(oid.MustParse(medTree)) {
						asked++
					}
				}
				if test.fault == nil && asked > test.asked {
					t.Errorf("it took %d questions, want at most %d", asked, test.asked)
				}
			})
		})
	}
}

// repeating has a table list its rows again for every tick, as the standard says, from the first one on.
func repeating(t table, column uint32, first, rows uint32, v snmptest.Value) snmptest.Fault {
	return snmptest.Endless(t.entry.Append(column).String(), func(n uint32) oid.OID { return oid.OID{first + n/rows, 1 + n%rows, 1} }, func(uint32) snmptest.Value { return v })
}

// ticking has a table give each row the time at which it's asked for, one row to an answer.
func ticking(t table, column, rows uint32, clock *uint32, v snmptest.Value) snmptest.Fault {
	under := t.entry.Append(column)
	return func(req snmptest.Request, r *snmptest.Reply) {
		if !req.OIDs[0].HasPrefix(under) {
			return
		}
		port := uint32(1)
		if rest := req.OIDs[0][len(under):]; len(rest) > 1 {
			port = rest[1] + 1
		}
		*clock += 2
		r.ErrorStatus, r.Vars = 0, []snmptest.Var{{OID: under.Append(*clock, port, 1), Value: v}}
		if port > rows {
			r.Vars[0].OID = t.entry.Append(column+1, 1, 1, 1)
		}
	}
}

// The time in the index decides whether a telephone's words are used at all, and switches fill it in in different ways.
func TestLLDPMEDWhateverTheTimeIs(t *testing.T) {
	t.Parallel()
	const neighbors, phones = 3, 2 // the third neighbor says nothing over LLDP-MED
	for name, times := range map[string]struct{ lldp, med uint32 }{
		"both repeat from 0": {0, 0}, "from 0 and from 1": {0, 1}, "from 1 and from 0": {1, 0}, "both from later on": {5000, 5000}, "from other times": {5000, 70}, "the clock goes on": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, map[string]*view{"": snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))})
				clock := uint32(160691385)
				var faults []snmptest.Fault
				add := func(t table, column, first, rows uint32, v snmptest.Value) {
					if name == "the clock goes on" {
						faults = append(faults, ticking(t, column, rows, &clock, v))
					} else {
						faults = append(faults, repeating(t, column, first, rows, v))
					}
				}
				for column, v := range map[uint32]snmptest.Value{4: snmptest.Int(7), 5: snmptest.Str("c"), 6: snmptest.Int(7), 7: snmptest.Str("p"), 9: snmptest.Str("n")} {
					add(lldpRemTable, column, times.lldp, neighbors, v)
				}
				add(lldpXMedRemCapabilitiesTable, 3, times.med, phones, snmptest.Int(3))
				add(lldpXMedRemInventoryTable, 5, times.med, phones, snmptest.Str("Example Phones"))
				a.SetFaults(faults...)
				chunk := readOne(t, testDevice(), a, lldp)
				var got []string
				for _, n := range chunk.GetSnmpLldp().Neighbors {
					got = append(got, medText(n.System.Med))
				}
				const phone = `{device_class=ENDPOINT_3 manufacturer="Example Phones"}`
				if diff := cmp.Diff([]string{phone, phone, ""}, got); diff != "" || !chunk.Header.Complete {
					t.Errorf("with %v (-want +got):\n%s", chunk.Header.Errors, diff)
				}
			})
		})
	}
}

// A switch that has enough to do is asked once, and one without the tables once an hour. Neither is an error.
func TestLLDPMEDIsAskedForSeldom(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		has, strained bool
		slow          bool  // its MAC table
		asked         []int // in each reading, a quarter of an hour apart
		noted         int   // from this reading on, it says that it didn't ask
	}{
		"an ordinary switch":              {true, false, false, []int{8, 8, 8, 8, 8, 8}, 6},
		"one that has enough to do":       {true, true, false, []int{8, 0, 0, 0, 0, 0}, 1},
		"one with a slow MAC table":       {true, false, true, []int{8, 0, 0, 0, 0, 0}, 1},
		"one without the tables":          {false, false, false, []int{2, 0, 0, 0, 2, 0}, 6},
		"without them, with enough to do": {false, true, false, []int{2, 0, 0, 0, 0, 0}, 6},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				v.Row(lldpRemTable.entry.String(), "0.1.1", columns{4: snmptest.Int(7), 5: snmptest.Str("a"), 6: snmptest.Int(7), 7: snmptest.Str("1")})
				if test.has {
					v.Row(lldpXMedRemInventoryTable.entry.String(), "0.1.1", columns{5: snmptest.Str("Example Phones"), 6: snmptest.Str("EX 411")})
				}
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, testDevice(), a)
				s.limits.strained = test.strained
				if test.slow {
					for n := range 30 {
						v.Row(dot1dTpFdbTable.entry.String(), fmt.Sprintf("2.0.94.0.0.%d", n), columns{2: snmptest.Int(1)})
					}
					a.SetFaults(snmptest.AtMost(1), snmptest.Slow(time.Second))
					if err := s.collect(t.Context(), fdb, standard{}, func(*envelopev1.SnapshotChunk) {}); err != nil {
						t.Fatal(err)
					}
					a.SetFaults()
				}
				before := 0
				for i, want := range test.asked {
					chunk, _ := s.read(t.Context(), lldp, standard{}, place{})
					asked, notes := 0, ""
					for _, r := range a.Requests() {
						if r.OIDs[0].HasPrefix(oid.MustParse("1.0.8802.1.1.2.1.5.4795")) {
							asked++
						}
					}
					for _, e := range chunk.Header.Errors {
						if e.GetSubject() == lldpXMedRemInventoryTable.name {
							notes += e.GetMessage()
						}
						if rules.Unread(e) {
							t.Errorf("reading %d: %v", i, e)
						}
					}
					if asked-before != want || !chunk.Header.Complete || strings.HasPrefix(notes, rules.NotAsked) != (i >= test.noted) {
						t.Errorf("reading %d took %d questions, want %d, and says %q", i, asked-before, want, notes)
					}
					before = asked
					time.Sleep(15 * time.Minute)
				}
			})
		})
	}
}

func medText(m *envelopev1.LldpMed) string {
	if m == nil {
		return ""
	}
	return "{" + message(m.ProtoReflect()) + "}"
}
