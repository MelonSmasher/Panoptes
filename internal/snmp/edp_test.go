package snmp

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	edp   = envelopev1.Method_METHOD_SNMP_EDP
	mends = "ExtremeXOS (X000-24t) version 32.7.5.99 32.7.5.99 by release-manager"
)

// allEDP is everything of EXTREME-EDP-MIB.
var allEDP = oid.MustParse("1.3.6.1.4.1.1916.1.13")

func edpNeighbor(v *view, index, name string, slot, port int64) {
	v.Row(extremeEdpTable.entry.String(), index, columns{3: snmptest.Str(name), 4: snmptest.Str("30.9.8.7"), 5: snmptest.Int(slot), 6: snmptest.Int(port), 7: snmptest.Int(12)})
}

// edpSwitch is a switch of Extreme's with some neighbors. Its table with their VLANs always has a row, also where the other
// one has none, so whoever goes on into it is seen. After that come its ports.
func edpSwitch(descr string, neighbors int) *view {
	v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str(descr)).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.1916.2.999")).Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
	for n := range neighbors {
		edpNeighbor(v, fmt.Sprintf("%d.0.0.2.0.94.0.9.%d", 1001+n, n%256), fmt.Sprintf("closet-%d", n), 1, int64(n+1))
	}
	v.Row(extremeEdpNeighborTable.entry.String(), "1001.0.0.2.0.94.0.9.0.3.108.97.98", columns{2: snmptest.Int(30), 3: snmptest.IP("192.0.2.1")})
	v.Row("1.3.6.1.4.1.1916.1.13.4.1", "1001", columns{1: snmptest.Int(1)})
	return v
}

// edpBench polls a switch for nothing but its system and EDP.
func edpBench(t *testing.T, descr string, neighbors int) (*bench, Device, *snmptest.Agent, *view) {
	t.Helper()
	b := newBench(t, 0)
	b.sharing = true
	v := edpSwitch(descr, neighbors)
	a := testAgent(t, map[string]*view{"": v})
	b.agents["switch"] = a
	d := testDevice()
	d.ID, d.Profile = "switch", ProfileExtremeEXOS
	for _, m := range (extremeEXOS{}).methods() {
		if m != envelopev1.Method_METHOD_SNMP_SYSTEM && m != edp {
			d.Off = append(d.Off, m)
		}
	}
	return b, d, a, v
}

// edpTimes are when the switch was asked for anything of EDP, whether or not it answered.
func edpTimes(a *snmptest.Agent) (at []time.Time) {
	for _, req := range a.Requests() {
		if slices.ContainsFunc(req.OIDs, func(o oid.OID) bool { return o.HasPrefix(allEDP) }) {
			at = append(at, req.At)
		}
	}
	return at
}

func edpAsked(a *snmptest.Agent) int { return len(edpTimes(a)) }

func edpHealth(b *bench) string {
	for _, m := range b.health("switch").Methods {
		if m.Method == edp && len(m.Errors) > 0 {
			return m.Errors[0].GetMessage()
		}
	}
	return ""
}

func TestEDP(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		serve func(*view)
		want  string
	}{
		"two on a stack": {func(v *view) {
			edpNeighbor(v, "1001.0.0.2.0.94.0.9.0", "closet-2", 2, 39)
			edpNeighbor(v, "2001.0.0.2.0.94.0.9.1", "closet-3", 1, 7)
		}, `snmp_edp: complete
  neighbors:
    local_if_index=1001 device_id=0x000002005e000900 name="closet-2" version="30.9.8.7" slot=2 port=39
    local_if_index=2001 device_id=0x000002005e000901 name="closet-3" version="30.9.8.7" slot=1 port=7
`},
		"an index that makes no sense": {func(v *view) { edpNeighbor(v, "1001.6.2.0.94", "closet-2", 2, 39) }, `snmp_edp: complete
  ! code=UNSUPPORTED message="the device doesn't have this table" subject="extremeEdpTable"
  ! code=BAD_ANSWER message="left out 1 values that make no sense" subject="extremeEdpTable"
`},
		"nobody": {func(*view) {}, `snmp_edp: complete
  ! code=UNSUPPORTED message="the device doesn't have this table" subject="extremeEdpTable"
`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := edpSwitch(mends, 0)
				test.serve(v)
				d := testDevice()
				d.Profile = ProfileExtremeEXOS
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, d, a)
				s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, extremeEXOS{}, place{})
				chunk, _ := s.read(t.Context(), edp, extremeEXOS{}, place{})
				if got := text(chunk); got != test.want {
					t.Errorf("got\n%s\nwant\n%s", got, test.want)
				}
			})
		})
	}
}

// Reading on past the end of extremeEdpTable gets into the table that ends the EDP process of a switch, or restarts it. Without
// a single row, the first question does that. So versions with that bug aren't asked for anything of EDP, neither by the poller
// nor by the test that people start. The others can be, and even there it only happens if there are no rows.
func TestEDPStopsAtItsTable(t *testing.T) {
	t.Parallel()
	at := func(version string) string {
		return "ExtremeXOS (X000-24t) version " + version + " by release-manager"
	}
	for descr, breaks := range map[string]bool{
		"ExtremeXOS, and nobody knows which": true,
		at("16.2.5.99 16.2.5.99-patch1-22"):  true,
		at("22.5.1.99 22.5.1.99"):            true,
		at("31.6.1.99 31.6.1.99"):            true,
		at("32.5.1.99 32.5.1.99"):            true,
		at("32.7.2.99 32.7.2.99"):            true, // the last one before both bugs are mended
		at("33.2.1.99 33.2.1.99"):            true,
		at("33.3.1.99 33.3.1.99"):            true, // the same
		at("32.7.3.99 32.7.3.99"):            false,
		at("32.7.5.99 32.7.5.99"):            false,
		at("33.4.1.99 33.4.1.99"):            false,
		"Extreme Networks Switch Engine (0000-24T) version 33.4.2.99 33.4.2.99 by": false,
		"":               true, // it says nothing at all
		at("thirty-two"): true, // or nothing that can be read
		"Extreme Networks Switch Engine (0000-24T) version 34.1.1.99 34.1.1.99 by": false, // newer than all of the notes
	} {
		for _, neighbors := range []int{0, 1, 60} {
			for _, most := range []int{0, 1, 2, 10, 50, 100} {
				t.Run(fmt.Sprintf("%s, %d neighbors, %d rows at once", descr, neighbors, most), func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) {
						b, d, a, _ := edpBench(t, descr, neighbors)
						d.MaxRepetitions = most
						crossed := ""
						a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
							for _, one := range r.Vars {
								if one.OID.HasPrefix(extremeEdpNeighborTable.entry) && crossed == "" {
									crossed = fmt.Sprintf("%v of %v, %d rows, gets %v", req.PDU, req.OIDs, req.MaxRepetitions, one.OID)
								}
							}
						})
						b.apply(1, d)
						time.Sleep(3 * time.Hour)
						report, err := b.Test(t.Context(), "switch")
						if err != nil {
							t.Fatal(err)
						}
						a.SetFaults()
						if crossed != "" && (breaks || neighbors > 0) {
							t.Errorf("the switch looks into the table with the VLANs: %s", crossed)
						}
						n, told := edpAsked(a), edpHealth(b)
						check := report.Checks[slices.IndexFunc(report.Checks, func(c Check) bool { return c.Method == edp })]
						if breaks != (n == 0) || breaks != (check.State == CheckSkipped) {
							t.Errorf("it was asked for EDP %d times, and the test of it says %+v", n, check)
						}
						if breaks && (!strings.HasPrefix(told, rules.NotAsked) || !strings.Contains(told, " or newer to see neighbors that only speak EDP")) {
							t.Errorf("people are told %q", told)
						}
						seen := 0
						for _, r := range b.taken() {
							seen = max(seen, len(r.Snapshot.GetSnmpEdp().GetNeighbors()))
						}
						if want := map[bool]int{false: neighbors}[breaks]; seen != want {
							t.Errorf("it hears %d neighbors, want %d", seen, want)
						}
					})
				})
			}
		}
	}
}

// Somebody can have it asked all the same, or never.
func TestEDPAnywayOrNever(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		descr   string
		careful Careful
		asked   bool
	}{
		{"ExtremeXOS (Stack) version 16.2.5.99 16.2.5.99-patch1-22 by", CarefulAnyway, true},
		{"ExtremeXOS (Stack) version 16.2.5.99 16.2.5.99-patch1-22 by", CarefulNever, false},
		{mends, CarefulNever, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			b, d, a, _ := edpBench(t, test.descr, 2)
			d.Careful = test.careful
			b.apply(1, d)
			time.Sleep(3 * time.Hour)
			if n, told := edpAsked(a), edpHealth(b); (n > 0) != test.asked || test.careful == CarefulNever && !strings.Contains(told, "somebody has turned it off") {
				t.Errorf("%+v: it was asked %d times, and people are told %q", test, n, told)
			}
		})
	}
}

// Neighbors come and go between two questions. The switch isn't asked for one that it hasn't just listed, and the reader finds
// out with a single question for each column that's left.
func TestEDPNeighborsThatLeave(t *testing.T) {
	t.Parallel()
	const neighbors, columns, each = 3, 4, 3 + 1 // a row at a time, and what comes after the last one
	for leaveAfter := range columns*each + 1 {   // which question of the first round, and with 0, they stay
		synctest.Test(t, func(t *testing.T) {
			b, d, a, v := edpBench(t, mends, neighbors)
			n, listed := 0, map[string]bool{}
			a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
				if !req.OIDs[0].HasPrefix(allEDP) {
					return
				}
				if o := req.OIDs[0]; len(o) > len(extremeEdpTable.entry)+1 && !listed[o.String()] {
					t.Errorf("it's asked for what comes after %v, which it hasn't listed", o)
				}
				for _, one := range r.Vars {
					listed[one.OID.String()] = true
				}
				if n++; n == leaveAfter { // this answer still has them, and the next one doesn't
					v.Delete(extremeEdpTable.entry.String())
				}
			})
			b.apply(1, d)
			// The rounds begin every 15 minutes, so this is in the middle between the fourth and the fifth.
			time.Sleep(52 * time.Minute)
			a.SetFaults()
			want := 4 * columns * each
			if leaveAfter > 0 {
				column := (leaveAfter + each - 1) / each
				want = leaveAfter + columns - column
				if leaveAfter%each != 0 {
					want++ // it asks for more of this column
				}
				want++ // the second round, and after that, it's an hour until the next
			}
			if n != want {
				t.Errorf("they leave after question %d, and it was asked %d times, want %d", leaveAfter, n, want)
			}
		})
	}
}

// If a switch goes quiet over EDP, that can be its EDP process. So there's one question, and no other for an hour, whatever
// anybody does. After the second time, there's none at all until somebody wants it all the same.
func TestEDPThatGoesQuiet(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, a, _ := edpBench(t, mends, 2)
		file := filepath.Join(t.TempDir(), "state")
		b.holds = openHolds(file)
		a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) { r.Silent = req.OIDs[0].HasPrefix(allEDP) })
		b.apply(1, d)
		time.Sleep(10 * time.Minute)
		if at := edpTimes(a); len(at) != 1 || !strings.Contains(edpHealth(b), "went quiet") {
			t.Fatalf("it was asked %d times in the first round, and people are told %q", len(at), edpHealth(b))
		}
		if _, _, err := b.PollNow("switch"); err != nil {
			t.Fatal(err)
		}
		if report, err := b.Test(t.Context(), "switch"); err != nil || !strings.Contains(fmt.Sprint(report.Checks), "at least an hour") {
			t.Errorf("the test says %+v, %v", report.Checks, err)
		}
		time.Sleep(10 * time.Minute)
		if at := edpTimes(a); len(at) != 1 {
			t.Errorf("a press has it asked again after %v", at[1].Sub(at[0]))
		}
		time.Sleep(48 * time.Hour)
		if _, _, err := b.PollNow("switch"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		if at := edpTimes(a); len(at) != 2 || at[1].Sub(at[0]) < time.Hour || !strings.Contains(edpHealth(b), "went quiet the last two times") {
			t.Fatalf("it was asked at %v, and people are told %q", at, edpHealth(b))
		}

		// The eye remembers that when it starts again, and somebody can change it.
		b.Stop()
		again := newBench(t, 0)
		again.sharing, again.agents, again.holds = true, b.agents, openHolds(file)
		again.apply(1, d)
		time.Sleep(48 * time.Hour)
		if at := edpTimes(a); len(at) != 2 || !strings.Contains(edpHealth(again), "went quiet the last two times") {
			t.Errorf("after a restart of the eye, it was asked %d more times, and people are told %q", len(at)-2, edpHealth(again))
		}
		a.SetFaults()
		d.Careful = CarefulAnyway
		again.apply(2, d)
		time.Sleep(3 * time.Hour)
		n := edpAsked(a)
		if n <= 2 || edpHealth(again) != "" {
			t.Errorf("somebody wants it, and it was asked %d times, with %q", n, edpHealth(again))
		}
		d.Careful = CarefulAuto
		again.apply(3, d)
		time.Sleep(3 * time.Hour)
		if edpAsked(a) == n {
			t.Error("it has answered, and isn't asked any more")
		}
	})
}

// A question for EDP can have a switch restart, so that it's silent for half a minute. While its login is being changed, it gets
// the same pause for that as otherwise, and is asked no more after the second time. The rest of it is read all the same.
func TestEDPThatGoesQuietDuringAChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		read := func(change bool) (asked, tables int) {
			b, d, a, _ := edpBench(t, mends, 2)
			d = overV3(d)
			d.Off = slices.DeleteFunc(d.Off, func(m envelopev1.Method) bool { return m == fdb || m == envelopev1.Method_METHOD_SNMP_INTERFACES })
			if change {
				u, _ := changedUser(false)
				b.ledger = openLedger(filepath.Join(t.TempDir(), "logins.json"))
				d.Change = &Change{ID: "c1", New: Credentials{User: &u}}
			}
			var mu sync.Mutex
			var back time.Time
			a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
				mu.Lock()
				defer mu.Unlock()
				if len(req.OIDs) > 0 && req.OIDs[0].HasPrefix(allEDP) {
					back = time.Now().Add(30 * time.Second)
				}
				r.Silent = time.Now().Before(back)
			})
			b.apply(1, d)
			time.Sleep(12 * time.Hour)
			b.Stop()
			for _, r := range b.taken() {
				if r.Snapshot.Header.Method == fdb {
					tables++
				}
			}
			return edpAsked(a), tables
		}
		asked, tables := read(false)
		if asked != 2 || tables < 10 {
			t.Fatalf("without a change, it's asked %d times, and its forwarding table is read %d times", asked, tables)
		}
		if n, m := read(true); n != asked || m < tables*3/4 {
			t.Errorf("during a change, it's asked %d times, want %d, and its forwarding table is read %d times instead of %d", n, asked, m, tables)
		}
	})
}

// A switch that's gone hasn't gone quiet over EDP. Once it's back, it's asked again.
func TestEDPOfASwitchThatIsGone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, a, _ := edpBench(t, mends, 2)
		b.apply(1, d)
		time.Sleep(time.Hour)
		a.SetFaults(func(_ snmptest.Request, r *snmptest.Reply) { r.Silent = true })
		time.Sleep(12 * time.Hour)
		n := edpAsked(a)
		a.SetFaults()
		time.Sleep(3 * time.Hour)
		if edpAsked(a) == n || edpHealth(b) != "" {
			t.Errorf("it's back, was asked %d times, and people are told %q", edpAsked(a)-n, edpHealth(b))
		}
	})
}

// Somebody goes back to an older version, or puts an older switch in its place, right after its version was read. It's only
// read again an hour later. But no question for EDP goes to it: its uptime says that it's another one, whether that's shorter
// or longer. Once its version is known, people are told, and one that's fine is asked again.
func TestEDPOfAnotherSwitchAtTheSameAddress(t *testing.T) {
	t.Parallel()
	const old = "ExtremeXOS (X000-24t) version 16.2.5.99 16.2.5.99-patch1-21 by release-manager"
	for name, up := range map[string]time.Duration{"it went back to an older version": 0, "an older switch that has been up for a year": 365 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, d, a, v := edpBench(t, mends, 2)
				began := booted(time.Now().Add(-40 * 24 * time.Hour))
				a.SetFaults(running(began))
				b.apply(1, d)
				time.Sleep(3*time.Hour + 5*time.Minute)
				before := edpAsked(a)
				if before == 0 {
					t.Fatal("it's never asked")
				}
				v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str(old))
				began.set(time.Now().Add(-up))
				time.Sleep(26 * time.Hour)
				if n := edpAsked(a) - before; n > 0 || !strings.Contains(edpHealth(b), "can crash when it's asked for this") {
					t.Errorf("the older one was asked for EDP %d times, and people are told %q", n, edpHealth(b))
				}
				v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str(mends))
				began.set(time.Now())
				time.Sleep(3 * time.Hour)
				if edpAsked(a) == before || edpHealth(b) != "" {
					t.Errorf("after the update, it was asked %d times, and people are told %q", edpAsked(a)-before, edpHealth(b))
				}
			})
		})
	}
}
