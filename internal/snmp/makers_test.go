package snmp

import (
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// Some devices have their version in a place that only their maker knows. Nobody is asked there who isn't known to be from that one,
// and what's there goes with what the device is made of.
func TestVersionsInPlacesOfTheirOwn(t *testing.T) {
	t.Parallel()
	const synology, qnap, sophos = "1.3.6.1.4.1.6574.1.5", "1.3.6.1.4.1.55062", "1.3.6.1.4.1.2604.5.1.1"
	linux := func() *snmptest.View {
		return snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Linux files 9.8.7")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.8072.3.2.10")).Set("1.3.6.1.2.1.1.5.0", snmptest.Str("files"))
	}
	chassis := func(v *snmptest.View, index string) *snmptest.View {
		return v.Row(entPhysicalTree.entry.String(), index, snmptest.Columns{4: snmptest.Int(0), 5: snmptest.Int(3), 10: snmptest.Str("9.8.7"), 11: snmptest.Str("EXAMPLE" + index), 13: snmptest.Str("TS-999A-RP")})
	}
	dsm := func(v *snmptest.View) *snmptest.View {
		return v.Set(synology+".1.0", snmptest.Str("DS999+")).Set(synology+".3.0", snmptest.Str("DSM 9.8-98765"))
	}
	qts := func(v *snmptest.View, tree, version string) *snmptest.View {
		return v.Set(qnap+"."+tree+".12.3.0", snmptest.Str("TS-999A")).Set(qnap+"."+tree+".12.6.0", snmptest.Str(version))
	}
	for name, tt := range map[string]struct {
		maker string
		view  *snmptest.View
		want  []string // the model and the software of each unit
		asked bool
	}{
		"Synology":                         {"Synology", dsm(linux()), []string{"DS999+ / DSM 9.8-98765"}, true},
		"Synology, but nobody has said so": {"", dsm(linux()), nil, false},
		"a maker without places":           {"Example", dsm(linux()), nil, false},
		"it has nothing there":             {"Synology", linux(), nil, true},
		"QTS":                              {"QNAP", qts(linux(), "1", "9.8.7.6543"), []string{"TS-999A / QTS 9.8.7.6543"}, true},
		"QuTS hero":                        {"QNAP", qts(linux(), "2", "h9.8.7.6543"), []string{"TS-999A / QuTS hero h9.8.7.6543"}, true},
		"it says its system already":       {"QNAP", qts(linux(), "1", "QTS 9.8.7.6543"), []string{"TS-999A / QTS 9.8.7.6543"}, true},
		"with a chassis":                   {"QNAP", chassis(qts(linux(), "1", "9.8.7.6543"), "1"), []string{"TS-999A-RP / QTS 9.8.7.6543"}, true},
		"with two":                         {"QNAP", chassis(chassis(qts(linux(), "1", "9.8.7.6543"), "1"), "2"), []string{"TS-999A-RP / 9.8.7", "TS-999A-RP / 9.8.7"}, true},
		"Sophos":                           {"Sophos", linux().Set(sophos+".2.0", snmptest.Str("XG999_RL01")).Set(sophos+".3.0", snmptest.Str("98.7.6 MR-6-Build543")), []string{" / SFOS 98.7.6 MR-6-Build543"}, true},
		"a number instead of a text":       {"Synology", linux().Set(synology+".3.0", snmptest.Int(9)), nil, true},
		"nothing but spaces":               {"Synology", linux().Set(synology+".3.0", snmptest.Str("  ")), nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, map[string]*snmptest.View{"": tt.view})
				d := testDevice()
				d.KnownMaker = tt.maker
				s := open(t, d, a)
				defer s.close()
				s.limits.tried = true
				chunk, _ := s.read(t.Context(), systemInfo, standard{}, place{})
				var got []string
				for _, u := range chunk.GetSnmpSystem().GetUnits() {
					got = append(got, u.GetModel()+" / "+u.GetSoftwareVersion())
				}
				if len(got) != len(tt.want) {
					t.Fatalf("it's made of %q, want %q", got, tt.want)
				}
				for i := range got {
					if got[i] != tt.want[i] {
						t.Errorf("it's made of %q, want %q", got, tt.want)
					}
				}
				asked, others := false, 0
				for _, req := range a.Requests() {
					for _, o := range req.OIDs {
						for _, maker := range makers.All() {
							for _, p := range makers.Of(maker) {
								if o.String() != p.Version && (p.Model == "" || o.String() != p.Model) {
									continue
								}
								if asked = true; maker != tt.maker {
									others++
								}
							}
						}
					}
				}
				if asked != tt.asked || others > 0 {
					t.Errorf("it was asked in such a place: %t, want %t; %d times in another maker's", asked, tt.asked, others)
				}
				// Not again on the same day.
				n := len(a.Requests())
				s.read(t.Context(), systemInfo, standard{}, place{})
				for _, req := range a.Requests()[n:] {
					if tt.asked && len(tt.want) > 0 && askedThere(req.OIDs, makers.Of(tt.maker)) {
						t.Errorf("it's asked again: %v", req.OIDs)
					}
				}
			})
		})
	}
}

// If it turns out that somebody else made it, nothing goes to that place any more from the next config on.
func TestAnotherMakerThanThought(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "cisco-switch")
		asked := func() (n int) {
			for _, req := range b.agents["switch"].Requests() {
				if askedThere(req.OIDs, makers.Of("Synology")) {
					n++
				}
			}
			return n
		}
		d.KnownMaker = "Synology"
		b.apply(1, d)
		time.Sleep(3 * time.Hour)
		before := asked()
		if before == 0 {
			t.Fatal("it's never asked")
		}
		d.KnownMaker = ""
		b.apply(2, d)
		time.Sleep(50 * time.Hour)
		if n := asked() - before; n != 0 {
			t.Errorf("it's asked %d more times", n)
		}
		units := 0
		for _, r := range b.taken() {
			for _, u := range r.Snapshot.GetSnmpSystem().GetUnits() {
				if units++; strings.Contains(u.GetSoftwareVersion(), "DSM") {
					t.Errorf("it's made of %v", u)
				}
			}
		}
		if units == 0 {
			t.Error("without an answer there, nobody knows what it's made of")
		}
	})
}

// A storage box that's read by itself is read every five minutes, and asked there once a day and after it has started anew.
func TestSingleSaysItsVersion(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		maker string
		says  bool
	}{"Synology": {"Synology", true}, "it has nothing there": {"Synology", false}, "nobody has said so": {"", true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := filepath.Join(t.TempDir(), "single.json")
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(5000)).Set("1.3.6.1.2.1.25.1.1.0", snmptest.Ticks(9000))
				if tt.says {
					v.Set("1.3.6.1.4.1.6574.1.5.1.0", snmptest.Str("DS999+")).Set("1.3.6.1.4.1.6574.1.5.3.0", snmptest.Str("DSM 9.8-98765"))
				}
				a := testSingleAgentV3(t, v, []byte{0x80, 0x00, 0x13, 0x70, 0x55, 0x66, 0x77, 0x88})
				var mu sync.Mutex
				var said []string
				readings, incomplete := 0, 0
				p, err := NewSinglePoller(SingleOptions{Guard: noGuard, StateFile: state, noStagger: true, dial: dialAgent(a), Report: func(r Result) {
					mu.Lock()
					defer mu.Unlock()
					if readings++; !r.Snapshot.GetHeader().GetComplete() {
						incomplete++
					}
					one := ""
					for _, g := range r.Snapshot.GetSingle().GetGroups() {
						if strings.HasPrefix(g.GetMibObject(), "own") {
							one += g.GetMibObject() + "=" + g.GetCells()[0].GetText() + " "
						}
					}
					if one != "" {
						said = append(said, one)
					}
				}})
				if err != nil {
					t.Fatal(err)
				}
				defer p.Stop()
				d := testSingleDeviceV3("box", "gen-box", enrollv1.SingleDevice_KIND_STORAGE, nil)
				d.Interval, d.KnownMaker = singleIntervalStorage, tt.maker
				if err := p.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
					t.Fatal(err)
				}
				check := func(what string, days int) {
					t.Helper()
					asked := 0
					for _, req := range a.Requests() {
						if askedThere(req.OIDs, makers.Of("Synology")) {
							asked++
						}
					}
					mu.Lock()
					defer mu.Unlock()
					wantAsked, wantSaid := days, days
					if tt.maker == "" {
						wantAsked, wantSaid = 0, 0
					} else if !tt.says {
						wantSaid = 0
					}
					if asked != wantAsked || len(said) != wantSaid || incomplete > 0 {
						t.Errorf("%s: it was asked %d times and has answered %d times, want %d and %d; %d of %d readings aren't complete", what, asked, len(said), wantAsked, wantSaid, incomplete, readings)
					}
					for _, s := range said {
						if s != "ownVersion=DSM 9.8-98765 ownModel=DS999+ " {
							t.Errorf("%s: it says %q", what, s)
						}
					}
				}
				time.Sleep(time.Hour)
				check("at first", 1)
				time.Sleep(48 * time.Hour)
				check("two days later", 3)
				time.Sleep(2 * time.Hour)
				v.Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
				time.Sleep(time.Hour)
				check("after a restart", 4)
			})
		})
	}
}

// A box that says nothing there is asked once a day, and one that goes down over the question once more. Nothing else depends on that.
func TestSingleIsLeftAlone(t *testing.T) {
	t.Parallel()
	const upTime = "1.3.6.1.2.1.1.3.0"
	for name, tt := range map[string]struct {
		maker string
		want  int // questions in three days
		fault func() snmptest.Fault
	}{
		"it's silent at both places": {"QNAP", 3, func() snmptest.Fault { return snmptest.SilentUnder("1.3.6.1.4.1.55062") }},
		"it goes down over it": {"Synology", 6, func() snmptest.Fault {
			started := time.Now().Add(-1000 * time.Hour)
			return func(req snmptest.Request, r *snmptest.Reply) {
				if askedThere(req.OIDs, makers.Of("Synology")) {
					started = time.Now().Add(2 * time.Minute)
				}
				r.Silent = time.Now().Before(started)
				for i := range r.Vars {
					if r.Vars[i].OID.String() == upTime {
						r.Vars[i].Value = snmptest.Ticks(uint32(max(time.Since(started), 0) / (10 * time.Millisecond))) //nolint:gosec // some days
					}
				}
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := filepath.Join(t.TempDir(), "single.json")
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set(upTime, snmptest.Ticks(5000)).Set("1.3.6.1.2.1.25.1.1.0", snmptest.Ticks(9000))
				a := testSingleAgentV3(t, v, []byte{0x80, 0x00, 0x13, 0x70, 0x55, 0x66, 0x77, 0x88})
				a.SetFaults(tt.fault())
				var readings, incomplete atomic.Int32
				p, err := NewSinglePoller(SingleOptions{Guard: noGuard, StateFile: state, noStagger: true, dial: dialAgent(a), Report: func(r Result) {
					if readings.Add(1); !r.Snapshot.GetHeader().GetComplete() {
						incomplete.Add(1)
					}
				}})
				if err != nil {
					t.Fatal(err)
				}
				defer p.Stop()
				d := testSingleDeviceV3("box", "gen-box", enrollv1.SingleDevice_KIND_STORAGE, nil)
				d.Interval, d.KnownMaker = singleIntervalStorage, tt.maker
				if err := p.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
					t.Fatal(err)
				}
				time.Sleep(71 * time.Hour)
				var asked []time.Time // each question, however often it was sent
				for _, req := range a.Requests() {
					if askedThere(req.OIDs, makers.Of(tt.maker)) && (len(asked) == 0 || req.At.Sub(asked[len(asked)-1]) > time.Minute) {
						asked = append(asked, req.At)
					}
				}
				for i := range asked {
					if i > 0 && asked[i].Sub(asked[i-1]) < time.Hour-time.Minute || i > 1 && asked[i].Sub(asked[i-2]) < 24*time.Hour {
						t.Errorf("it's asked too often: %v", asked)
						break
					}
				}
				if len(asked) != tt.want {
					t.Errorf("in three days, it's asked %d times, want %d: %v", len(asked), tt.want, asked)
				}
				if readings.Load() < 500 || incomplete.Load() > 12 {
					t.Errorf("%d of %d readings aren't complete", incomplete.Load(), readings.Load())
				}
			})
		})
	}
}

// If network gear doesn't answer there one day, what it's made of keeps the version that it has said last.
func TestWhatItSaidLastStays(t *testing.T) {
	t.Parallel()
	const synology = "1.3.6.1.4.1.6574.1.5"
	const first, second = "DSM 9.8-98765", "DSM 9.9-99123"
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Linux files 9.8.7")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.8072.3.2.10")).Set(synology+".3.0", snmptest.Str(first))
		v.Row(entPhysicalTree.entry.String(), "1", snmptest.Columns{4: snmptest.Int(0), 5: snmptest.Int(3), 10: snmptest.Str("9.8.7"), 11: snmptest.Str("EXAMPLE1"), 13: snmptest.Str("DS999+")})
		a := testAgent(t, map[string]*snmptest.View{"": v})
		d := testDevice()
		d.KnownMaker = "Synology"
		s := open(t, d, a)
		defer s.close()
		s.limits.tried = true
		for _, step := range []struct {
			what   string
			after  time.Duration
			silent bool
			want   string
			asked  bool
		}{
			{"silent from the beginning", 0, true, "9.8.7", true},
			{"once more", time.Hour, true, "9.8.7", true},
			{"it answers the next day", 24 * time.Hour, false, first, true},
			{"some minutes later", 10 * time.Minute, true, first, false},
			{"silent the day after", 24 * time.Hour, true, first, true},
			{"some minutes after that", 10 * time.Minute, true, first, false},
			{"after an hour", time.Hour, true, first, true},
			{"after another one", time.Hour, true, first, false},
			{"it has a new version", 24 * time.Hour, false, second, true},
		} {
			time.Sleep(step.after)
			a.SetFaults()
			if step.silent {
				// Only over this question: a walk that ends right before the place gets its answers.
				a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) { r.Silent = askedThere(req.OIDs, makers.Of("Synology")) })
			}
			if step.want == second {
				v.Set(synology+".3.0", snmptest.Str(second))
			}
			s.limits.extras = nil // as if it had started anew
			n := len(a.Requests())
			chunk, _ := s.read(t.Context(), systemInfo, standard{}, place{})
			got, asked := "", false
			for _, u := range chunk.GetSnmpSystem().GetUnits() {
				got += u.GetSoftwareVersion()
			}
			for _, req := range a.Requests()[n:] {
				asked = asked || askedThere(req.OIDs, makers.Of("Synology"))
			}
			if got != step.want || asked != step.asked {
				t.Errorf("%s: its version is %q and it was asked %t, want %q and %t", step.what, got, asked, step.want, step.asked)
			}
		}
	})
}

func askedThere(asked []oid.OID, places []makers.Place) bool {
	for _, o := range asked {
		for _, p := range places {
			if o.String() == p.Version {
				return true
			}
		}
	}
	return false
}
