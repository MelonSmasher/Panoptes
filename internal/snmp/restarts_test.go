package snmp

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// boot is when a switch started last. The test changes it while the agent goes by it.
type boot struct{ atomic.Pointer[time.Time] }

func booted(at time.Time) *boot {
	b := &boot{}
	b.set(at)
	return b
}

func (b *boot) set(at time.Time) { b.Store(&at) }

// running makes the agent's uptime go by, unlike the one in a recording. While it starts, it says nothing.
func running(started *boot) snmptest.Fault {
	return func(_ snmptest.Request, r *snmptest.Reply) {
		up := time.Since(*started.Load())
		r.Silent = r.Silent || up < 0
		for i, v := range r.Vars {
			if slices.Equal(v.OID, sysUpTime) {
				r.Vars[i].Value = snmptest.Ticks(uint32(up / (10 * time.Millisecond))) //nolint:gosec // it starts over, like the real one
			}
		}
	}
}

// goesBy checks that every forwarding table was read after all of the interfaces had been, since the
// switch last started. It returns how many there are.
func goesBy(t *testing.T, results []Result, starts []time.Time) int {
	t.Helper()
	tables, known := 0, time.Time{}
	for _, r := range results {
		h := r.Snapshot.Header
		at := h.StartedAt.AsTime()
		switch {
		case h.Method == interfaces && h.Complete:
			known = at
		case h.Method == fdb && h.Complete:
			tables++
			last := time.Time{}
			for _, s := range starts {
				if !s.After(at) {
					last = s
				}
			}
			if known.IsZero() || known.Before(last) {
				t.Errorf("the forwarding table of %v goes by interfaces of %v, and the switch started at %v", at.Format(time.TimeOnly), known.Format(time.TimeOnly), last.Format(time.TimeOnly))
			}
		}
	}
	return tables
}

// However often a switch starts, and however long it has been up again by the time that anybody looks,
// its forwarding table never goes by interfaces from before.
func TestRestartsAreNoticed(t *testing.T) {
	t.Parallel()
	const up = -time.Hour
	for name, tt := range map[string]struct {
		starts []time.Duration // since the first reading
		want   []string        // the runs, without those in the first second
	}{
		"none": {[]time.Duration{up}, []string{"5m0s fdb", "10m0s fdb", "15m0s interfaces", "15m0s fdb"}},
		"one":  {[]time.Duration{up, 7 * time.Minute}, []string{"5m0s fdb", "10m0s interfaces", "10m0s fdb", "15m0s fdb"}},
		// At 5 minutes it's been up for 20 seconds, and at 10 minutes for 250.
		"two, with an uptime that grows": {
			[]time.Duration{up, 5*time.Minute - 20*time.Second, 10*time.Minute - 250*time.Second},
			[]string{"5m0s interfaces", "5m0s fdb", "10m0s interfaces", "10m0s fdb", "15m0s fdb"},
		},
		// It had only been up for a minute when it was first read.
		"one, with an uptime that grows": {
			[]time.Duration{-time.Minute, time.Minute},
			[]string{"5m0s interfaces", "5m0s fdb", "10m0s fdb", "15m0s fdb"},
		},
		"right after the interfaces": {
			[]time.Duration{up, 15*time.Minute + time.Second},
			[]string{"5m0s fdb", "10m0s fdb", "15m0s interfaces", "15m0s fdb"},
		},
	} {
		for device, profile := range map[string]Profile{"cisco-switch": ProfileCiscoIOS, "access-switch": ProfileStandard} {
			t.Run(name+", "+device, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b := newBench(t, 0)
					d := b.add("switch", device)
					d.Profile = profile
					d.Off = []envelopev1.Method{lldp, cdp, neighbors, addrs}
					started := booted(b.started.Add(tt.starts[0]))
					var starts []time.Time
					for _, s := range tt.starts {
						starts = append(starts, b.started.Add(s))
					}
					b.agents["switch"].SetFaults(running(started))
					b.apply(1, d)
					time.Sleep(time.Second)
					results := b.taken()
					for _, s := range starts[1:] {
						time.Sleep(time.Until(s))
						started.set(s)
					}
					time.Sleep(time.Until(b.started.Add(19 * time.Minute)))
					later := b.taken()
					goesBy(t, append(results, later...), starts)
					if name == "right after the interfaces" {
						return // when that's noticed depends on the next reading
					}
					later = slices.DeleteFunc(later, func(r Result) bool { return r.Snapshot.Header.Method == systemInfo })
					same(t, slices.Compact(b.runs(later, "switch")), tt.want...)
				})
			})
		}
	}
}

// The switch starts anew between its interfaces and its first forwarding table.
func TestRestartBeforeTheFirstForwardingTable(t *testing.T) {
	t.Parallel()
	for device, profile := range map[string]Profile{"cisco-switch": ProfileCiscoIOS, "access-switch": ProfileStandard} {
		t.Run(device, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := b.add("switch", device)
				d.Profile = profile
				d.Off = []envelopev1.Method{cdp, neighbors, addrs}
				first := b.started.Add(-time.Minute)
				started, restarted := booted(first), atomic.Bool{}
				clock := running(started)
				b.agents["switch"].SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
					// LLDP is read in between.
					if req.OIDs[0].HasPrefix(lldpRemTable.entry) && restarted.CompareAndSwap(false, true) {
						started.set(time.Now().Add(time.Second))
					}
					clock(req, r)
				})
				b.apply(1, d)
				time.Sleep(4 * time.Minute)
				results := b.taken()
				if n := goesBy(t, results, []time.Time{first, *started.Load()}); n == 0 || !restarted.Load() {
					t.Errorf("there are %d forwarding tables, and it has restarted: %v", n, restarted.Load())
				}
				runs := map[envelopev1.Method]int{}
				for _, r := range results {
					runs[r.Snapshot.Header.Method]++
				}
				// What it hears from its neighbors goes by the same numbers.
				if runs[interfaces] != 2 || runs[lldp] != 2 {
					t.Errorf("there were %v", runs)
				}
			})
		})
	}
}

// A switch whose uptime is none doesn't keep the eye busy, and one that's in trouble gets some time.
func TestUptimesThatAreNone(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		uptime func(at time.Duration) uint32
		most   int // readings of the interfaces in an hour, of which 4 are on schedule
	}{
		"always the same": {func(time.Duration) uint32 { return 0 }, 6},
		"starts over":     {func(at time.Duration) uint32 { return uint32((at - 32*time.Minute) / (10 * time.Millisecond)) }, 5}, //nolint:gosec // that's how
		"seconds":         {func(at time.Duration) uint32 { return uint32(at / time.Second) }, 16},                               //nolint:gosec // it's small
		"anything":        {func(at time.Duration) uint32 { return uint32(at) % 97 }, 16},                                        //nolint:gosec // it's anything
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := b.add("switch", "access-switch")
				d.Profile = ProfileStandard
				calls := time.Duration(0)
				b.agents["switch"].SetFaults(snmptest.Slow(time.Millisecond), func(_ snmptest.Request, r *snmptest.Reply) {
					for i, v := range r.Vars {
						if slices.Equal(v.OID, sysUpTime) {
							calls++ // or else it would be the same at the same time
							r.Vars[i].Value = snmptest.Ticks(tt.uptime(time.Since(b.started) + calls))
						}
					}
				})
				b.apply(1, d)
				time.Sleep(time.Hour - time.Second)
				runs := map[envelopev1.Method]int{}
				for _, r := range b.taken() {
					runs[r.Snapshot.Header.Method]++
				}
				if runs[interfaces] > tt.most || runs[fdb] < 3 {
					t.Errorf("there were %v, want at most %d of the interfaces", runs, tt.most)
				}
			})
		})
	}
}

// A switch can start at any time, often, and take any time for it.
func TestPropertyRestarts(t *testing.T) {
	t.Parallel()
	tables := 0
	for seed := range seeds(t, 40) {
		synctest.Test(t, func(t *testing.T) {
			r := randomFor(seed)
			b := newBench(t, 0)
			device, profile := "cisco-switch", ProfileCiscoIOS
			if r.IntN(2) == 0 {
				device, profile = "access-switch", ProfileStandard
			}
			d := b.add("switch", device)
			d.Profile = profile
			starts := []time.Time{b.started.Add(-time.Duration(r.IntN(600)) * time.Second)}
			started := booted(starts[0])
			b.agents["switch"].SetFaults(append(restless(r), running(started))...)
			b.apply(1, d)
			for range r.IntN(8) {
				time.Sleep(time.Duration(r.Int64N(int64([]time.Duration{time.Second, 20 * time.Second, 10 * time.Minute, time.Hour}[r.IntN(4)]))))
				// An agent alone starts within a second, and a switch takes minutes.
				next := time.Now().Add(time.Duration(r.Int64N(int64([]time.Duration{time.Second, 10 * time.Second, 5 * time.Minute}[r.IntN(3)]))))
				started.set(next)
				starts = append(starts, next)
			}
			time.Sleep(time.Hour)
			n := goesBy(t, b.taken(), starts)
			if n == 0 {
				t.Error("there's no forwarding table at all")
			}
			if tables += n; t.Failed() {
				t.Errorf("that was seed %d, with starts at %v", seed, starts)
			}
		})
	}
	if tables == 0 {
		t.Error("there are no forwarding tables")
	}
}

// restless makes an agent slow, or lose an answer now and then.
func restless(r *rand.Rand) []snmptest.Fault {
	var all []snmptest.Fault
	if r.IntN(2) == 0 {
		all = append(all, snmptest.Slow(time.Duration(r.IntN(1500))*time.Millisecond))
	}
	if r.IntN(3) == 0 {
		all = append(all, snmptest.Lossy(5+r.IntN(20)))
	}
	return all
}

// A run that turns out to be a large one gets what's left of its time, and not all of it again.
func TestLargeRunGetsWhatIsLeft(t *testing.T) {
	t.Parallel()
	for name, wait := range map[string]time.Duration{"at once": 0, "after waiting": 40 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := budgetBench(t, "")
				b.opts.budget = func() *budget { return &budget{maxCells: 8000, maxPayload: 1 << 20, maxMembers: maxMembers} }
				d := b.add("switch", "access-switch")
				d.Profile, d.Off = ProfileStandard, []envelopev1.Method{interfacesMethod, lldp, neighbors, addrs}
				// It takes 13 minutes to have an eighth of 8,000 values.
				b.agents["switch"].SetFaults(endlessFDB(), snmptest.AtMost(1), snmptest.Slow(780*time.Millisecond))
				b.large <- struct{}{}
				b.apply(1, d)
				time.Sleep(14*time.Minute + wait)
				<-b.large
				time.Sleep(20 * time.Minute)
				var h *envelopev1.SnapshotHeader
				for _, r := range b.taken() {
					if r.Snapshot.Header.Method == fdbMethod {
						h = r.Snapshot.Header
						break
					}
				}
				if h == nil {
					t.Fatal("it's still being read")
				}
				if h.Complete || len(h.Errors) == 0 || !strings.Contains(h.Errors[0].Message, "time limit") {
					t.Errorf("complete is %v, with %v", h.Complete, h.Errors)
				}
				polled := b.devices["switch"]
				polled.mu.Lock()
				defer polled.mu.Unlock()
				if j := polled.jobs[fdbMethod]; j.took < maxRun-time.Second || j.took > maxRun+3*time.Second {
					t.Errorf("without the wait, it took %v, want %v", j.took, maxRun)
				}
			})
		})
	}
}

// A run that's stopped while it waits for its turn doesn't take it after all, whatever it was reading.
func TestStoppedWhileWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := snmptest.New(t, snmptest.Options{Community: testCommunity, Contexts: dense(ProfileStandard, 20), MaxMessage: 60_000})
		s := open(t, testDevice(), a)
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		s.budget = &budget{maxCells: maxCells, maxPayload: maxPayload, maxMembers: 20_000}
		asked := 0
		s.budget.grow = func(ctx context.Context) error {
			asked++
			cancel(context.Canceled) // while it waits
			s.budget.large = false
			return context.Cause(ctx)
		}
		chunk, r := s.read(ctx, interfacesMethod, standard{}, place{})
		if asked != 1 || !errors.Is(r.stopped, context.Canceled) || chunk.Header.Complete {
			t.Errorf("it asked for its turn %d times, and ended with %v", asked, r.stopped)
		}
	})
}
