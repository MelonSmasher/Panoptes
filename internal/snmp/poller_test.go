package snmp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A bench is a poller with simulated devices, in a synctest bubble.
type bench struct {
	*Poller
	t       *testing.T
	started time.Time
	agents  map[string]*snmptest.Agent

	mu      sync.Mutex
	results []Result
	guard   error
	open    map[string]int // connections, by device
	most    int            // open at the same time
	sharing bool           // a device can have two connections
}

func newBench(t *testing.T, parallel int) *bench {
	t.Helper()
	b := &bench{t: t, started: time.Now(), agents: map[string]*snmptest.Agent{}, open: map[string]int{}}
	p, err := NewPoller(Options{
		Parallel: parallel,
		Guard: func() error {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.guard
		},
		Report: func(r Result) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.results = append(b.results, r)
		},
		dial: b.dial, Together: true, unwatched: true, // see TestFirstRound for how it is without that
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Poller = p
	t.Cleanup(p.Stop)
	return b
}

// file is where the poller remembers something. Cleanups run the last one first, so without the one in here, the directory would be removed
// while the poller still writes to it.
func (b *bench) file(name string) string {
	b.t.Helper()
	path := filepath.Join(b.t.TempDir(), name)
	b.t.Cleanup(func() { b.Stop() }) // the poller that's there by then, see restart
	return path
}

type countedConn struct {
	net.Conn
	closed func()
}

func (c countedConn) Close() error {
	c.closed()
	return c.Conn.Close()
}

func (b *bench) dial(d Device) (net.Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open[d.ID]++; b.open[d.ID] > 1 && !b.sharing {
		b.t.Errorf("%s has %d connections", d.ID, b.open[d.ID])
	}
	total := 0
	for _, n := range b.open {
		total += n
	}
	b.most = max(b.most, total)
	return countedConn{b.agents[d.ID].Dial(), sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.open[d.ID]--
	})}, nil
}

// add makes a simulated device out of a recorded one.
func (b *bench) add(id, recordedAs string) Device {
	b.agents[id] = testAgent(b.t, recorded(b.t, recordedAs))
	d := testDevice()
	d.ID, d.Profile = id, ProfileAuto
	return d
}

func (b *bench) apply(version uint64, devices ...Device) {
	b.t.Helper()
	if err := b.Apply(Config{Version: version, Devices: devices}); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) taken() []Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.results
	b.results = nil
	return out
}

func (b *bench) setGuard(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.guard = err
}

func short(m envelopev1.Method) string {
	return strings.ToLower(strings.TrimPrefix(m.String(), "METHOD_SNMP_"))
}

// settle lets everything happen that's due now. The simulated agents answer from timers, so
// synctest.Wait returns too early.
func settle() { time.Sleep(time.Millisecond) }

// runs says when each run of a device started, in whole seconds since the bench did.
func (b *bench) runs(results []Result, id string) []string {
	var out []string
	for _, r := range results {
		h := r.Snapshot.Header
		if h.Target.GetDevice().InfrastructureDeviceId == id {
			at := h.StartedAt.AsTime().Sub(b.started).Truncate(time.Second)
			out = append(out, fmt.Sprintf("%v %s", at, short(h.Method)))
		}
	}
	return out
}

func (b *bench) health(id string) DeviceHealth {
	b.t.Helper()
	for _, h := range b.Health() {
		if h.Device == id {
			return h
		}
	}
	b.t.Fatalf("there's no device %q", id)
	return DeviceHealth{}
}

func same(t *testing.T, got []string, want ...string) {
	t.Helper()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestSchedule(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		b.apply(7, b.add("switch", "access-switch"), b.add("router", "router"))
		time.Sleep(59 * time.Minute)
		results := b.taken()
		// This switch has no addresses or neighbors to show, so those aren't read again soon.
		same(t, b.runs(results, "switch"),
			"0s system", "0s interfaces", "0s addresses", "0s lldp", "0s fdb", "0s neighbors", "1m0s system",
			"5m0s fdb", "10m0s fdb", "15m0s interfaces", "15m0s lldp", "15m0s fdb", "20m0s fdb", "25m0s fdb",
			"30m0s interfaces", "30m0s lldp", "30m0s fdb", "35m0s fdb", "40m0s fdb",
			"45m0s interfaces", "45m0s lldp", "45m0s fdb", "50m0s fdb", "55m0s fdb")
		// And the router isn't a switch.
		same(t, b.runs(results, "router"),
			"0s system", "0s interfaces", "0s addresses", "0s lldp", "0s fdb", "0s neighbors", "1m0s system",
			"5m0s neighbors", "10m0s neighbors", "15m0s interfaces", "15m0s neighbors", "20m0s neighbors", "25m0s neighbors",
			"30m0s interfaces", "30m0s neighbors", "35m0s neighbors", "40m0s neighbors",
			"45m0s interfaces", "45m0s neighbors", "50m0s neighbors", "55m0s neighbors")
		for _, r := range results {
			if r.ConfigVersion != 7 || !r.Snapshot.Header.Complete {
				t.Errorf("got %v", r)
			}
		}
		h := b.health("switch")
		if h.Profile != ProfileStandard || h.Failure != nil || h.Running || len(h.Methods) != 6 {
			t.Errorf("health %+v", h)
		}
		for _, m := range h.Methods {
			if want := b.started.Add(time.Hour); m.Method == fdb && (!m.Next.Equal(want) || !m.Complete) {
				t.Errorf("health %+v", m)
			}
		}
	})
}

func TestIntervals(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		aging  int64 // in seconds, if it isn't the recorded one
		every  time.Duration
		faults []snmptest.Fault
		want   []string
	}{
		"configured":   {every: 20 * time.Minute, want: []string{"0s", "20m0s", "40m0s"}},
		"forgets late": {aging: 100000, want: []string{"0s", "15m0s", "30m0s", "45m0s"}},
		"forgets soon": {aging: 10, want: []string{"0s", "5m0s", "10m0s", "15m0s", "20m0s", "25m0s", "30m0s", "35m0s", "40m0s", "45m0s", "50m0s", "55m0s"}},
		"never works": {
			faults: []snmptest.Fault{snmptest.ErrorUnder(dot1qTpFdbTable.entry.String(), snmptest.GenErr)},
			want:   []string{"0s", "10m0s", "30m0s"}, // and then after 40 minutes
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := b.add("switch", "access-switch")
				if test.aging != 0 {
					views := recorded(t, "access-switch")
					views[""].Set(dot1dTpAgingTime.entry.String()+".0", snmptest.Int(test.aging))
					b.agents["switch"] = testAgent(t, views)
				}
				if test.every != 0 {
					d.Intervals = map[envelopev1.Method]time.Duration{fdb: test.every}
				}
				b.agents["switch"].SetFaults(test.faults...)
				b.apply(1, d)
				time.Sleep(59 * time.Minute)
				var got []string
				for _, run := range b.runs(b.taken(), "switch") {
					if at, ok := strings.CutSuffix(run, " fdb"); ok {
						got = append(got, at)
					}
				}
				same(t, got, test.want...)
			})
		})
	}
}

// A slow device isn't kept busy: whatever takes long runs less often.
func TestSlowDevice(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		d.MaxRepetitions = 1
		b.agents["switch"].SetFaults(snmptest.Slow(1900 * time.Millisecond))
		b.apply(1, d)
		time.Sleep(12 * time.Hour)
		type run struct{ started, took time.Duration }
		last := map[envelopev1.Method]run{}
		spared := 0
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if !h.Complete {
				t.Errorf("incomplete: %v", h)
			}
			now := run{h.StartedAt.AsTime().Sub(b.started), h.CompletedAt.AsTime().Sub(h.StartedAt.AsTime())}
			if before, ok := last[h.Method]; ok {
				if now.started-before.started < 10*before.took {
					t.Errorf("%v took %v at %v, and ran again at %v", h.Method, before.took, before.started, now.started)
				}
				if 10*before.took > DefaultInterval(h.Method) {
					spared++
				}
			}
			last[h.Method] = now
		}
		if spared == 0 {
			t.Error("nothing took long enough to matter")
		}
	})
}

func TestBackOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		b.agents["switch"].SetFaults(snmptest.Silence())
		b.apply(1, d)
		time.Sleep(2 * time.Hour)
		results := b.taken()
		// Finding out takes 18 seconds. Then it waits 1, 2, 4, 8, 16 and always 30 minutes.
		same(t, b.runs(results, "switch"), "0s system", "1m18s system", "3m36s system", "7m54s system", "16m12s system",
			"32m30s system", "1h2m48s system", "1h33m6s system")
		h := b.health("switch")
		if h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT || !h.FailingSince.Equal(b.started.Add(18*time.Second)) ||
			h.Profile != ProfileAuto || !h.NextTry.Equal(b.started.Add(2*time.Hour+3*time.Minute+24*time.Second)) {
			t.Errorf("health %+v", h)
		}

		// Someone who insists doesn't have to wait.
		b.agents["switch"].SetFaults()
		if started, already, err := b.PollNow("switch"); started != 1 || already != 0 || err != nil {
			t.Fatalf("a device that has never answered: %d, %d, %v", started, already, err)
		}
		settle()
		same(t, b.runs(b.taken(), "switch"), "2h0m0s system", "2h0m0s interfaces", "2h0m0s addresses", "2h0m0s lldp", "2h0m0s fdb", "2h0m0s neighbors")
		if h := b.health("switch"); h.Failure != nil || !h.FailingSince.IsZero() || !h.NextTry.IsZero() {
			t.Errorf("health %+v", h)
		}

		// The next time it's gone, the wait starts over.
		time.Sleep(2 * time.Minute)
		same(t, b.runs(b.taken(), "switch"), "2h1m0s system")
		b.agents["switch"].SetFaults(snmptest.Silence())
		time.Sleep(5 * time.Minute)
		same(t, b.runs(b.taken(), "switch"), "2h5m0s fdb", "2h6m18s fdb")
	})
}

func TestBackOffWhenRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := overV3(b.add("switch", "access-switch"))
		d.Credentials.User.AuthPassphrase = NewSecret("wrong passphrase")
		b.apply(1, d)
		time.Sleep(3 * time.Hour)
		same(t, b.runs(b.taken(), "switch"), "0s system", "5m0s system", "15m0s system", "35m0s system", "1h15m0s system", "2h15m0s system")
		if h := b.health("switch"); h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
			t.Errorf("health %+v", h)
		}
	})
}

// After a start, switches begin apart from each other, and each gets a rest between its tables.
func TestFirstRound(t *testing.T) {
	t.Parallel()
	// starts returns when each method of each switch started, and what each switch did in order.
	starts := func(t *testing.T, b *bench, results []Result) (map[string][]string, time.Duration) {
		t.Helper()
		all, last := map[string][]string{}, time.Duration(0)
		for _, r := range results {
			id := r.Snapshot.Header.Target.GetDevice().InfrastructureDeviceId
			if slices.ContainsFunc(all[id], func(s string) bool { return strings.HasSuffix(s, " "+short(r.Snapshot.Header.Method)) }) {
				continue // not the first one any more
			}
			at := r.Snapshot.Header.StartedAt.AsTime().Sub(b.started)
			all[id] = append(all[id], fmt.Sprintf("%v %s", at.Truncate(time.Second), short(r.Snapshot.Header.Method)))
			last = max(last, at)
		}
		return all, last
	}
	fill := func(b *bench, n int, delay time.Duration) (list []Device) {
		for i := range n {
			id := fmt.Sprintf("sw-%03d", i)
			d := b.add(id, "access-switch")
			if delay > 0 {
				b.agents[id].SetFaults(func(_ snmptest.Request, r *snmptest.Reply) { r.Delay = delay })
			}
			list = append(list, d)
		}
		return list
	}

	t.Run("one", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			b.apply(1, fill(b, 1, 0)...)
			time.Sleep(50 * time.Second)
			all, _ := starts(t, b, b.taken())
			same(t, all["sw-000"], "0s system", "0s interfaces", "2s addresses", "4s lldp", "6s fdb", "8s neighbors")
		})
	})
	t.Run("a few are through within a minute", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			b.apply(1, fill(b, 6, 50*time.Millisecond)...)
			time.Sleep(59 * time.Second)
			all, last := starts(t, b, b.taken())
			for id, got := range all {
				if len(got) != 6 {
					t.Errorf("%s has only done %v", id, got)
				}
			}
			if len(all) != 6 || last > 45*time.Second {
				t.Errorf("%d switches, and the last table began after %v", len(all), last)
			}
		})
	})
	t.Run("many begin within five minutes, and not together", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			b.apply(1, fill(b, 160, 0)...)
			time.Sleep(6 * time.Minute)
			all, _ := starts(t, b, b.taken())
			first := map[string]int{}
			for id, got := range all {
				if len(got) != 6 {
					t.Errorf("%s has only done %v", id, got)
				}
				at, _, _ := strings.Cut(got[0], " ")
				first[at]++
			}
			for at, n := range first {
				if n > 1 {
					t.Errorf("%d switches began at %s", n, at)
				}
				if d, _ := time.ParseDuration(at); d >= firstRound {
					t.Errorf("one only began at %s", at)
				}
			}
			if len(all) != 160 {
				t.Errorf("%d switches were read", len(all))
			}
		})
	})
	t.Run("a slow one rests as long as a table took", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			b.apply(1, fill(b, 1, 400*time.Millisecond)...)
			time.Sleep(10 * time.Minute)
			var before *envelopev1.SnapshotHeader
			seen := map[envelopev1.Method]bool{}
			longest := time.Duration(0)
			for _, r := range b.taken() {
				h := r.Snapshot.Header
				if before != nil && !seen[h.Method] && h.Method != envelopev1.Method_METHOD_SNMP_INTERFACES {
					took := before.CompletedAt.AsTime().Sub(before.StartedAt.AsTime())
					longest = max(longest, took)
					if rest := h.StartedAt.AsTime().Sub(before.CompletedAt.AsTime()); rest < min(max(took, leastRest), mostRest)-time.Second/10 {
						t.Errorf("%s came %v after %s, which took %v", short(h.Method), rest, short(before.Method), took)
					}
				}
				before = h
				seen[h.Method] = true
			}
			if longest <= leastRest || len(seen) != 6 {
				t.Errorf("no table took long (%v at most), or some are missing: %v", longest, seen)
			}
		})
	})
	t.Run("a sweep doesn't bring it forward, and a person does", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			b.apply(1, fill(b, 40, 0)...)
			time.Sleep(time.Second)
			b.AfterSweep(Sweep{VLAN: 30, Prefix: netip.MustParsePrefix("192.0.2.0/24")})
			settle()
			all, _ := starts(t, b, b.taken())
			same(t, all["sw-000"], "0s system", "0s interfaces")
			if len(all) != 1 {
				t.Errorf("the sweep had %d switches read", len(all))
			}
			for _, id := range []string{"sw-000", "sw-039"} {
				if _, _, err := b.PollNow(id); err != nil {
					t.Fatal(err)
				}
			}
			settle()
			all, _ = starts(t, b, b.taken())
			if got := all["sw-000"]; !slices.Contains(got, "1s fdb") || !slices.Contains(got, "1s neighbors") {
				t.Errorf("the one that's known did %v", got)
			}
			if got := all["sw-039"]; len(got) == 0 || got[0] != "1s system" {
				t.Errorf("the last one did %v", got)
			}
		})
	})
	t.Run("a person lifts the rests in the middle of a round", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			b.apply(1, fill(b, 1, 500*time.Millisecond)...)
			for range 600 {
				if b.health("sw-000").Methods != nil && len(b.health("sw-000").Methods) >= 2 {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			b.taken()
			if _, _, err := b.PollNow("sw-000"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(3 * time.Minute)
			var before *envelopev1.SnapshotHeader
			seen := map[envelopev1.Method]bool{}
			for _, r := range b.taken() {
				h := r.Snapshot.Header
				if before != nil && len(seen) < 6 {
					if rest := h.StartedAt.AsTime().Sub(before.CompletedAt.AsTime()); rest > time.Second {
						t.Errorf("somebody waits for %s, and it came %v after %s", short(h.Method), rest, short(before.Method))
					}
				}
				before = h
				seen[h.Method] = true
			}
			if len(seen) != 6 {
				t.Errorf("only %v were read", seen)
			}
		})
	})
	t.Run("a switch that has just started, or was away, gets them again", func(t *testing.T) {
		t.Parallel()
		for name, happens := range map[string]func(b *bench){
			"it has started": func(b *bench) {
				b.agents["sw-000"].SetFaults(running(booted(time.Now().Add(-30 * time.Second))))
			},
			"it was away": func(b *bench) {
				b.agents["sw-000"].SetFaults(snmptest.Silence())
				time.Sleep(3 * time.Hour)
				b.agents["sw-000"].SetFaults()
				b.taken()
			},
		} {
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				b.opts.Together = false
				b.apply(1, fill(b, 1, 0)...)
				time.Sleep(61 * time.Minute)
				b.taken()
				happens(b)
				time.Sleep(35 * time.Minute)
				// From the first time that it's asked for its interfaces on, everything is due again.
				var before *envelopev1.SnapshotHeader
				rested := 0
				for _, r := range b.taken() {
					h := r.Snapshot.Header
					if h.Method == envelopev1.Method_METHOD_SNMP_INTERFACES && before == nil {
						before = h
						continue
					}
					if before == nil {
						continue
					}
					if h.Method != envelopev1.Method_METHOD_SNMP_SYSTEM && h.StartedAt.AsTime().Sub(before.CompletedAt.AsTime()) < leastRest-time.Millisecond {
						t.Errorf("%s: %s came right after %s", name, short(h.Method), short(before.Method))
					}
					if before, rested = h, rested+1; rested == 3 {
						break
					}
				}
				if rested < 3 {
					t.Errorf("%s: only %d tables came after its interfaces", name, rested)
				}
			})
		}
	})
	t.Run("one that's added later begins at once", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Together = false
			list := fill(b, 3, 0)
			b.apply(1, list[:2]...)
			time.Sleep(10 * time.Minute)
			b.taken()
			b.apply(2, list...)
			time.Sleep(20 * time.Second)
			all, _ := starts(t, b, b.taken())
			if got := all["sw-002"]; len(got) != 6 || got[0] != "10m0s system" {
				t.Errorf("it did %v", got)
			}
		})
	})
}

func TestGuardStopsPolling(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		b.setGuard(errors.New("the status file is stale"))
		b.apply(1, d)
		time.Sleep(150 * time.Second)
		if n := len(b.agents["switch"].Requests()); n != 0 {
			t.Errorf("the device got %d requests", n)
		}
		results := b.taken()
		same(t, b.runs(results, "switch"), "0s system", "1m0s system", "2m0s system")
		if got := errorsOf(results[0].Snapshot); got != "GUARD:" || !strings.Contains(results[0].Snapshot.Header.Errors[0].Message, "stale") {
			t.Errorf("got %v", results[0].Snapshot.Header)
		}
		b.setGuard(nil)
		time.Sleep(time.Minute)
		if got := b.runs(b.taken(), "switch"); len(got) != 6 {
			t.Errorf("with the guard back: %v", got)
		}
	})
}

func TestAfterSweep(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		// They're read rarely, so what's read is because of the sweeps.
		rarely := func(d Device) Device {
			d.Intervals = map[envelopev1.Method]time.Duration{fdb: time.Hour, neighbors: time.Hour}
			return d
		}
		down := b.add("down", "router")
		b.agents["down"].SetFaults(snmptest.Silence())
		b.apply(1, rarely(b.add("switch", "access-switch")), rarely(b.add("router", "router")), down)
		time.Sleep(6 * time.Minute)
		b.taken()
		runs := func() []string {
			settle()
			results := b.taken()
			return append(b.runs(results, "switch"), b.runs(results, "router")...)
		}

		b.AfterSweep(Sweep{VLAN: 77, Prefix: netip.MustParsePrefix("203.0.113.0/24")})
		same(t, runs())
		b.AfterSweep(Sweep{VLAN: 30, Prefix: netip.MustParsePrefix("203.0.113.0/24")})
		same(t, runs(), "6m0s fdb")
		b.AfterSweep(Sweep{VLAN: 99, Prefix: netip.MustParsePrefix("192.0.2.128/25")}) // no port has VLAN 99
		same(t, runs(), "6m0s neighbors")

		// Sweeps finish all the time. The switch remembers a host for five minutes, so one run in
		// five minutes sees everybody who has answered.
		for range 8 {
			time.Sleep(30 * time.Second)
			b.AfterSweep(Sweep{VLAN: 30, Prefix: netip.MustParsePrefix("192.0.2.0/24")})
		}
		same(t, runs())
		time.Sleep(time.Minute)
		same(t, runs(), "11m0s fdb", "11m0s neighbors")
		time.Sleep(20 * time.Minute)
		b.taken()
		b.AfterSweep(Sweep{}) // which could have been in any VLAN
		same(t, runs(), "31m0s fdb")

		// The packets of a routed sweep say nothing about any VLAN, so only the router has news.
		time.Sleep(20 * time.Minute)
		b.taken()
		b.AfterSweep(Sweep{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Routed: true})
		same(t, runs())
		b.AfterSweep(Sweep{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Routed: true})
		same(t, runs(), "51m0s neighbors")

		// It can be about some of the devices only.
		time.Sleep(20 * time.Minute)
		b.taken()
		b.AfterSweepNear(Sweep{VLAN: 30, Prefix: netip.MustParsePrefix("192.0.2.0/24")}, []string{"router", "gone"})
		same(t, runs(), "1h11m0s neighbors")
		b.AfterSweepNear(Sweep{VLAN: 30}, nil)
		same(t, runs())
		b.AfterSweepNear(Sweep{VLAN: 30}, []string{"switch"})
		same(t, runs(), "1h11m0s fdb")
	})
}

// A switch that forgets sooner is read sooner, and never more than once a minute.
func TestSweepGapFollowsAging(t *testing.T) {
	t.Parallel()
	for aging, want := range map[int64]string{20: "1m0s fdb", 120: "2m0s fdb", 300: "5m0s fdb", 1800: "5m0s fdb"} {
		t.Run(fmt.Sprint(aging), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := b.add("switch", "access-switch")
				d.Intervals = map[envelopev1.Method]time.Duration{fdb: time.Hour}
				view := recorded(t, "access-switch")[""]
				b.agents["switch"].SetViews(map[string]*snmptest.View{"": view.Set("1.3.6.1.2.1.17.4.2.0", snmptest.Int(aging))})
				b.apply(1, d)
				time.Sleep(10 * time.Second)
				b.taken()
				b.AfterSweep(Sweep{VLAN: 30})
				time.Sleep(10 * time.Minute)
				same(t, b.runs(b.taken(), "switch"), "1m0s system", want)
			})
		})
	}
}

func TestSweepDuringRun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		d.Intervals = map[envelopev1.Method]time.Duration{fdb: 20 * time.Minute}
		b.apply(1, d)
		time.Sleep(16 * time.Minute) // everything else has had its turn
		b.agents["switch"].SetFaults(snmptest.Slow(time.Second))
		b.taken()
		time.Sleep(4*time.Minute + 2*time.Second) // which is two seconds into the next run
		b.AfterSweep(Sweep{VLAN: 30})
		time.Sleep(9 * time.Minute)
		same(t, b.runs(b.taken(), "switch"), "20m0s fdb", "25m0s fdb")
	})
}

func TestOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "cisco-switch")
		d.Off = []envelopev1.Method{systemInfo, neighbors, fdb, cdp}
		b.apply(1, d)
		time.Sleep(30 * time.Second)
		same(t, b.runs(b.taken(), "switch"), "0s system", "0s interfaces", "0s addresses", "0s lldp")
	})
}

func TestPollNow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		b.agents["switch"].SetFaults(snmptest.Slow(100 * time.Millisecond))
		b.apply(1, d)
		time.Sleep(2 * time.Minute)
		b.taken()
		for i := range 3 { // asking again while it runs doesn't make it run twice
			started, already, err := b.PollNow("switch", lldp, fdb)
			if err != nil || started+already != 2 || i == 0 && already != 0 {
				t.Fatalf("time %d: %d, %d, %v", i, started, already, err)
			}
			if i == 2 && already != 1 {
				t.Errorf("in the middle of a run: %d started and %d were running", started, already)
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(time.Minute)
		var got []string
		for _, run := range b.runs(b.taken(), "switch") {
			_, m, _ := strings.Cut(run, " ")
			got = append(got, m)
		}
		same(t, got, "lldp", "fdb")
		if _, _, err := b.PollNow("other"); !errors.Is(err, ErrNoDevice) {
			t.Errorf("an unknown device: %v", err)
		}
		if _, _, err := b.PollNow("switch", envelopev1.Method_METHOD_ARP_SWEEP); !errors.Is(err, ErrNoMethod) {
			t.Errorf("an unknown method: %v", err)
		}
	})
}

func TestDetectsProfile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		b.apply(1, b.add("switch", "cisco-switch"), b.add("stack", "exos-stack"))
		time.Sleep(30 * time.Second)
		results := b.taken()
		same(t, b.runs(results, "switch"), "0s system", "0s interfaces", "0s addresses", "0s lldp", "0s cdp", "0s fdb", "0s fdb", "0s fdb", "0s neighbors")
		if a, z := b.health("switch").Profile, b.health("stack").Profile; a != ProfileCiscoIOS || z != ProfileExtremeEXOS {
			t.Errorf("profiles %q and %q", a, z)
		}
	})
}

// A device that answers, but won't say what it is, is read by the standard.
func TestUnknownProfile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		b.agents["switch"].SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
			if r.PDU == snmptest.Get && len(r.OIDs) == 5 {
				reply.ErrorStatus, reply.Vars = snmptest.GenErr, nil
			}
		})
		b.apply(1, d)
		time.Sleep(time.Minute)
		if h := b.health("switch"); h.Profile != ProfileStandard || len(h.Methods) != 6 || h.Failure != nil {
			t.Errorf("health %+v", h)
		}
	})
}

func TestApply(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		stays, changes, goes := b.add("stays", "access-switch"), b.add("changes", "access-switch"), b.add("goes", "access-switch")
		b.apply(1, stays, changes, goes)
		time.Sleep(2 * time.Minute)
		b.taken()

		again := testDevice() // with credentials that are equal, and not the same
		again.ID, again.Profile = stays.ID, stays.Profile
		changes.Profile = ProfileStandard
		left := b.add("left alone", "access-switch")
		left.Address = netip.MustParseAddrPort("198.51.100.7:0")
		err := b.Apply(Config{Version: 2, Devices: []Device{again, changes, left}, Exclude: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/29")}})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(3*time.Minute + time.Second)
		results := b.taken()
		same(t, b.runs(results, "stays"), "5m0s fdb")
		if got := b.runs(results, "changes"); len(got) != 7 || got[0] != "2m0s system" {
			t.Errorf("the one that changed: %v", got)
		}
		if got := append(b.runs(results, "goes"), b.runs(results, "left alone")...); len(got) != 0 {
			t.Errorf("the ones that aren't in the config: %v", got)
		}
		for _, r := range results {
			if r.ConfigVersion != 2 {
				t.Errorf("a run under version %d", r.ConfigVersion)
			}
		}
		var ids []string
		for _, h := range b.Health() {
			ids = append(ids, fmt.Sprint(h.Device, " ", h.Excluded))
		}
		same(t, ids, "changes false", "left alone true", "stays false")

		if err := b.Apply(Config{Devices: []Device{{}}}); err == nil {
			t.Error("a device without anything is fine")
		}
		if len(b.Health()) != 3 {
			t.Error("a wrong config changed something")
		}
	})
}

func TestStopIsPrompt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "access-switch")
		b.agents["switch"].SetFaults(snmptest.Slow(time.Second))
		b.apply(1, d)
		time.Sleep(3500 * time.Millisecond)
		started := time.Now()
		b.Stop()
		if took := time.Since(started); took != 0 {
			t.Errorf("it took %v", took)
		}
		results := b.taken()
		if last := results[len(results)-1].Snapshot; errorsOf(last) != "CANCELED:" {
			t.Errorf("the last run ended with %v", last.Header)
		}
		time.Sleep(time.Hour)
		if more := b.taken(); len(more) != 0 {
			t.Errorf("after that, there were %d more", len(more))
		}
		b.apply(2, d)
		time.Sleep(time.Hour)
		if len(b.taken()) == 0 {
			t.Error("it can't be started again")
		}
	})
}

func TestParallel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 3)
		var devices []Device
		for i := range 12 {
			d := b.add(fmt.Sprint("switch-", i), "old-switch")
			b.agents[d.ID].SetFaults(snmptest.Slow(50 * time.Millisecond))
			devices = append(devices, d)
		}
		b.apply(1, devices...)
		time.Sleep(4 * time.Minute)
		b.mu.Lock()
		most := b.most
		b.mu.Unlock()
		if most != 3 {
			t.Errorf("%d at the same time", most)
		}
		for _, h := range b.Health() {
			if len(h.Methods) != 6 {
				t.Errorf("%s: %d methods ran", h.Device, len(h.Methods))
			}
		}
	})
}

func TestConfig(t *testing.T) {
	t.Parallel()
	change := func(f func(*Device)) []Device {
		d := testDevice()
		f(&d)
		return []Device{d}
	}
	for name, test := range map[string]struct {
		cfg Config
		ok  bool
	}{
		"nothing":         {Config{}, true},
		"a device":        {Config{Devices: []Device{testDevice()}}, true},
		"automatic":       {Config{Devices: change(func(d *Device) { d.Profile = ProfileAuto })}, true},
		"intervals":       {Config{Devices: change(func(d *Device) { d.Intervals = map[envelopev1.Method]time.Duration{fdb: time.Minute} })}, true},
		"twice":           {Config{Devices: []Device{testDevice(), testDevice()}}, false},
		"no ID":           {Config{Devices: change(func(d *Device) { d.ID = "" })}, false},
		"no address":      {Config{Devices: change(func(d *Device) { d.Address = netip.AddrPort{} })}, false},
		"any address":     {Config{Devices: change(func(d *Device) { d.Address = netip.MustParseAddrPort("0.0.0.0:161") })}, false},
		"multicast":       {Config{Devices: change(func(d *Device) { d.Address = netip.MustParseAddrPort("[ff02::1]:161") })}, false},
		"no credentials":  {Config{Devices: change(func(d *Device) { d.Credentials = Credentials{} })}, false},
		"unknown profile": {Config{Devices: change(func(d *Device) { d.Profile = "other" })}, false},
		"other method":    {Config{Devices: change(func(d *Device) { d.Intervals = map[envelopev1.Method]time.Duration{1: time.Hour} })}, false},
		"too often":       {Config{Devices: change(func(d *Device) { d.Intervals = map[envelopev1.Method]time.Duration{fdb: time.Second} })}, false},
		"timeout":         {Config{Devices: change(func(d *Device) { d.Timeout = -1 })}, false},
		"repetitions":     {Config{Devices: change(func(d *Device) { d.MaxRepetitions = -1 })}, false},
		"VRF twice":       {Config{Devices: change(func(d *Device) { d.VRFs = []VRF{{Name: "a"}, {Name: "a"}} })}, false},
		"VRF, no name":    {Config{Devices: change(func(d *Device) { d.VRFs = []VRF{{}} })}, false},
		"exclusion":       {Config{Exclude: []netip.Prefix{{}}}, false},
	} {
		if err := test.cfg.Validate(); (err == nil) != test.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for m := range collectors {
		if DefaultInterval(m) <= 0 || !slices.Contains(ciscoIOS{}.methods(), m) && !slices.Contains(extremeEXOS{}.methods(), m) {
			t.Errorf("%v never runs", m)
		}
	}
	if _, err := NewPoller(Options{}); err == nil {
		t.Error("a poller without a guard is fine")
	}
}

// An ordinary reading goes on as long as the way to the device stays the same, and stops right away when the way
// changes or is no longer allowed.
func TestWayChangesStopsReading(t *testing.T) {
	t.Parallel()
	t.Run("unchanged way goes on", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 1)
			var mu sync.Mutex
			checks := 0
			wantWays := Ways{Only: []string{"vlan30"}, Not: []string{"vlan50"}}
			b.opts.Way = func(ip netip.Addr, w Ways) (int, error) {
				if ip != netip.MustParseAddr("192.0.2.1") || !slices.Equal(w.Only, wantWays.Only) || !slices.Equal(w.Not, wantWays.Not) {
					t.Errorf("Way saw %v, %+v", ip, w)
				}
				mu.Lock()
				checks++
				mu.Unlock()
				return 7, nil
			}
			d := b.add("switch", "access-switch")
			d.Ways = wantWays
			b.apply(1, d)
			time.Sleep(30 * time.Second)
			results := b.taken()
			same(t, b.runs(results, "switch"), "0s system", "0s interfaces", "0s addresses", "0s lldp", "0s fdb", "0s neighbors")
			for _, r := range results {
				if !r.Snapshot.Header.Complete {
					t.Errorf("incomplete: %v", r.Snapshot.Header)
				}
			}
			if h := b.health("switch"); h.Failure != nil || len(h.Methods) != 6 {
				t.Errorf("health %+v", h)
			}
			mu.Lock()
			gotChecks := checks
			mu.Unlock()
			if gotChecks < 6 {
				t.Errorf("Way was only checked %d times", gotChecks)
			}
		})
	})

	t.Run("changed way stops the session", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 1)
			var mu sync.Mutex
			calls := 0
			b.opts.Way = func(netip.Addr, Ways) (int, error) {
				mu.Lock()
				defer mu.Unlock()
				calls++
				if calls <= 2 { // open + first message leave through 7; the next would leave through 9
					return 7, nil
				}
				return 9, nil
			}
			d := b.add("switch", "access-switch")
			b.apply(1, d)
			time.Sleep(30 * time.Second)
			results := b.taken()
			if len(results) == 0 {
				t.Fatal("nothing was reported")
			}
			last := results[len(results)-1].Snapshot
			if got := errorsOf(last); got != "NO_ROUTE:" || !strings.Contains(last.Header.Errors[0].Message, "the way to the device has just changed") {
				t.Errorf("it ended with %v", last.Header.Errors)
			}
			if h := b.health("switch"); h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE {
				t.Errorf("health %+v", h)
			}
			// On the next try, a fresh session opens through 9 and reads everything.
			b.taken()
			time.Sleep(2 * time.Minute)
			if h := b.health("switch"); h.Failure != nil || len(h.Methods) != 6 {
				t.Errorf("after retrying on the new way: %+v", h)
			}
			if again := b.taken(); len(again) < 6 {
				t.Errorf("got %d snapshots after moving to the new way, want at least 6", len(again))
			}
		})
	})

	t.Run("interface changes for a good reason between readings", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 1)
			var mu sync.Mutex
			iface := 7
			b.opts.Way = func(netip.Addr, Ways) (int, error) {
				mu.Lock()
				defer mu.Unlock()
				return iface, nil
			}
			d := b.add("switch", "access-switch")
			b.apply(1, d)
			time.Sleep(30 * time.Second)
			if h := b.health("switch"); h.Failure != nil || len(h.Methods) != 6 {
				t.Fatalf("first reading on interface 7: %+v", h)
			}
			b.taken()
			mu.Lock()
			iface = 9
			mu.Unlock()
			if _, _, err := b.PollNow("switch", fdb); err != nil {
				t.Fatal(err)
			}
			settle()
			results := b.taken()
			if len(results) != 1 || !results[0].Snapshot.Header.Complete {
				t.Errorf("reading after interface changed to 9: %v", results)
			}
			if h := b.health("switch"); h.Failure != nil {
				t.Errorf("health after interface changed to 9: %+v", h)
			}
		})
	})

	t.Run("guard down or held reports GUARD and retries after a minute", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 1)
			var mu sync.Mutex
			guardErr := errors.New("guard is down")
			b.opts.Guard = func() error {
				mu.Lock()
				defer mu.Unlock()
				return guardErr
			}
			b.opts.Way = func(netip.Addr, Ways) (int, error) {
				mu.Lock()
				defer mu.Unlock()
				if guardErr != nil {
					return 0, guardErr
				}
				return 7, nil
			}
			d := b.add("switch", "access-switch")
			b.apply(1, d)
			// Stay down for 10 minutes: NO_ROUTE would back off to 8m (next try at 15m),
			// while GUARD retries every minute.
			time.Sleep(10 * time.Minute)
			if h := b.health("switch"); h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD {
				t.Fatalf("while guard is down, health is %+v, want GUARD", h)
			}
			if n := len(b.agents["switch"].Requests()); n != 0 {
				t.Errorf("while guard is down, the device got %d requests", n)
			}
			mu.Lock()
			guardErr = nil
			mu.Unlock()
			time.Sleep(time.Minute + time.Second)
			if h := b.health("switch"); h.Failure != nil || len(h.Methods) != 6 {
				t.Errorf("a minute after the guard came back: %+v", h)
			}
		})
	})

	t.Run("refused way sends nothing", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 1)
			var mu sync.Mutex
			wayErr := errors.New("it would leave through eno1")
			b.opts.Way = func(netip.Addr, Ways) (int, error) {
				mu.Lock()
				defer mu.Unlock()
				if wayErr != nil {
					return 0, wayErr
				}
				return 7, nil
			}
			d := b.add("switch", "access-switch")
			b.apply(1, d)
			time.Sleep(30 * time.Second)
			if n := len(b.agents["switch"].Requests()); n != 0 {
				t.Errorf("with a refused way, the device got %d requests", n)
			}
			if h := b.health("switch"); h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE || !strings.Contains(h.Failure.GetMessage(), "it would leave through eno1") {
				t.Errorf("health %+v", h)
			}
			if report, err := b.Test(t.Context(), "switch"); err != nil || report.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE {
				t.Errorf("a test with a refused way says %v, %v", report.Failure, err)
			}
			mu.Lock()
			wayErr = nil
			mu.Unlock()
			if _, _, err := b.PollNow("switch"); err != nil {
				t.Fatal(err)
			}
			settle()
			if h := b.health("switch"); h.Failure != nil || len(h.Methods) != 6 {
				t.Errorf("once allowed again: %+v", h)
			}
		})
	})
}

// Panoptes only ever reads a device. This reads one of each kind the way that the eye does: with every method of every
// profile, over SNMPv2c and SNMPv3, for a few hours, with the test that somebody can ask for, and also when it asks for
// too much. The device looks at each message, and there may be none but GET, GETNEXT and GETBULK.
func TestAFullReadingOnlyReads(t *testing.T) {
	t.Parallel()
	seen := map[Profile]map[envelopev1.Method]bool{}
	for _, recordedAs := range []string{"access-switch", "router", "old-switch", "cisco-switch", "exos-stack", "exos-old"} {
		for _, v3 := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				b.sharing = true
				d := b.add("device", recordedAs)
				d.VRFs = []VRF{{Name: "guest"}}
				if v3 {
					d = overV3(d)
				}
				a := b.agents["device"]
				a.SetFaults(snmptest.TooBigOver(20), snmptest.Lossy(50))
				b.apply(1, d)
				time.Sleep(3 * time.Hour)
				if _, err := b.Test(t.Context(), "device"); err != nil {
					t.Error(err)
				}
				h := b.health("device")
				if seen[h.Profile] == nil {
					seen[h.Profile] = map[envelopev1.Method]bool{}
				}
				for _, m := range h.Methods {
					seen[h.Profile][m.Method] = true
				}
				kinds := a.Kinds()
				if kinds[snmptest.Get] == 0 || kinds[snmptest.GetBulk] == 0 {
					t.Errorf("%s, SNMPv3 %v: it was hardly read: %v", recordedAs, v3, kinds)
				}
				for kind, n := range kinds {
					if kind != snmptest.Get && kind != snmptest.GetNext && kind != snmptest.GetBulk {
						t.Errorf("%s, SNMPv3 %v: %d messages of the kind %#x", recordedAs, v3, n, byte(kind))
					}
				}
			})
		}
	}
	for name, p := range profiles {
		for _, m := range p.methods() {
			if !seen[name][m] {
				t.Errorf("no device was read with %s of the profile %q, so this says nothing about it", short(m), name)
			}
		}
	}
}

// A timeout for all devices is for those that don't have their own.
func TestTimeoutOfAllDevices(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ all, own, want time.Duration }{
		"neither": {0, 0, DefaultTimeout}, "for all": {7 * time.Second, 0, 7 * time.Second}, "its own": {7 * time.Second, 3 * time.Second, 3 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.Timeout = c.all
			d := b.add("device", "old-switch")
			d.Timeout = c.own
			b.agents["device"].SetFaults(snmptest.Silence())
			b.apply(1, d)
			time.Sleep(c.want + time.Second)
			asked := b.agents["device"].Requests()
			if len(asked) != 2 || asked[1].At.Sub(asked[0].At) != c.want {
				t.Errorf("%s: it had %d requests, want a second one after %v", name, len(asked), c.want)
			}
		})
	}
}
