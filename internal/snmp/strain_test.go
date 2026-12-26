package snmp

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// laden is what a simulated switch has to carry. It has a CPU in each slot, says what they did on average in the last minute, and takes its
// time. The first slot is the master, and answers.
type laden struct {
	idle   []float64     // each slot, while nobody reads
	read   float64       // the master, while somebody does
	delay  time.Duration // of each answer
	quiet  bool          // it doesn't say how busy it is
	notYet bool          // it has no averages yet
	mute   bool          // it doesn't answer the question how busy it is
	rows   int           // how many more devices its forwarding table has
	duty   bool          // the master only does what's asked of it while it answers, and rests between that
	shown  int           // how many slots answer how busy they are, if not all

	// now is what each slot says, instead of an average, if it's set.
	now func(slot int, reading bool) float64
	// started is when the switch did, if that matters.
	started time.Time

	mu      sync.Mutex
	average []float64
	last    time.Time
	asked   []time.Time // when it was asked how busy it is
	names   int         // how many values it was asked for in the last of those
	wide    int         // how often that was more than it has
	reading bool        // whether anybody has read it right before that
	table   time.Time   // when it was last asked for its forwarding table
}

func (l *laden) set(change func(*laden)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	change(l)
}

// goOn has the averages follow what the slots have done since the last request.
func (l *laden) goOn(now time.Time) {
	dt := now.Sub(l.last)
	if l.average == nil {
		l.average = slices.Clone(l.idle)
	}
	l.reading = dt < 3*time.Second+2*l.delay
	for i := range l.average {
		does := func(load float64, took time.Duration) {
			l.average[i] += (load - l.average[i]) * (1 - math.Exp(-took.Seconds()/60))
		}
		switch {
		case i == 0 && l.duty:
			does(max(l.idle[i], l.read), min(dt, l.delay))
			does(l.idle[i], max(dt-l.delay, 0))
		case i == 0 && l.reading:
			does(max(l.idle[i], l.read), dt)
		default:
			does(l.idle[i], dt)
		}
	}
	l.last = now
}

func (l *laden) fault(q snmptest.Request, r *snmptest.Reply) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.goOn(time.Now())
	if len(q.OIDs) < 2 || !isLoad(q.OIDs[len(q.OIDs)-1]) {
		r.Delay += l.delay
		if q.OIDs[0].HasPrefix(dot1qTpFdbTable.entry) {
			l.table = q.At
		}
		return
	}
	l.asked = append(l.asked, q.At)
	if l.names = len(q.OIDs) - 1; l.names > len(l.idle) {
		l.wide++
	}
	if !l.started.IsZero() {
		r.Vars[0].Value = snmptest.Ticks(uint32(time.Since(l.started) / tick)) //nolint:gosec // a few days
	}
	r.Silent = r.Silent || l.mute
	for i, v := range r.Vars {
		slot := slices.IndexFunc(hostLoad, func(o oid.OID) bool { return oid.Compare(o, v.OID) == 0 })
		switch {
		case slot < 0 || slot >= len(l.idle) || l.shown > 0 && slot >= l.shown || l.quiet:
		case l.notYet:
			r.Vars[i].Value = snmptest.Str("n/a")
		case l.now != nil:
			r.Vars[i].Value = snmptest.Int(int64(l.now(slot, l.reading)))
		default:
			r.Vars[i].Value = snmptest.Str(fmt.Sprintf("%.1f", l.average[slot]))
		}
	}
}

func isLoad(o oid.OID) bool {
	return slices.ContainsFunc(slices.Concat(extremeLoad, ciscoLoad, hostLoad), func(l oid.OID) bool { return oid.Compare(l, o) == 0 })
}

// hive is a bench with some switches, that watches what reading does. of makes what each has to carry.
func hive(t *testing.T, n int, of func() *laden) (*bench, []Device, []*laden) {
	t.Helper()
	b := newBench(t, 0)
	b.opts.unwatched = false
	var list []Device
	var all []*laden
	for i := range n {
		id := fmt.Sprintf("sw-%d", i)
		l := of()
		b.agents[id] = testAgent(t, ladenSwitch(t, l.rows))
		d := testDevice()
		d.ID, d.Profile = id, ProfileAuto
		list = append(list, d)
		l.last = time.Now()
		b.agents[id].SetFaults(l.fault)
		all = append(all, l)
	}
	return b, list, all
}

// Build the whole walk before parsing it. Adding thousands of individual rows would
// sort the growing table again for each cell.
func ladenSwitch(t *testing.T, rows int) map[string]*snmptest.View {
	t.Helper()
	raw, err := fixtures.Read("snmp-decoders/access-switch/default.walk")
	if err != nil {
		t.Fatal(err)
	}
	walk := bytes.NewBuffer(raw)
	entry := dot1qTpFdbTable.entry.String()
	for k := range rows {
		index := fmt.Sprintf("1.2.0.94.16.%d.%d", k/256, k%256)
		fmt.Fprintf(walk, "\n.%s.2.%s = INTEGER: 54\n.%s.3.%s = INTEGER: 3", entry, index, entry, index)
	}
	v, err := snmptest.ParseWalk(walk)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*snmptest.View{"": v}
}

// heavy is a switch whose forwarding table takes minutes, with answers that aren't slow, and that busies its master with it.
func heavy(read float64) func() *laden {
	return func() *laden {
		return &laden{idle: []float64{20}, read: read, delay: 200 * time.Millisecond, rows: 6000}
	}
}

// less is what's said about a switch that's read less, or nothing.
func (b *bench) less(id string) string {
	b.t.Helper()
	for _, m := range b.health(id).Methods {
		if m.Less != "" {
			return m.Less
		}
	}
	return ""
}

func wasCut(r Result) bool { return slices.ContainsFunc(r.Snapshot.Header.Errors, isCut) }

// Whatever a switch's CPU usually does, reading that adds nothing goes on as if nobody looked.
func TestUsuallyBusy(t *testing.T) {
	t.Parallel()
	schedule := func(t *testing.T, of func() *laden, watched bool) (out []string) {
		synctest.Test(t, func(t *testing.T) {
			b, list, all := hive(t, 1, of)
			b.opts.unwatched = !watched
			b.apply(1, list...)
			// Readings begin at whole minutes. At one of those, it would be open whether the last one is in it.
			time.Sleep(24*time.Hour + time.Minute + 30*time.Second)
			results := b.taken()
			out = b.runs(results, "sw-0")
			if less := b.less("sw-0"); less != "" {
				t.Errorf("people hear %q", less)
			}
			if slices.ContainsFunc(results, wasCut) {
				t.Error("a run was cut off")
			}
			// The extra minute includes the next day's two checks on a switch without a CPU reading.
			l := all[0]
			switch n := len(l.asked); {
			case watched && l.quiet:
				if n != 4 || l.asked[2].Sub(l.asked[1]) < 24*time.Hour {
					t.Errorf("want two checks, a day off, then two more checks, got %v", l.asked)
				}
			case !watched && n > 0, watched && n > len(out):
				t.Errorf("it was asked %d times how busy it is, in %d runs", n, len(out))
			case watched && !l.quiet && (l.wide < 1 || l.wide > 2): // at first, and once a day
				t.Errorf("it was asked %d times for more than it has", l.wide)
			}
		})
		return out
	}
	one := func(idle ...float64) func() *laden { return func() *laden { return &laden{idle: idle} } }
	want := schedule(t, one(3), false)
	if len(want) < 300 {
		t.Fatalf("there were only %d runs in a day", len(want))
	}
	for name, of := range map[string]func() *laden{
		"idle": one(3), "60 %": one(60), "75 %": one(75), "94 %": one(94), "a stack with a busy member": one(12, 80, 7),
		"it doesn't say":     func() *laden { return &laden{idle: []float64{3}, quiet: true} },
		"it never knows yet": func() *laden { return &laden{idle: []float64{3}, notYet: true} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := schedule(t, of, true)
			// Each pause of a gentle reading moves the next one by as much.
			if len(got) > len(want) || len(got) < len(want)-len(want)/100 {
				t.Errorf("there were %d runs, and %d without anybody looking", len(got), len(want))
			}
			if name == "idle" || name == "it doesn't say" {
				same(t, got, want...)
			}
		})
	}
	t.Run("always at 100 %", func(t *testing.T) {
		t.Parallel()
		// It takes a few rounds to see that this says nothing.
		got := schedule(t, one(100), true)
		if late := len(want) - len(got); late < 0 || late > 12 {
			t.Errorf("there were %d runs, and %d without anybody looking", len(got), len(want))
		}
	})
}

// A switch that's always at 60 % is read like any other, only gently. People hear that once, however much its CPU goes up and down.
func TestAlwaysBusy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		first := 60.0
		b, list, all := hive(t, 2, func() *laden {
			l := &laden{idle: []float64{first}, read: first + 10, delay: 200 * time.Millisecond, rows: 1000}
			first = 20
			return l
		})
		b.apply(1, list...)
		said := map[string][]string{}
		for minute := range 6 * 60 {
			// Between 48 and 72 %, for minutes at a time.
			all[0].set(func(l *laden) { l.idle = []float64{60 + 12*math.Sin(float64(minute)/7)} })
			time.Sleep(time.Minute)
			for _, d := range list {
				var now []string
				for _, m := range b.health(d.ID).Methods {
					if m.Less != "" {
						t.Fatalf("after %d minutes, %s is read less: %q", minute, d.ID, m.Less)
					}
					if m.Note != "" {
						now = append(now, short(m.Method)+": "+m.Note)
					}
				}
				says := strings.Join(now, "; ")
				if n := len(said[d.ID]); n == 0 && says != "" || n > 0 && said[d.ID][n-1] != says {
					said[d.ID] = append(said[d.ID], says)
				}
			}
		}
		if got := said["sw-0"]; len(got) != 1 || got[0] != "system: "+alwaysBusy {
			t.Errorf("people hear %q", got)
		}
		if got := said["sw-1"]; len(got) != 0 {
			t.Errorf("about the idle one, people hear %q", got)
		}
		results := b.taken()
		for _, r := range results {
			if !r.Snapshot.Header.Complete {
				t.Errorf("a table isn't whole: %v", r.Snapshot.Header)
			}
		}
		// It's read as often as any other. The pauses only move the next reading.
		runs, last := map[string]map[envelopev1.Method]int{"sw-0": {}, "sw-1": {}}, map[envelopev1.Method]*envelopev1.SnapshotHeader{}
		for _, r := range results {
			h := r.Snapshot.Header
			id := h.Target.GetDevice().InfrastructureDeviceId
			runs[id][h.Method]++
			if id != "sw-0" {
				continue
			}
			if was := last[h.Method]; was != nil {
				at := was.StartedAt.AsTime()
				// While the CPU is busier than usual, a table comes a round later.
				most := 2*b.interval(id, h.Method) + time.Minute + was.CompletedAt.AsTime().Sub(at)
				if gap := h.StartedAt.AsTime().Sub(at); gap > most {
					t.Errorf("%s was read %v after the last time, and not within %v", short(h.Method), gap, most)
				}
			}
			last[h.Method] = h
		}
		for m, n := range runs["sw-1"] {
			got := runs["sw-0"][m]
			if got < n-1-n/10 {
				t.Errorf("%s was read %d times, and %d times on the idle one", short(m), got, n)
			}
		}
		t.Logf("how often each was read: %v", runs)
		// The pauses are as long as an answer takes. The first rounds are left out, because nobody knows yet what's usual.
		for i, d := range list {
			var last time.Time
			pauses, soon := 0, 0
			for _, q := range b.agents[d.ID].Requests() {
				if q.PDU != snmptest.GetBulk || !q.OIDs[0].HasPrefix(dot1qTpFdbTable.entry) || time.Since(q.At) > 5*time.Hour {
					continue
				}
				if gap := q.At.Sub(last); !last.IsZero() && gap < 5*time.Second {
					if pauses++; gap < 390*time.Millisecond {
						soon++
					}
				}
				last = q.At
			}
			if pauses < 100 || i == 0 && soon > 0 || i == 1 && soon != pauses {
				t.Errorf("%s: of %d requests in a row, %d came right after the answer", d.ID, pauses, soon)
			}
		}
	})
}

// A switch that gets busy for a reason of its own has its tables put off, at most twice in a row. No table gets older than three rounds.
func TestBusyByItself(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, all := hive(t, 1, func() *laden { return &laden{idle: []float64{20}} })
		b.apply(1, list...)
		time.Sleep(6 * time.Hour)
		b.taken()
		all[0].set(func(l *laden) { l.idle = []float64{85} })
		time.Sleep(20 * time.Minute)
		if n := len(b.taken()); n > 8 {
			t.Errorf("%d runs in the first 20 minutes, as if it weren't busy", n)
		}
		time.Sleep(7 * 24 * time.Hour)
		last := map[envelopev1.Method]time.Time{}
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			at := h.StartedAt.AsTime()
			if before, ok := last[h.Method]; ok && at.Sub(before) > 3*b.interval("sw-0", h.Method)+2*time.Minute {
				t.Errorf("%s wasn't read for %v", short(h.Method), at.Sub(before))
			}
			last[h.Method] = at
			if wasCut(r) {
				t.Errorf("a run was cut off: %v", h)
			}
		}
		if len(last) != 6 || b.less("sw-0") != "" {
			t.Errorf("it reads %d tables, and people hear %q", len(last), b.less("sw-0"))
		}
	})
}

func (b *bench) interval(id string, m envelopev1.Method) time.Duration {
	b.Poller.mu.Lock()
	defer b.Poller.mu.Unlock()
	d := b.devices[id]
	d.mu.Lock()
	defer d.mu.Unlock()
	every := d.interval(m)
	if j := d.jobs[m]; j != nil && !j.health.Finished.IsZero() && slices.ContainsFunc(j.health.Errors, func(e *envelopev1.SnapshotError) bool {
		return e.Code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED
	}) {
		every = max(every, rarely)
	}
	return every
}

// Reading makes the CPU busy: the table is cut off, then it waits, and what the switch is goes on being read. The others don't notice.
func TestReadingMakesItBusy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, all := hive(t, 2, heavy(20))
		b.apply(1, list...)
		time.Sleep(2 * time.Hour)
		if less := b.less("sw-0"); less != "" {
			t.Fatalf("people hear %q before anything is wrong", less)
		}
		b.taken()
		all[0].set(func(l *laden) { l.read = 100 })
		time.Sleep(50 * time.Minute)
		var cut []string
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if !wasCut(r) {
				continue
			}
			cut = append(cut, h.Target.GetDevice().InfrastructureDeviceId)
			if h.Complete || strings.Contains(errorsOf(r.Snapshot), "TIMEOUT") {
				t.Errorf("a table that was cut off is taken for whole, or the switch for silent: %v", h)
			}
			if took := h.CompletedAt.AsTime().Sub(h.StartedAt.AsTime()); took > 3*time.Minute {
				t.Errorf("it took %v until it was cut off", took)
			}
		}
		if len(cut) != 2 || slices.Contains(cut, "sw-1") {
			t.Errorf("cut off were %q, want two of sw-0", cut)
		}
		if less := b.less("sw-0"); !strings.HasPrefix(less, "Read less for now: its CPU went from 20 to ") || !strings.Contains(less, " % while its MAC table") || !strings.HasSuffix(less, " was read. It's tried again after an hour") {
			t.Errorf("people hear %q", less)
		}
		// Everything waits but what it is, for an hour, and then twice as long.
		began := time.Now()
		time.Sleep(20 * time.Minute)
		quiet, others, asked := map[string]int{}, 0, began
		for _, r := range b.taken() {
			if h := r.Snapshot.Header; h.Target.GetDevice().InfrastructureDeviceId == "sw-0" {
				quiet[short(h.Method)]++
				// An ordinary reading, because only that tells the center that the switch is there and still has its address.
				if at := h.StartedAt.AsTime(); !h.Complete || r.Snapshot.GetSnmpSystem().GetSysName() == "" || at.Sub(asked) > inPause+time.Minute {
					t.Errorf("in the pause, the center gets %v after %v", h, at.Sub(asked))
				} else {
					asked = at
				}
			} else {
				others++
			}
		}
		if len(quiet) != 1 || quiet["system"] < 1 || quiet["system"] > 3 || others < 5 {
			t.Errorf("in 20 minutes of the pause, it read %v there, and %d elsewhere", quiet, others)
		}
		if f := b.health("sw-0").Failure; f != nil {
			t.Errorf("it's called broken: %v", f)
		}
		// It's better by itself.
		all[0].set(func(l *laden) { l.read = 20 })
		time.Sleep(6 * time.Hour)
		if less := b.less("sw-0"); less != "" {
			t.Errorf("after %v, people still hear %q", time.Since(began), less)
		}
		b.taken()
		time.Sleep(time.Hour)
		if n, m := len(b.runs(b.peek(), "sw-0")), len(b.runs(b.peek(), "sw-1")); n < m-3 {
			t.Errorf("it's read %d times an hour then, and the other one %d times", n, m)
		}
	})
}

// A table that takes too long is cut off if the answers are slow, and not because it's large. In the end, each arrives: the center only
// takes a whole one.
func TestTooSlow(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		of     *laden
		faults []snmptest.Fault
		cut    bool
		within time.Duration // until it has arrived, after it was cut off for the first time if it was
		why    string
	}{
		"slow":              {of: &laden{delay: time.Second, rows: 6000}, cut: true, within: 4*time.Hour + 30*time.Minute, why: " took longer than "},
		"a minute":          {of: &laden{delay: 300 * time.Millisecond, rows: 2500}, cut: true, within: 20 * time.Minute, why: " took longer than "},
		"it loses answers":  {of: &laden{delay: 10 * time.Millisecond, rows: 1500}, faults: []snmptest.Fault{snmptest.Lossy(5)}, cut: true, within: 5 * time.Hour, why: " took longer than "},
		"large and fast":    {of: &laden{delay: 200 * time.Millisecond, rows: 6000}, within: 10 * time.Minute},
		"it busies the CPU": {of: &laden{delay: 200 * time.Millisecond, rows: 6000, idle: []float64{48}, read: 100, duty: true}, cut: true, within: 4 * time.Hour, why: "its CPU went from "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, list, all := hive(t, 1, func() *laden {
					l := &laden{idle: c.of.idle, read: c.of.read, duty: c.of.duty, delay: c.of.delay, rows: c.of.rows, quiet: c.of.idle == nil}
					if l.quiet {
						l.idle = []float64{5}
					}
					return l
				})
				b.agents["sw-0"].SetFaults(append([]snmptest.Fault{all[0].fault}, c.faults...)...)
				b.apply(1, list...)
				var cut, arrived time.Time
				longest, said := time.Duration(0), ""
				for range 60 {
					time.Sleep(10 * time.Minute)
					said = cmp.Or(said, b.less("sw-0"))
					for _, r := range b.taken() {
						h := r.Snapshot.Header
						at := h.CompletedAt.AsTime()
						if h.Method != fdbMethod {
							continue
						}
						longest = max(longest, at.Sub(h.StartedAt.AsTime()))
						if wasCut(r) && cut.IsZero() {
							cut, arrived = at, time.Time{}
						}
						if h.Complete && arrived.IsZero() {
							arrived = at
						}
					}
				}
				from := b.started
				if !cut.IsZero() {
					from = cut
				}
				if cut.IsZero() == c.cut || !c.cut && longest < tableTime {
					t.Errorf("it was cut off at %v, and the longest took %v", cut, longest)
				}
				if arrived.IsZero() || arrived.Sub(from) > c.within {
					t.Errorf("it arrived at %v, and not within %v after %v", arrived, c.within, from)
				}
				if (said != "") != c.cut || !strings.Contains(said, c.why) {
					t.Errorf("people hear %q", said)
				}
				if f := b.health("sw-0").Failure; f != nil {
					t.Errorf("it's called broken: %v", f)
				}
			})
		})
	}
}

// If several get busy at the same time, it may be the eye: it lets all of them be for a while, and then reads one at a time. Nobody has to
// do anything about it.
func TestSeveralAtOnce(t *testing.T) {
	t.Parallel()
	for name, restarts := range map[string]bool{"": false, "and the eye restarts": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			severalAtOnce(t, restarts)
		})
	}
}

func severalAtOnce(t *testing.T, restarts bool) {
	synctest.Test(t, func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "switches.json")
		b, list, all := hive(t, 6, heavy(20))
		b.recall(state)
		b.apply(1, list...)
		time.Sleep(time.Hour)
		b.taken()
		for _, l := range all[:3] {
			l.set(func(l *laden) { l.read = 100 })
		}
		for range 90 {
			if time.Sleep(time.Minute); !b.load.calmUntil().IsZero() {
				break
			}
		}
		calm := b.load.calmUntil()
		if calm.IsZero() {
			t.Fatal("nobody noticed")
		}
		if restarts {
			b.Stop()
			b, list, all = hive(t, 6, heavy(20))
			b.recall(state)
			if got := b.load.calmUntil(); !got.Equal(calm) {
				t.Errorf("after a restart, it waits until %v and not until %v", got, calm)
			}
			b.apply(1, list...)
		}
		for _, l := range all {
			l.set(func(l *laden) { l.read = 20 })
		}
		time.Sleep(time.Until(calm) + time.Hour)
		var before *envelopev1.SnapshotHeader
		after := 0
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			at := h.StartedAt.AsTime()
			if short(h.Method) != "system" && at.After(calm.Add(-calmFor+time.Minute)) && at.Before(calm) {
				t.Errorf("%s was read during the calm", short(h.Method))
			}
			if at.Before(calm) || short(h.Method) == "system" {
				continue
			}
			after++
			if before != nil && at.Before(before.CompletedAt.AsTime().Add(-time.Second)) && h.Target.GetDevice().InfrastructureDeviceId != before.Target.GetDevice().InfrastructureDeviceId {
				t.Errorf("two switches were read at the same time after it")
			}
			before = h
		}
		// Nobody is taken for silent meanwhile, however long the line is.
		for _, d := range list {
			if f := b.health(d.ID).Failure; f != nil {
				t.Errorf("%s is called broken: %v", d.ID, f)
			}
		}
		if after < 30 {
			t.Errorf("only %d runs in the hour after it", after)
		}
	})
}

// A pause outlives a restart of the eye, and a person can have it read all the same.
func TestPauseAndRestart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "switches.json")
		of := heavy(100)
		b, list, _ := hive(t, 1, of)
		b.holds = openHolds(state)
		b.apply(1, list...)
		time.Sleep(70 * time.Minute)
		if !strings.Contains(b.less("sw-0"), "tried again") {
			t.Fatalf("it doesn't wait: %q", b.less("sw-0"))
		}
		b.Stop()

		b, list, all := hive(t, 1, of)
		b.holds = openHolds(state)
		b.apply(1, list...)
		time.Sleep(5 * time.Minute)
		for _, r := range b.taken() {
			if m := short(r.Snapshot.Header.Method); m != "system" {
				t.Errorf("after a restart, %s is read during the pause", m)
			}
		}
		all[0].set(func(l *laden) { l.read = 20 })
		if _, _, err := b.PollNow("sw-0", envelopev1.Method_METHOD_SNMP_FDB); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Minute)
		if got := b.runs(b.taken(), "sw-0"); !slices.ContainsFunc(got, func(s string) bool { return strings.HasSuffix(s, " fdb") }) {
			t.Errorf("a person wanted it read, and it did %v", got)
		}
	})
}

func (b *bench) peek() []Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.results)
}

// What looks like reading, and isn't. None of it counts against the switch, and nobody hears of it.
func TestSomethingElse(t *testing.T) {
	t.Parallel()
	usually := map[string]float64{"the master, from 85 %": 85, "the master, from 95 %": 95} // and else it's 20
	for name, happens := range map[string]func(b *bench, l *laden){
		// It gets busy while a table is read, so that this is cut off.
		"the master, from 85 %": func(b *bench, l *laden) {
			began := false
			for quiet := 0; !began && quiet < 40*60; { // it comes about every 17 minutes
				time.Sleep(time.Second)
				l.set(func(l *laden) {
					if time.Since(l.table) > 2*time.Second {
						quiet++
					} else if began = quiet >= 10; !began {
						quiet = 0 // it had begun before
					}
				})
			}
			if !began {
				b.t.Fatal("no table has begun")
			}
			l.set(func(l *laden) { l.idle[0] = 98 })
			for range 25 { // it could be forgiven by the end
				time.Sleep(time.Minute)
				if less := b.less("sw-0"); less != "" {
					b.t.Fatalf("people hear %q", less)
				}
			}
			if !slices.ContainsFunc(b.peek(), wasCut) {
				b.t.Fatal("nothing was cut off, so this shows nothing")
			}
			l.set(func(l *laden) { l.idle[0] = 85 })
		},
		"the master, from 95 %": func(_ *bench, l *laden) {
			l.set(func(l *laden) { l.idle[0] = 100 })
			time.Sleep(25 * time.Minute)
			l.set(func(l *laden) { l.idle[0] = 95 })
		},
		// Another member of the stack gets busy by itself. Below the limit, that's nobody's business, and above it, it stays busy.
		"another member": func(_ *bench, l *laden) { l.set(func(l *laden) { l.idle[1] = 60 }) },
		"another member, and more": func(_ *bench, l *laden) {
			l.set(func(l *laden) { l.idle[1] = 100 })
		},
		"the master, for a reason of its own": func(_ *bench, l *laden) {
			l.set(func(l *laden) { l.idle[0] = 100 })
			time.Sleep(25 * time.Minute)
			l.set(func(l *laden) { l.idle[0] = 20 })
		},
		// The master fails, and another one takes over: silence for half a minute in the middle of the table, and then other slots are busy.
		"another master": func(b *bench, l *laden) {
			silent := silentFor(30*time.Second, dot1qTpFdbTable.entry.String())
			b.agents["sw-0"].SetFaults(func(q snmptest.Request, r *snmptest.Reply) {
				l.fault(q, r)
				if silent(q, r); r.Silent {
					l.set(func(l *laden) { l.idle[1], l.read = 90, 100 })
				}
			})
			time.Sleep(8 * time.Minute)
			l.set(func(l *laden) { l.idle[1], l.read = 10, 20 })
			b.agents["sw-0"].SetFaults(l.fault)
		},
		"it has just started": func(b *bench, l *laden) {
			v := recorded(b.t, "access-switch")
			v[""].Set(sysUpTime.String(), snmptest.Ticks(3000))
			b.agents["sw-0"].SetViews(v)
			l.set(func(l *laden) { l.idle[0] = 90 })
			time.Sleep(4 * time.Minute)
			l.set(func(l *laden) { l.idle[0] = 20 })
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, list, all := hive(t, 1, func() *laden {
					return &laden{idle: []float64{cmp.Or(usually[name], 20), 10}, read: 25, delay: 200 * time.Millisecond, rows: 6000}
				})
				b.apply(1, list...)
				time.Sleep(3 * time.Hour)
				b.taken()
				happens(b, all[0])
				for range 12 {
					time.Sleep(10 * time.Minute)
					if less := b.less("sw-0"); less != "" {
						t.Fatalf("people hear %q", less)
					}
				}
				seen := map[string]bool{}
				for _, r := range b.taken() {
					seen[short(r.Snapshot.Header.Method)] = seen[short(r.Snapshot.Header.Method)] || r.Snapshot.Header.Complete
				}
				if !seen["fdb"] || !seen["interfaces"] || !seen["lldp"] {
					t.Errorf("only %v were read to the end in two hours", seen)
				}
			})
		})
	}
}

// Another member that's always busy doesn't hide that reading is too much for the master.
func TestABusyMemberHidesNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, _ := hive(t, 1, func() *laden {
			return &laden{idle: []float64{10, 75}, read: 100, delay: 200 * time.Millisecond, rows: 6000}
		})
		b.apply(1, list...)
		time.Sleep(3 * time.Hour)
		if less := b.less("sw-0"); !strings.Contains(less, "its CPU went from 10 to ") {
			t.Errorf("people hear %q", less)
		}
	})
}

// A switch that doesn't even answer how busy it is may be in trouble. So it's asked again at the next table, and not only after a day.
func TestLooksAgain(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*laden, bool){
		"silent":      func(l *laden, on bool) { l.mute = on },
		"not yet":     func(l *laden, on bool) { l.notYet = on },
		"none, once?": func(l *laden, on bool) { l.quiet = on },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, list, all := hive(t, 1, heavy(20))
				b.apply(1, list...)
				time.Sleep(time.Hour + 4*time.Minute)
				all[0].set(func(l *laden) { change(l, true) })
				if wait := 10 * time.Minute; name == "none, once?" {
					time.Sleep(2 * time.Minute) // one look at the most
				} else {
					time.Sleep(wait)
				}
				all[0].set(func(l *laden) { change(l, false); l.read = 100 })
				time.Sleep(2 * time.Hour)
				if b.less("sw-0") == "" {
					t.Error("nobody has noticed")
				}
			})
		})
	}
}

// After a table was too much, it's read with pauses, as long as the last answer took. It has as many rows as ever.
func TestGently(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, _ := hive(t, 1, heavy(20))
		b.apply(1, list...)
		time.Sleep(30 * time.Minute)
		b.holds.strained("sw-0", envelopev1.Method_METHOD_SNMP_FDB, "it was too much", false)
		from := time.Now()
		time.Sleep(12 * time.Minute)
		var before *snmptest.Request
		pauses, rows := 0, 0
		for _, q := range b.agents["sw-0"].Requests() {
			if q.At.Before(from) || q.PDU != snmptest.GetBulk || !q.OIDs[0].HasPrefix(dot1qTpFdbTable.entry) {
				continue
			}
			rows = max(rows, q.MaxRepetitions)
			if before != nil && q.At.Sub(before.At) < 5*time.Second {
				if pause := q.At.Sub(before.At) - 200*time.Millisecond; pause < 190*time.Millisecond {
					t.Fatalf("there's a pause of %v", pause)
				}
				pauses++
			}
			before = &q
		}
		if pauses < 100 || rows != DefaultMaxRepetitions {
			t.Errorf("there were %d pauses, and at most %d rows at once", pauses, rows)
		}
	})
}

// A table that only goes well as long as it's read gently is read gently for longer each time. It isn't cut off every few readings.
func TestForgivenAndAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := openHolds("")
		const m = envelopev1.Method_METHOD_SNMP_FDB
		well := func() {
			for range goodAgain {
				if !h.of("sw", m).gentle() {
					t.Error("it isn't read gently before it's forgiven")
				}
				h.end("sw", m, wentWell)
			}
		}
		h.strained("sw", m, "too much", true)
		if well(); h.of("sw", m).gentle() {
			t.Error("it's read gently after it was forgiven the first time")
		}
		for i, days := range []int{1, 2, 4} {
			time.Sleep(time.Hour)
			h.strained("sw", m, "too much", true)
			well()
			time.Sleep(time.Duration(days)*24*time.Hour - time.Hour)
			if !h.of("sw", m).gentle() {
				t.Errorf("it's too soon after time %d", i+2)
			}
			h.end("sw", m, brokeOff)
			if time.Sleep(2 * time.Hour); h.of("sw", m).gentle() {
				t.Errorf("it's still read gently %d days after time %d", days, i+2)
			}
			h.runs[holdKey("sw", m)].Forgiven = time.Now()
		}
	})
}

// EXOS has a momentary value for the whole switch beside the averages of its slots. That one jumps, so nobody asks for it.
func TestNeverTheMomentaryValue(t *testing.T) {
	t.Parallel()
	momentary := oid.MustParse("1.3.6.1.4.1.1916.1.32.1.2.0")
	if slices.ContainsFunc(slices.Concat(extremeLoad, ciscoLoad, hostLoad), func(o oid.OID) bool { return oid.Compare(o, momentary) == 0 }) {
		t.Error("it's asked for")
	}
}

// A restart doesn't shorten recovery or turn a successful large run into an interrupted one.
func TestRecoveryAcrossRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "switches.json")
	h := openHolds(path)
	h.strained("sw", fdbMethod, "too much", true)
	for i := 1; i <= goodAgain; i++ {
		h.end("sw", fdbMethod, wentWell)
		if got := openHolds(path).of("sw", fdbMethod).gentle(); got != (i < goodAgain) {
			t.Errorf("after %d successful runs and a restart, gentle = %t", i, got)
		}
	}
	h.begin("sw", fdbMethod)
	h.end("sw", fdbMethod, wentWell)
	if got := openHolds(path).of("sw", fdbMethod); got.Failures != 0 || !got.Until.IsZero() {
		t.Errorf("a successful large run was counted as a failure after restart: %+v", got)
	}
}

// Somebody changes the passphrase on a switch. The eye doesn't send the old one any more often because it looks at the CPU: whoever keeps
// trying can lock an account.
func TestARefusedLoginGoesOutOnce(t *testing.T) {
	t.Parallel()
	wrong := func(watched, quiet bool) (n int) {
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 0)
			b.opts.unwatched = !watched
			d := overV3(b.add("sw", "access-switch"))
			v := recorded(t, "access-switch")
			v[""].Set(hostLoad[0].String(), snmptest.Int(5))
			b.agents["sw"].SetViews(v)
			b.apply(1, d)
			time.Sleep(2*time.Hour + time.Minute)
			_, other := changedUser(false)
			b.agents["sw"].SetLogin("", quiet, other)
			time.Sleep(time.Hour)
			if n = len(b.agents["sw"].Wrong()); b.health("sw").Failure == nil || !quiet && b.health("sw").Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
				t.Errorf("it isn't said that the login is refused: %v", b.health("sw").Failure)
			}
		})
		return n
	}
	for _, quiet := range []bool{false, true} { // whether a wrong login is met with silence
		before, now := wrong(false, quiet), wrong(true, quiet)
		if before == 0 || now > before {
			t.Errorf("quiet = %t: the switch sees %d wrong tries in the first hour, and %d if nobody looks at the CPU", quiet, now, before)
		}
	}
}

// Somebody wants a switch read now, and that's too much for it. Nothing else begins until it's clear whether it was that, even if they ask
// again.
func TestNowAfterACut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, all := hive(t, 1, heavy(20))
		b.apply(1, list...)
		time.Sleep(2 * time.Hour)
		all[0].set(func(l *laden) { l.read = 100 })
		b.taken()
		if _, _, err := b.PollNow("sw-0"); err != nil {
			t.Fatal(err)
		}
		var cut time.Time
		for range 600 {
			time.Sleep(time.Second)
			if i := slices.IndexFunc(b.peek(), wasCut); i >= 0 {
				cut = b.peek()[i].Snapshot.Header.CompletedAt.AsTime()
				break
			}
		}
		if cut.IsZero() {
			t.Fatal("nothing was cut off")
		}
		time.Sleep(5 * time.Second)
		if _, _, err := b.PollNow("sw-0"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Minute)
		after := 0
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if at := h.StartedAt.AsTime(); short(h.Method) == "system" || at.Before(cut) {
				continue
			} else if after++; at.Before(cut.Add(lookAfter)) {
				t.Errorf("%s was read %v after that", short(h.Method), at.Sub(cut))
			}
		}
		if after == 0 {
			t.Error("nothing was read after that, though somebody wanted it")
		}
		if less := b.less("sw-0"); less == "" {
			t.Error("it was taken for something else")
		}
	})
}

// Somebody wants everything read now, right after several switches got busy. That waits like the rest, and then it's one switch at a time.
// A single switch that they want doesn't wait.
func TestEverythingNowInTheCalm(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, _ := hive(t, 3, func() *laden { return &laden{idle: []float64{5}, delay: 200 * time.Millisecond, rows: 1000} })
		b.apply(1, list...)
		time.Sleep(3*time.Hour + time.Minute)
		calm := time.Now().Add(calmFor)
		b.load.mu.Lock()
		b.load.calm = calm
		b.load.mu.Unlock()
		time.Sleep(time.Minute) // for what has begun before that
		b.taken()
		if started, already := b.PollAll(); started+already != 18 {
			t.Errorf("it has %d and %d tables read", started, already)
		}
		time.Sleep(5 * time.Minute)
		for _, r := range b.taken() {
			if short(r.Snapshot.Header.Method) != "system" {
				t.Errorf("%s was read in the calm", short(r.Snapshot.Header.Method))
			}
		}
		if _, _, err := b.PollNow("sw-1", fdbMethod); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if got := b.runs(b.taken(), "sw-1"); len(got) != 1 || !strings.HasSuffix(got[0], " fdb") {
			t.Errorf("of the one that somebody wants, it reads %v", got)
		}
		time.Sleep(10 * time.Minute)
		read := map[string]bool{}
		var before *envelopev1.SnapshotHeader
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			id := h.Target.GetDevice().InfrastructureDeviceId
			if short(h.Method) == "system" {
				continue
			}
			read[id+short(h.Method)] = true
			if before != nil && before.Target.GetDevice().InfrastructureDeviceId != id && h.StartedAt.AsTime().Before(before.CompletedAt.AsTime()) {
				t.Errorf("two switches were read at the same time")
			}
			before = h
		}
		if len(read) != 15 {
			t.Errorf("after the calm, it reads only %v", read)
		}
	})
}

// A member of a stack that wasn't there when the stack was asked for the first time is looked at within a day, and right after a restart.
func TestAMemberThatComesBack(t *testing.T) {
	t.Parallel()
	for name, restarts := range map[string]bool{"by itself": false, "with a restart": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, list, all := hive(t, 1, func() *laden { return &laden{idle: []float64{20, 10}, shown: 1} })
				l := all[0]
				l.started = time.Now().Add(-time.Hour)
				asked := func() int {
					l.mu.Lock()
					defer l.mu.Unlock()
					return l.names
				}
				b.apply(1, list...)
				time.Sleep(3 * time.Hour)
				if n := asked(); n != 1 {
					t.Fatalf("it's asked for %d slots, and has one", n)
				}
				within := 25 * time.Hour
				if restarts {
					l.set(func(l *laden) { l.started = time.Now() })
					time.Sleep(6 * time.Minute) // the other one takes a while
					within = time.Hour
				}
				l.set(func(l *laden) { l.shown = 0 })
				time.Sleep(within)
				if n := asked(); n != 2 {
					t.Errorf("after %v, it's asked for %d slots, and has two", within, n)
				}
				// One that's away for a while is asked for all the same.
				l.set(func(l *laden) { l.shown = 1 })
				time.Sleep(time.Hour)
				if n := asked(); n != 2 {
					t.Errorf("while one is away, it's asked for %d slots", n)
				}
			})
		})
	}
}

// A restart of the eye doesn't end a wait, and what's long over is forgotten.
func TestWhatARestartRemembers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "switches.json")
		h := openHolds(path)
		until, _, _ := h.strained("sw-0", fdbMethod, "too much", true)
		if wait := time.Until(until); wait != afterCut {
			t.Errorf("after the first time, it waits %v", wait)
		}
		h = openHolds(path)
		if got := h.of("sw-0", fdbMethod).Until; !got.Equal(until) {
			t.Errorf("after a restart, it waits until %v and not until %v", got, until)
		}
		if calm, busy := h.lately(); !calm.IsZero() || len(busy) != 1 || busy["sw-0"].IsZero() {
			t.Errorf("after a restart, %v were busy, and nothing begins before %v", busy, calm)
		}
		calm := time.Now().Add(calmFor)
		h.calmDown(calm)
		time.Sleep(calmFor + oneByOne - time.Minute)
		if got, busy := openHolds(path).lately(); !got.Equal(calm) || len(busy) != 0 {
			t.Errorf("in the hour after it, the calm was until %v, and %v were busy", got, busy)
		}
		time.Sleep(2 * time.Minute)
		if got, _ := openHolds(path).lately(); !got.IsZero() {
			t.Errorf("after that hour, the calm was until %v", got)
		}
		// That a table takes its time counts for as long as anybody reads it.
		h = openHolds(path)
		h.strained("sw-1", fdbMethod, "too slow", false)
		for range goodAgain {
			h.end("sw-1", fdbMethod, wentWell)
		}
		time.Sleep(slowFor - time.Hour)
		if got := openHolds(path).of("sw-1", fdbMethod); got.Slow != 1 || got.gentle() {
			t.Errorf("weeks later, a slow table is %+v", got)
		}
		time.Sleep(2 * time.Hour)
		if got := openHolds(path).of("sw-1", fdbMethod).Slow; got != 0 {
			t.Errorf("after %v, it was still slow %d times", slowFor, got)
		}
	})
}

// A switch that's often in trouble says nothing about the eye. Only the first time in a day counts.
func TestOnlyTheFirstTimeCounts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := openHolds("")
		strained := func(m envelopev1.Method, busy, want bool) {
			t.Helper()
			if _, _, first := h.strained("sw", m, "too much", busy); first != want {
				t.Errorf("first = %t", first)
			}
		}
		const ports = envelopev1.Method_METHOD_SNMP_INTERFACES
		strained(fdbMethod, false, false) // it was only slow
		strained(fdbMethod, true, true)
		time.Sleep(time.Hour)
		strained(ports, true, false)
		for range 3 { // the same every night
			time.Sleep(23 * time.Hour)
			strained(fdbMethod, true, false)
		}
		for range goodAgain {
			h.end("sw", fdbMethod, wentWell)
		}
		time.Sleep(23 * time.Hour)
		strained(fdbMethod, true, false)
		time.Sleep(25 * time.Hour)
		strained(fdbMethod, true, true)
		if _, _, first := h.strained("sw-2", fdbMethod, "too much", true); !first {
			t.Error("another one doesn't count")
		}
	})
}

// MikroTik says how busy it is at that moment. A single peak is nothing, and neither is one core after the other. Two in a row are something.
func TestMomentaryValues(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		now func(slot int, reading bool, look int) float64
		cut bool
	}{
		"a peak now and then": {func(_ int, _ bool, look int) float64 { return []float64{20, 85}[look%2] }, false},
		"by turns":            {func(slot int, _ bool, look int) float64 { return []float64{20, 85}[(look+slot)%2] }, false},
		"it stays":            {func(_ int, reading bool, _ int) float64 { return map[bool]float64{true: 85, false: 20}[reading] }, true},
		"nothing is left":     {func(_ int, _ bool, look int) float64 { return []float64{20, 96}[look%2] }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				look := 0
				b, list, _ := hive(t, 1, func() *laden {
					l := heavy(20)()
					l.idle = []float64{20, 20}
					l.now = func(slot int, reading bool) float64 {
						if slot == 0 {
							look++
						}
						return c.now(slot, reading, look)
					}
					return l
				})
				v := ladenSwitch(t, 6000)
				v[""].Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.14988.1"))
				b.agents["sw-0"].SetViews(v)
				b.apply(1, list...)
				time.Sleep(3 * time.Hour)
				if cut := slices.ContainsFunc(b.taken(), wasCut); cut != c.cut {
					t.Errorf("cut off = %t", cut)
				}
			})
		})
	}
}

// Each maker has the average of the last minute in a place of its own, among others that look like it.
func TestWhereTheLoadIs(t *testing.T) {
	t.Parallel()
	str, num := snmptest.Str, snmptest.Gauge
	for name, c := range map[string]struct {
		maker uint32
		view  *snmptest.View
		want  []float64
	}{
		// EXTREME-SOFTWARE-MONITOR-MIB: the last 5, 10 and 30 seconds, 1, 5, 30 and 60 minutes, and the most ever. The value for the whole
		// switch is that of the moment.
		"EXOS": {penExtreme, snmptest.NewView().
			Row("1.3.6.1.4.1.1916.1.32.1.4.1", "1", snmptest.Columns{1: num(1), 5: str("91.5"), 6: str("92.5"), 7: str("93.5"), 8: str("41.5"), 9: str("95.5"), 10: str("96.5"), 11: str("97.5"), 12: str("98.5")}).
			Row("1.3.6.1.4.1.1916.1.32.1.4.1", "14", snmptest.Columns{1: num(14), 5: str("81.5"), 6: str("82.5"), 7: str("83.5"), 8: str("42.5"), 9: str("85.5"), 10: str("86.5"), 11: str("87.5"), 12: str("88.5")}).
			Set("1.3.6.1.4.1.1916.1.32.1.2.0", snmptest.Int(99)), []float64{41.5, 42.5}},
		// CISCO-PROCESS-MIB: 5 seconds, 1 and 5 minutes, first as they were before its revision.
		"Cisco": {penCisco, snmptest.NewView().
			Row("1.3.6.1.4.1.9.9.109.1.1.1.1", "1", snmptest.Columns{2: snmptest.Int(1), 3: num(93), 4: num(94), 5: num(95), 6: num(96), 7: num(41), 8: num(98)}), []float64{41}},
		// OLD-CISCO-CPU-MIB: 5 seconds, 1 and 5 minutes.
		"old Cisco": {penCisco, snmptest.NewView().Set("1.3.6.1.4.1.9.2.1.56.0", snmptest.Int(91)).
			Set("1.3.6.1.4.1.9.2.1.57.0", snmptest.Int(43)).Set("1.3.6.1.4.1.9.2.1.58.0", snmptest.Int(92)), []float64{43}},
		// HOST-RESOURCES-MIB has one, beside what kind of a processor it is.
		"others": {32473, snmptest.NewView().Row("1.3.6.1.2.1.25.3.3.1", "196608", snmptest.Columns{1: snmptest.OID("0.0"), 2: snmptest.Int(44)}), []float64{44}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.view.Set(sysUpTime.String(), snmptest.Ticks(100_000_000))
			s := open(t, testDevice(), testAgent(t, map[string]*snmptest.View{"": c.view}))
			s.limits.setEnterprise(c.maker)
			var m meter
			for range 2 { // the second time, only for what it has
				l, ok, err := s.load(t.Context(), &m, place{})
				got := slices.Sorted(maps.Values(l.loads))
				if !ok || err != nil || !slices.Equal(got, c.want) {
					t.Fatalf("it's %v busy, and not %v (%t, %v)", got, c.want, ok, err)
				}
			}
		})
	}
}

// Asking how the ports are doing is what's too much for a switch. That ends at once, and so does what would come after it. The list of ports
// is whole all the same, and no port has only some of its numbers.
func TestTooMuchInPortHealth(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, all := hive(t, 1, func() *laden { return &laden{idle: []float64{20}} })
		v := recorded(t, "access-switch")
		for p := range 200 {
			i := fmt.Sprint(1000 + p)
			port(v[""], 1000+p, 6, "Gi9/"+i)
			v[""].Row(ifTable.entry.String(), i, columns{14: snmptest.Counter(7), 20: snmptest.Counter(8)})
			powered(v[""], "9."+i, delivering, 3, 0)
		}
		b.agents["sw-0"].SetViews(v)
		var last time.Time // when it was asked for any of that
		isHealth := func(q snmptest.Request) bool {
			return slices.ContainsFunc(q.OIDs, func(o oid.OID) bool {
				return q.PDU == snmptest.Get && (o.HasPrefix(ifTable.entry.Append(14)) || o.HasPrefix(ifTable.entry.Append(20))) || o.HasPrefix(pethPsePortTable.entry)
			})
		}
		all[0].now = func(int, bool) float64 {
			if !last.IsZero() && time.Since(last) < 10*time.Second {
				return 90
			}
			return 20
		}
		b.agents["sw-0"].SetFaults(all[0].fault, func(q snmptest.Request, r *snmptest.Reply) {
			if isHealth(q) {
				all[0].set(func(*laden) { last = time.Now() })
				r.Delay += time.Second
			}
		})
		list[0].PortHealth = true
		b.apply(1, list...)
		var cut *envelopev1.SnapshotChunk
		for range 90 {
			time.Sleep(time.Minute)
			if b.holds.of("sw-0", interfaces).Strikes > 0 {
				break
			}
		}
		for _, r := range b.taken() {
			if h := r.Snapshot.Header; h.Method == interfaces {
				cut = r.Snapshot // the last one
			}
		}
		var asked time.Time
		all[0].set(func(*laden) { asked = last })
		if n := b.holds.of("sw-0", interfaces).Strikes; n != 1 || asked.IsZero() {
			t.Fatalf("it was too much %d times, and it was last asked at %v", n, asked)
		}
		if h := cut.Header; !h.Complete {
			t.Errorf("the list of ports isn't whole: %v", h.Errors)
		}
		some := 0
		for _, i := range cut.GetSnmpInterfaces().Interfaces {
			if (i.InErrors == nil) != (i.OutErrors == nil) {
				t.Errorf("port %d has only one of its numbers", i.IfIndex)
			} else if i.InErrors != nil {
				some++
			}
		}
		if some == 0 || some >= 200 {
			t.Errorf("%d ports have their numbers", some)
		}
		var from, to time.Time
		for _, q := range b.agents["sw-0"].Requests() {
			if !isHealth(q) {
				continue
			}
			if from.IsZero() {
				from = q.At
			}
			if to = q.At; q.OIDs[0].HasPrefix(pethPsePortTable.entry) {
				t.Error("it was asked for its power after that")
			}
		}
		if took := to.Sub(from); took > firstLookAt+5*time.Second {
			t.Errorf("it was asked for %v", took)
		}
	})
}

// Looking at the CPU is one more question that a switch could count as a wrong login. While somebody changes that, in the middle of a reading
// or right before one, there are no more of them than without it.
func TestLoginChangesWhileWatched(t *testing.T) {
	t.Parallel()
	for quiet, most := range map[bool]int{false: oldAnHour + newAnHour, true: inAReading + newAnHour} {
		for step := range 12 {
			t.Run(fmt.Sprintf("quiet %v, %d", quiet, step), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b, d, renewed := changing(t, false)
					b.opts.unwatched = false
					v := recorded(t, "access-switch")
					v[""].Set(hostLoad[0].String(), snmptest.Int(5))
					b.agents["sw"].SetViews(v)
					b.agents["sw"].SetFaults(snmptest.Slow(200 * time.Millisecond))
					b.apply(1, d)
					time.Sleep(90 * time.Minute)
					for range 6000 {
						if time.Sleep(100 * time.Millisecond); b.health("sw").Running {
							break
						}
					}
					time.Sleep(time.Duration(step) * 150 * time.Millisecond)
					b.agents["sw"].SetLogin("", quiet, renewed)
					time.Sleep(3 * time.Hour)
					if h := b.health("sw"); h.Failure != nil || !h.Change.Worked {
						t.Errorf("after the switch has it: %+v, change %+v", h, h.Change)
					}
					if n := mostAnHour(b.agents["sw"].Wrong()); n > most {
						t.Errorf("the switch saw %d wrong tries in an hour, want at most %d", n, most)
					}
				})
			})
		}
	}
}

// The CPU is to be looked at once more, and just then the device takes its new login, which the server keeps back. So none may be used. That
// look is dropped, and the eye goes on.
func TestNoLoginForTheLookAfter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, d, _ := changing(t, false)
		b.opts.unwatched = false
		d.Change = &Change{ID: "c1"}
		b.apply(1, d)
		time.Sleep(5 * time.Minute)
		b.Poller.mu.Lock()
		p := b.devices["sw"]
		b.Poller.mu.Unlock()
		b.ledger.tried("sw", "c1", time.Now(), time.Now(), nil)
		if _, _, err := p.inUse(); err == nil {
			t.Fatal("it still has a login, so this shows nothing")
		}
		p.mu.Lock()
		p.after = &aftermath{method: fdbMethod, strain: &strain{meter: &meter{}}, at: time.Now()}
		p.mu.Unlock()
		time.Sleep(3 * time.Hour)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.after != nil {
			t.Error("it still wants to look")
		}
	})
}

// The look after a table was cut off only counts if it comes in time. If the device couldn't be asked, its CPU has calmed down by then
// whatever it was.
func TestALateLookCountsForNothing(t *testing.T) {
	t.Parallel()
	for late, want := range map[time.Duration]int{0: 1, time.Hour: 0} {
		synctest.Test(t, func(t *testing.T) {
			b, list, _ := hive(t, 1, func() *laden { return &laden{idle: []float64{20}} })
			b.apply(1, list...)
			time.Sleep(2*time.Hour + time.Minute)
			b.Poller.mu.Lock()
			p := b.devices["sw-0"]
			b.Poller.mu.Unlock()
			slot := hostLoad[0].String()
			p.mu.Lock()
			p.after = &aftermath{method: fdbMethod, at: time.Now().Add(-late), strain: &strain{
				meter: &meter{}, slot: slot, before: loads{slot: 20}, load: 100, limit: mostLoad, cut: cutOff("it was too much"),
			}}
			p.mu.Unlock()
			p.wake <- struct{}{}
			for range 10 * 60 { // before it could be forgiven
				if time.Sleep(time.Second); b.holds.of("sw-0", fdbMethod).Strikes > 0 {
					break
				}
			}
			if n := b.holds.of("sw-0", fdbMethod).Strikes; n != want {
				t.Errorf("%v late, it counts %d times, want %d", late, n, want)
			}
		})
	}
}

// Cutting a table off can count for nothing, time after time: a switch that's silent about one column seems to have been away, and one that's
// always busy when it's read may be so by itself. The table arrives all the same.
func TestCutForNothing(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		of     func() *laden
		method envelopev1.Method
		faults []snmptest.Fault
	}{
		"silent about a column": {
			func() *laden { return &laden{idle: []float64{5}, quiet: true, delay: 300 * time.Millisecond} }, interfaces,
			[]snmptest.Fault{snmptest.SilentUnder(ifXTable.entry.Append(15).String())},
		},
		"busy by itself": {
			func() *laden {
				l := &laden{idle: []float64{85}, delay: 200 * time.Millisecond, rows: 6000}
				l.now = func(int, bool) float64 {
					if time.Since(l.table) < 150*time.Second {
						return 98
					}
					return 85
				}
				return l
			}, fdbMethod, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b, list, all := hive(t, 1, c.of)
				if c.method == interfaces {
					v := recorded(t, "access-switch")
					for p := range 1500 {
						i := fmt.Sprint(1000 + p)
						v[""].Row(ifTable.entry.String(), i, columns{2: snmptest.Str("Vlan" + i), 3: snmptest.Int(53), 4: snmptest.Int(1500), 5: snmptest.Gauge(1e9), 7: snmptest.Int(1), 8: snmptest.Int(1)})
						v[""].Row(ifXTable.entry.String(), i, columns{1: snmptest.Str("Vl" + i), 15: snmptest.Gauge(1000), 18: snmptest.Str("")})
					}
					b.agents["sw-0"].SetViews(v)
				}
				b.agents["sw-0"].SetFaults(append([]snmptest.Fault{all[0].fault}, c.faults...)...)
				b.apply(1, list...)
				last, longest, cut := time.Now(), time.Duration(0), 0
				for range 8 {
					time.Sleep(time.Hour)
					for _, r := range b.taken() {
						h := r.Snapshot.Header
						if h.Method != c.method {
							continue
						}
						if wasCut(r) {
							cut++
						}
						if h.Complete {
							longest, last = max(longest, h.CompletedAt.AsTime().Sub(last)), h.CompletedAt.AsTime()
						}
					}
				}
				if cut < forNothing {
					t.Fatalf("it was cut off %d times, so this shows nothing", cut)
				}
				if longest = max(longest, time.Since(last)); longest > 2*time.Hour {
					t.Errorf("there was no whole table for %v", longest)
				}
				if n := b.holds.of("sw-0", c.method).Strikes; n != 0 {
					t.Errorf("it counts %d times", n)
				}
			})
		})
	}
}

// A switch that only takes its table with long pauses gets those to the end, also if they take longer than a run otherwise may.
func TestLongPausesLast(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b, list, _ := hive(t, 1, func() *laden {
			return &laden{idle: []float64{48}, read: 100, duty: true, delay: 200 * time.Millisecond, rows: 12000}
		})
		for range 1 + longerPauses {
			b.holds.strained("sw-0", fdbMethod, "it was too much", true)
		}
		b.holds.runs[holdKey("sw-0", fdbMethod)].Until = time.Now()
		b.apply(1, list...)
		time.Sleep(2 * time.Hour)
		whole, longest := false, time.Duration(0)
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if h.Method != fdbMethod {
				continue
			}
			whole = whole || h.Complete
			longest = max(longest, h.CompletedAt.AsTime().Sub(h.StartedAt.AsTime()))
			if wasCut(r) {
				t.Error("it was cut off")
			}
		}
		if !whole || longest <= maxRun+5*time.Minute {
			t.Errorf("whole = %t, and it took %v", whole, longest)
		}
		var last time.Time
		shortest := time.Hour
		for _, q := range b.agents["sw-0"].Requests() {
			if q.PDU != snmptest.GetBulk || !q.OIDs[0].HasPrefix(dot1qTpFdbTable.entry) {
				continue
			}
			if !last.IsZero() {
				shortest = min(shortest, q.At.Sub(last))
			}
			last = q.At
		}
		if shortest < 1700*time.Millisecond { // an answer, and a pause that's eight times as long
			t.Errorf("there were only %v between two questions", shortest)
		}
	})
	for _, c := range []struct {
		longer       int
		paused, want time.Duration
	}{{3, maxRun, 8 * time.Second}, {2, maxRun, 4 * time.Second}, {3, longPauses, time.Second}, {1, maxRun - 1, 2 * time.Second}, {1, maxRun, time.Second}} {
		if got := (&strain{gentle: true, longer: c.longer, paused: c.paused, last: time.Second}).pause(); got != c.want {
			t.Errorf("doubled %d times, and after %v of them, a pause is %v, want %v", c.longer, c.paused, got, c.want)
		}
	}
}

// Cisco has a spanning tree for each VLAN, and little time for each. A port that's blocked in all of them is still shown as that if the switch
// is asked gently. If that's cut off in the middle, there's nothing about it, and not that nobody knows.
func TestSpanningTreesOfAStrainedCisco(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		states := func(v *view) *view {
			v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			return v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(2)})
		}
		ports := map[uint32]uint32{1: 10, 2: 20}
		v := states(basicSwitchView(map[uint32]string{10: "Gi1/0/1", 20: "Gi1/0/2"}, ports))
		v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:02:01")).Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
		v.Set("1.3.6.1.4.1.9.9.82.1.6.1.0", snmptest.Int(5)).Set(ciscoLoad[0].String(), snmptest.Gauge(99))
		views := map[string]*view{"": v}
		for _, vlan := range []string{"1", "10", "20", "30"} {
			v.Row("1.3.6.1.4.1.9.9.82.1.2.2.1", vlan, columns{2: snmptest.Int(1)})
			views["vlan-"+vlan] = states(basicSwitchView(nil, ports))
		}
		d := testDevice()
		d.Profile = ProfileCiscoIOS
		// read returns how long it took until VLAN 20 was asked about, if it was. The CPU is looked at once that much time has gone by.
		read := func(look time.Duration) (*envelopev1.SnapshotChunk, *session, time.Duration) {
			a := testAgent(t, views)
			a.SetFaults(snmptest.Slow(100 * time.Millisecond))
			s, began := open(t, d, a), time.Now()
			s.limits.setEnterprise(penCisco)
			s.rested = func(took time.Duration) { s.waited += took }
			s.began = began.Add(-firstLookAt)
			s.strain = &strain{
				what: "its list of ports", gentle: true, most: maxRun, limit: mostLoad, meter: &meter{},
				says: look > 0, before: loads{ciscoLoad[0].String(): 20}, looked: began.Add(look - lookEvery),
			}
			chunk, _ := s.read(t.Context(), interfaces, ciscoIOS{}, place{})
			for _, q := range a.Requests() {
				if q.Context == "vlan-20" {
					return chunk, s, q.At.Sub(began)
				}
			}
			return chunk, s, 0
		}
		chunk, _, at := read(0)
		rows := chunk.GetSnmpInterfaces()
		if one, two := stpPortState(rows, 1), stpPortState(rows, 2); one != envelopev1.StpPortState_STP_PORT_STATE_FORWARDING || two != envelopev1.StpPortState_STP_PORT_STATE_BLOCKING {
			t.Errorf("asked gently, its ports are %v and %v", one, two)
		}
		if at == 0 {
			t.Fatal("it wasn't asked about VLAN 20")
		}
		chunk, s, again := read(at - 150*time.Millisecond) // right before the pause before that
		if s.strain.cut == nil || again != 0 {
			t.Fatalf("it wasn't cut off right before VLAN 20: %v, %v", s.strain.cut, again)
		}
		rows = chunk.GetSnmpInterfaces()
		if !chunk.Header.Complete || len(rows.Interfaces) != 2 {
			t.Errorf("its list of ports isn't whole: %v", chunk.Header)
		}
		if len(rows.StpPorts) > 0 || rows.StpRootMac != nil || rows.GetStpMultipleTrees() {
			t.Errorf("after it was cut off, there's %v about its spanning trees", rows.StpPorts)
		}
	})
}
