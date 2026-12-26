package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
)

// fakeEngine takes some time for each run, and notes when it started.
type fakeEngine struct {
	start time.Time
	takes time.Duration

	mu      sync.Mutex
	runs    map[collect.Job]context.CancelFunc
	version uint64
	applied int
	log     []string
	refuse  error
	none    bool // there's no config
	// cuts says which runs the next config changes something for.
	cuts func(collect.Job) bool
	// result changes what a run says.
	result func(collect.Job, *envelopev1.SnapshotChunk)
	// more is how many runs of reverse DNS say that there's more to do, and names how long each takes.
	more   int
	names  time.Duration
	askErr error
}

func (e *fakeEngine) Apply(c collect.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.refuse != nil {
		return e.refuse
	}
	for job, cancel := range e.runs {
		if e.cuts != nil && e.cuts(job) {
			cancel()
		}
	}
	e.version = c.Version
	e.applied++
	return nil
}

func (e *fakeEngine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, cancel := range e.runs {
		cancel()
	}
}

func (e *fakeEngine) note(what string) {
	e.log = append(e.log, fmt.Sprintf("%v %s", time.Since(e.start), what))
}

func (e *fakeEngine) Run(ctx context.Context, job collect.Job) (*collect.Result, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.mu.Lock()
	version := e.version
	if e.none {
		e.mu.Unlock()
		return nil, collect.ErrNotConfigured
	}
	e.note(methodName(job.Method) + " " + job.Range + job.Interface)
	change := e.result
	if e.runs == nil {
		e.runs = map[collect.Job]context.CancelFunc{}
	}
	e.runs[job] = cancel
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		delete(e.runs, job)
	}()
	s := &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{Method: job.Method, Complete: true}, ChunkCount: 1}
	takes, more := e.takes, false
	if job.Method == reverseDNS {
		e.mu.Lock()
		takes, more = e.names, e.more > 0
		e.more--
		e.mu.Unlock()
	}
	select {
	case <-time.After(takes):
	case <-ctx.Done():
		s.Header.Complete = false
	}
	if !s.Header.Complete {
		s.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED}}
	}
	if change != nil {
		change(job, s)
	}
	return &collect.Result{ConfigVersion: version, Snapshot: s, More: more}, nil
}

func (e *fakeEngine) Ask(_ context.Context, iface string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.note("ask " + iface)
	return e.askErr
}

func (e *fakeEngine) Health() collect.Health { return collect.Health{} }

// take returns what has started since the last call.
func (e *fakeEngine) take() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	log := e.log
	e.log = nil
	return log
}

// stage is a runner with a fake engine and guard, inside a synctest bubble.
type stage struct {
	*runner
	engine *fakeEngine

	mu      sync.Mutex
	noGuard error
	kept    []string
}

func newStage() *stage {
	s := &stage{engine: &fakeEngine{start: time.Now(), takes: 3 * time.Second}}
	s.runner = newRunner(s.engine, s.guard, s.keep, slog.New(slog.DiscardHandler))
	return s
}

func (s *stage) apply(p plan) error { return s.runner.apply(p, func() {}) }

func (s *stage) guard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.noGuard
}

func (s *stage) setGuard(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noGuard = err
}

func (s *stage) keep(version uint64, c *envelopev1.SnapshotChunk) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kept = append(s.kept, fmt.Sprintf("%s under %d, complete: %v", methodName(c.GetHeader().GetMethod()), version, c.GetHeader().GetComplete()))
}

func (s *stage) takeKept() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.kept
	s.kept = nil
	return kept
}

func sweepTask(id string, interval time.Duration) task {
	return task{collector: collector{method: arpSweep, rng: id}, every: interval, about: collect.Range{ID: id}}
}

func planOf(version uint64, tasks ...task) plan {
	return plan{collect: collect.Config{Version: version}, tasks: tasks}
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func TestTasksRunOnTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		refresh := task{collector: collector{method: arpRefresh, rng: "r1"}, every: 5 * time.Minute}
		ask := task{collector: collector{iface: "vlan30"}, every: 15 * time.Minute}
		if err := s.apply(planOf(1, sweepTask("r1", 10*time.Minute), refresh, ask)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(21 * time.Minute)
		got := s.engine.take()
		slices.Sort(got)
		// The first refresh waits for a sweep to find someone. Intervals are from start to start.
		want := []string{
			"0s arp_sweep r1", "10m0s arp_sweep r1", "20m0s arp_sweep r1",
			"5m0s arp_refresh r1", "10m0s arp_refresh r1", "15m0s arp_refresh r1", "20m0s arp_refresh r1",
			"5s ask vlan30", "15m5s ask vlan30",
		}
		slices.Sort(want)
		same(t, "runs", got, want)
		if kept := s.takeKept(); len(kept) != 7 || kept[0] != "arp_sweep under 1, complete: true" {
			t.Errorf("it kept %q", kept)
		}
		s.stop()
		time.Sleep(time.Hour)
		same(t, "after stopping", s.engine.take(), nil)
	})
}

func TestARunThatTakesTooLongIsNotRepeatedAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		s.engine.takes = 90 * time.Second
		if err := s.apply(planOf(1, sweepTask("r1", time.Minute))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Second)
		same(t, "runs", s.engine.take(), []string{"0s arp_sweep r1", "1m30s arp_sweep r1", "3m0s arp_sweep r1"})
		s.stop()
	})
}

func TestNamesAreLookedUpAfterARun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		found := false
		s.engine.result = func(job collect.Job, c *envelopev1.SnapshotChunk) {
			if job.Method != reverseDNS {
				return
			}
			rows := &envelopev1.ReverseDnsRows{}
			if !found {
				rows.Rows = []*envelopev1.ReverseDnsRow{{}}
			}
			found = true
			c.Rows = &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: rows}
		}
		sweep := sweepTask("r1", time.Minute)
		sweep.names = 24 * time.Hour
		if err := s.apply(planOf(1, sweep)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(70 * time.Second)
		same(t, "runs", s.engine.take(), []string{"0s arp_sweep r1", "3s reverse_dns r1", "1m0s arp_sweep r1", "1m3s reverse_dns r1"})
		// The second time, there was nobody to look up.
		same(t, "kept", s.takeKept(), []string{
			"arp_sweep under 1, complete: true", "reverse_dns under 1, complete: true", "arp_sweep under 1, complete: true",
		})
		s.stop()
	})
}

// Looking up names can take hours, if somebody makes up addresses. Hosts are still found meanwhile.
func TestNothingWaitsForNames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		s.engine.more, s.engine.names = 3, 40*time.Second
		sweep := sweepTask("r1", time.Minute)
		sweep.names = 24 * time.Hour
		if err := s.apply(planOf(1, sweep)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(170 * time.Second)
		same(t, "runs", s.engine.take(), []string{
			"0s arp_sweep r1", "3s reverse_dns r1", "43s reverse_dns r1", "1m0s arp_sweep r1", "1m23s reverse_dns r1",
			"2m0s arp_sweep r1", "2m3s reverse_dns r1", "2m43s reverse_dns r1", // the last one is for the sweeps since
		})
		at := time.Now()
		s.stop()
		if took := time.Since(at); took > 0 {
			t.Errorf("it took %v to stop", took)
		}
		time.Sleep(time.Hour)
		same(t, "runs after the end", s.engine.take(), nil)
	})
}

func TestANewConfigKeepsTheTimes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		must := func(p plan) {
			t.Helper()
			if err := s.apply(p); err != nil {
				t.Fatal(err)
			}
		}
		must(planOf(1, sweepTask("same", 10*time.Minute), sweepTask("shorter", 10*time.Minute), sweepTask("gone", 10*time.Minute), sweepTask("changed", 10*time.Minute)))
		time.Sleep(5 * time.Minute)
		s.engine.take()
		changed := sweepTask("changed", 10*time.Minute)
		changed.about.Rate = 7
		must(planOf(2, sweepTask("same", 10*time.Minute), sweepTask("shorter", 2*time.Minute), changed, sweepTask("new", 10*time.Minute)))
		time.Sleep(6*time.Minute + time.Second)
		got := s.engine.take()
		slices.Sort(got)
		want := []string{
			"5m0s arp_sweep changed", "5m0s arp_sweep new", "7m0s arp_sweep shorter", "9m0s arp_sweep shorter", "11m0s arp_sweep shorter",
			"10m0s arp_sweep same",
		}
		slices.Sort(want)
		same(t, "runs", got, want)
		s.stop()
	})
}

func TestANewConfigInTheMiddleOfARun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		if err := s.apply(planOf(1, sweepTask("r1", 10*time.Minute), sweepTask("r2", 10*time.Minute), sweepTask("gone", 10*time.Minute))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		s.engine.take()
		// It changes something for r1, and nothing for r2.
		s.engine.cuts = func(j collect.Job) bool { return j.Range == "r1" }
		if err := s.apply(planOf(2, sweepTask("r1", 10*time.Minute), sweepTask("r2", 20*time.Minute))); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		same(t, "kept from the range that's gone, and from r1", s.takeKept(), []string{"arp_sweep under 1, complete: false", "arp_sweep under 1, complete: false"})
		time.Sleep(time.Minute)
		// r1 starts again right away, and what its first run had is kept. r2 went on.
		same(t, "runs", s.engine.take(), []string{"1s arp_sweep r1"})
		same(t, "kept", s.takeKept(), []string{"arp_sweep under 1, complete: true", "arp_sweep under 2, complete: true"})
		time.Sleep(21 * time.Minute)
		// The new interval of r2 counts from when that run started.
		same(t, "later runs", s.engine.take(), []string{"10m1s arp_sweep r1", "20m0s arp_sweep r2", "20m1s arp_sweep r1"})

		// The engine doesn't take the next one, so nothing may run any more.
		s.engine.refuse = errors.New("no")
		if err := s.apply(planOf(3, sweepTask("r1", time.Minute))); err == nil {
			t.Error("nobody is told")
		}
		time.Sleep(time.Hour)
		same(t, "after a config that isn't taken", s.engine.take(), nil)
	})
}

// While the engine changes to another config, it has none.
func TestARunThatComesInTheMiddleOfAChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		s.engine.none = true
		if err := s.apply(planOf(1, sweepTask("r1", 10*time.Minute))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		s.engine.mu.Lock()
		s.engine.none = false
		s.engine.mu.Unlock()
		time.Sleep(time.Second)
		if got := s.engine.take(); len(got) != 1 {
			t.Errorf("once there's a config, it ran %q", got)
		}
		s.stop()
	})
}

func TestNothingRunsWithoutTheGuard(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		s.setGuard(errors.New("it's gone"))
		if err := s.apply(planOf(1, sweepTask("r1", 10*time.Minute), task{collector: collector{iface: "vlan30"}, every: time.Minute})); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Minute)
		same(t, "without a guard", s.engine.take(), nil)
		s.setGuard(nil)
		time.Sleep(2 * time.Second)
		if got := s.engine.take(); len(got) != 2 {
			t.Errorf("once it's back: %q", got)
		}

		// It fails in the middle of a run, which starts over when it's back.
		time.Sleep(5 * time.Minute)
		s.engine.take()
		s.engine.result = func(_ collect.Job, c *envelopev1.SnapshotChunk) {
			c.Header.Complete = false
			c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD}}
			s.setGuard(errors.New("it's gone again"))
			s.engine.result = nil
		}
		if started, _ := s.trigger(func(collector) bool { return true }); started != 1 {
			t.Errorf("%d tasks started", started)
		}
		time.Sleep(time.Minute)
		if got := s.engine.take(); len(got) == 0 || !slices.ContainsFunc(got, func(l string) bool { return l[len(l)-2:] == "r1" }) {
			t.Errorf("the run that fails: %q", got)
		}
		s.setGuard(nil)
		time.Sleep(2 * time.Second)
		if got := s.engine.take(); !slices.ContainsFunc(got, func(l string) bool { return l[len(l)-2:] == "r1" }) {
			t.Errorf("once it's back again: %q", got)
		}
		s.stop()
	})
}

func TestARunThatCouldNotStartIsTriedAgainSoon(t *testing.T) {
	t.Parallel()
	for code, want := range map[envelopev1.SnapshotErrorCode][]string{
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE: {"0s arp_sweep r1", "1m3s arp_sweep r1", "2m6s arp_sweep r1"},
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE:  {"0s arp_sweep r1", "1m3s arp_sweep r1", "2m6s arp_sweep r1"},
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH:      {"0s arp_sweep r1"},
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL:  {"0s arp_sweep r1"},
	} {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := newStage()
				s.engine.result = func(_ collect.Job, c *envelopev1.SnapshotChunk) {
					c.Header.Complete, c.Header.Errors = false, []*envelopev1.SnapshotError{{Code: code}}
				}
				if err := s.apply(planOf(1, sweepTask("r1", 30*time.Minute))); err != nil {
					t.Fatal(err)
				}
				time.Sleep(150 * time.Second)
				same(t, "runs", s.engine.take(), want)
				s.stop()
			})
		})
	}
}

func TestTrigger(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		if err := s.apply(planOf(1, sweepTask("r1", 10*time.Minute), sweepTask("r2", 10*time.Minute), task{collector: collector{iface: "vlan30"}, every: time.Hour})); err != nil {
			t.Fatal(err)
		}
		all := func(collector) bool { return true }
		time.Sleep(time.Second)
		if started, already := s.trigger(all); started != 0 || already != 2 {
			t.Errorf("while both run: %d started, %d running", started, already)
		}
		time.Sleep(4 * time.Minute)
		s.engine.take()
		if started, already := s.trigger(func(c collector) bool { return c.rng == "r1" }); started != 1 || already != 0 {
			t.Errorf("one of them: %d started, %d running", started, already)
		}
		// Its next turn is an interval later, and the other's stays the same.
		time.Sleep(10*time.Minute + time.Second)
		same(t, "runs", s.engine.take(), []string{"4m1s arp_sweep r1", "10m0s arp_sweep r2", "14m1s arp_sweep r1"})
		s.stop()
	})
}

func TestTheLogSaysThingsOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		var log strings.Builder
		s.complaints.log = slog.New(slog.NewTextHandler(&log, nil))
		run := 0
		s.engine.result = func(_ collect.Job, c *envelopev1.SnapshotChunk) {
			run++
			if run >= 2 && run <= 5 {
				c.Header.Complete = false
				c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH, Message: fmt.Sprintf("the anchor is silent, try %d", run)}}
			}
		}
		if err := s.apply(planOf(1, sweepTask("r1", time.Minute))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(8*time.Minute + 30*time.Second)
		s.stop()
		text := log.String()
		if strings.Count(text, "had something to say") != 1 || !strings.Contains(text, "try 2") || strings.Count(text, "is fine again") != 1 {
			t.Errorf("the log says\n%s", text)
		}
	})
}

// A config that only has other addresses to ask for SNMPv3 is no reason to say again what's wrong.
func TestALookIsNoReasonToComplainAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		var log strings.Builder
		s.complaints.log = slog.New(slog.NewTextHandler(&log, nil))
		s.engine.result = func(_ collect.Job, c *envelopev1.SnapshotChunk) {
			c.Header.Complete = false
			c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH, Message: "the anchor is silent"}}
		}
		apply := func(p plan) {
			t.Helper()
			if err := s.apply(p); err != nil {
				t.Fatal(err)
			}
			time.Sleep(3 * time.Minute)
			synctest.Wait()
		}
		for v := range uint64(5) {
			p := planOf(v+1, sweepTask("r1", time.Minute))
			p.asks = []asked{inNetwork("192.0.2.0/24", fmt.Sprint(v), "192.0.2.7")}
			apply(p)
		}
		if n := strings.Count(log.String(), "had something to say"); n != 1 {
			t.Errorf("it says so %d times:\n%s", n, log.String())
		}
		apply(planOf(9, sweepTask("r1", 2*time.Minute)))
		if n := strings.Count(log.String(), "had something to say"); n != 2 {
			t.Errorf("under another config, it has said so %d times", n)
		}
		s.stop()
	})
}

func TestWhatIsWorthLogging(t *testing.T) {
	t.Parallel()
	var log strings.Builder
	c := &complaints{log: slog.New(slog.NewTextHandler(&log, nil))}
	run := func(complete bool, vlan uint32, codes ...envelopev1.SnapshotErrorCode) *envelopev1.SnapshotHeader {
		h := &envelopev1.SnapshotHeader{Method: envelopev1.Method_METHOD_SNMP_FDB, Complete: complete, Target: &envelopev1.Target{Target: &envelopev1.Target_Device{
			Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw1", Context: &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: vlan}}},
		}}}
		for _, code := range codes {
			h.Errors = append(h.Errors, &envelopev1.SnapshotError{Code: code, Message: "something"})
		}
		return h
	}
	const timeout, auth = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH
	for i, step := range []struct {
		h    *envelopev1.SnapshotHeader
		says string // part of a new line, or "" for none
	}{
		{run(true, 1), ""},
		{run(true, 1, unsupported), ""}, // some devices just don't have it
		{run(false, 1, timeout), "something to say"},
		{run(false, 1, timeout), ""},
		{run(false, 2, timeout), "something to say"}, // another part of the device
		{run(false, 1, auth), "something to say"},    // something else is wrong now
		{run(false, 1, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED), ""},
		{run(false, 1, auth), ""},
		{run(true, 1), "fine again"},
		{run(true, 1), ""},
		{run(false, 1), "something to say"},
	} {
		log.Reset()
		c.hear(step.h)
		if got := log.String(); (step.says == "") != (got == "") || !strings.Contains(got, step.says) {
			t.Errorf("step %d: it logs %q, want %q", i, got, step.says)
		}
	}
	c.forget()
	log.Reset()
	c.hear(run(false, 2, timeout))
	if log.Len() == 0 {
		t.Error("under a new config, it says nothing")
	}
}

func TestRefusedPlanWaitsForRemovedRuns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newStage()
		s.runner.keep = func(version uint64, chunk *envelopev1.SnapshotChunk) {
			time.Sleep(time.Second)
			s.keep(version, chunk)
		}
		if err := s.apply(planOf(1, sweepTask("r1", time.Minute))); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		s.engine.refuse = errors.New("bad plan")
		began := time.Now()
		var stopped time.Time
		if err := s.runner.apply(planOf(2), func() { stopped = time.Now() }); err == nil {
			t.Fatal("plan accepted")
		}
		if !stopped.Equal(began) {
			t.Error("other collectors were still running during the write")
		}
		if len(s.takeKept()) != 1 {
			t.Error("the runner stopped before handing in the cancelled run")
		}
	})
}

func (f *fakeEngine) AskNeighbors(context.Context, string, []collect.Neighbor, func([]collect.Neighbor) bool) ([]collect.Neighbor, error) {
	return nil, nil
}
