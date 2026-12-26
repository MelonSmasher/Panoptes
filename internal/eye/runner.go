package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
)

const (
	// guardPoll is how often to look whether the guard is back.
	guardPoll = time.Second
	// soon is when to try again if a run couldn't even start on its target, because the
	// interface was down or there was no route. Waiting for the next turn could take long.
	soon = time.Minute
	// askSoon is the same for light queries, and also how long after the start the first ones
	// go out: the eye has to be listening by then.
	askSoon = 5 * time.Second
	// switching is when to try again while the engine changes to a new config.
	switching = 100 * time.Millisecond
)

// engine is what the runner drives. It's a collect.Engine, but for tests.
type engine interface {
	Apply(collect.Config) error
	Stop()
	Run(context.Context, collect.Job) (*collect.Result, error)
	Ask(ctx context.Context, interfaceName string) error
	AskNeighbors(ctx context.Context, interfaceName string, about []collect.Neighbor, done func([]collect.Neighbor) bool) ([]collect.Neighbor, error)
	Health() collect.Health
}

// runner runs the tasks of a plan, each at its own times.
type runner struct {
	engine engine
	// guard returns an error while nothing may be collected.
	guard func() error
	// keep takes what a run has found.
	keep func(configVersion uint64, snapshot *envelopev1.SnapshotChunk)
	log  *slog.Logger
	// complaints are about the runs of the engine, and of whoever else has any.
	complaints *complaints

	// does is what the last plan had the eye collect.
	does plan

	mu    sync.Mutex
	turns map[collector]*turn
}

// turn is one task, and when it runs next. It goes on from one plan to the next.
type turn struct {
	// Guarded by runner.mu.
	task task
	due  time.Time
	busy bool

	// now makes it run right away, and look makes it look at the time again.
	now, look chan struct{}
	// names makes it look up the names of what the last run has found.
	names chan struct{}
	stop  context.CancelFunc
	done  chan struct{}
}

func newRunner(e engine, guard func() error, keep func(uint64, *envelopev1.SnapshotChunk), log *slog.Logger) *runner {
	return &runner{engine: e, guard: guard, keep: keep, log: log, complaints: &complaints{log: log}, turns: map[collector]*turn{}}
}

// apply puts a plan in force instead of the one before. What's the same in both goes on, also in
// the middle of a run. If the engine doesn't take the plan, nothing runs any more: the old one
// may do what the new one forbids.
func (r *runner) apply(p plan, stopOthers func()) error {
	// A config that's only about whom to ask for SNMPv3 changes nothing here.
	does := p.does()
	if !reflect.DeepEqual(does, r.does) {
		r.complaints.forget()
	}
	r.does = does
	r.mu.Lock()
	var ending []*turn
	for c, t := range r.turns {
		if !slices.ContainsFunc(p.tasks, func(t task) bool { return t.collector == c }) {
			t.stop()
			ending = append(ending, t)
			delete(r.turns, c)
		}
	}
	r.mu.Unlock()
	// This stops the runs that the plan changes something for. They still hand in what they have.
	err := r.engine.Apply(p.collect)
	if err != nil {
		stopOthers()
		r.stop()
		r.does = plan{} // nothing does what it says, so the next plan is another one, whatever is in it
	}
	// stop only sees turns still in the map. Removed ones may still be
	// handing in their snapshots, also when the new plan was refused.
	for _, t := range ending {
		<-t.done
	}
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for _, next := range p.tasks {
		t := r.turns[next.collector]
		if t == nil {
			r.turns[next.collector] = r.start(next, first(next, now))
			continue
		}
		if !reflect.DeepEqual(t.task.about, next.about) {
			t.due = now
		} else if at := now.Add(next.every); at.Before(t.due) {
			t.due = at
		}
		t.task = next
		wake(t.look)
	}
	return nil
}

func (r *runner) start(next task, due time.Time) *turn {
	ctx, cancel := context.WithCancel(context.Background())
	t := &turn{task: next, due: due, now: make(chan struct{}, 1), look: make(chan struct{}, 1), names: make(chan struct{}, 1), stop: cancel, done: make(chan struct{})}
	go func() {
		defer close(t.done)
		var looking sync.WaitGroup
		looking.Go(func() { r.lookUp(ctx, t) })
		r.repeat(ctx, t)
		looking.Wait()
	}()
	return t
}

// lookUp looks up names after each run, until ctx ends. Nobody waits for it: that can take hours, if
// somebody on the network makes up addresses, and hosts still have to be found meanwhile.
func (r *runner) lookUp(ctx context.Context, t *turn) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.names:
		}
		for more := true; more && ctx.Err() == nil; {
			r.mu.Lock()
			names, wanted := t.task.job(), t.task.names > 0
			r.mu.Unlock()
			names.Method = reverseDNS
			if !wanted {
				break
			}
			found, err := r.engine.Run(ctx, names)
			if err != nil {
				break // another task's names are the same ones, or nothing runs now
			}
			r.hand(found)
			more = found.More
		}
	}
}

func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default: // it's about to
	}
}

// first is when a new task runs for the first time.
func first(t task, now time.Time) time.Time {
	switch {
	case t.asks():
		return now.Add(askSoon)
	case t.method == arpRefresh:
		return now.Add(t.every) // the sweep has to find someone first
	}
	return now
}

// stop stops everything, and returns once it has.
func (r *runner) stop() {
	r.mu.Lock()
	ending := r.turns
	r.turns = map[collector]*turn{}
	r.mu.Unlock()
	for _, t := range ending {
		t.stop()
	}
	r.engine.Stop()
	for _, t := range ending {
		<-t.done
	}
}

// repeat runs one task until ctx ends.
func (r *runner) repeat(ctx context.Context, t *turn) {
	for {
		r.mu.Lock()
		wait := time.Until(t.due)
		r.mu.Unlock()
		if !r.waitForTurn(ctx, t, wait) {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if !r.waitForGuard(ctx) {
			return
		}
		r.mu.Lock()
		t.busy = true
		now := t.task
		r.mu.Unlock()
		started := time.Now()
		again := r.once(ctx, t, now)
		r.mu.Lock()
		t.busy = false
		t.due = started.Add(t.task.every)
		if again >= 0 {
			t.due = time.Now().Add(min(again, t.task.every))
		}
		if !reflect.DeepEqual(now.about, t.task.about) {
			t.due = time.Now() // it's about something else since
		}
		r.mu.Unlock()
	}
}

// waitForTurn returns true when it's time to run, or false if the time has to be looked at
// again, or ctx has ended.
func (r *runner) waitForTurn(ctx context.Context, t *turn, wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.look:
		return false
	case <-t.now:
	case <-timer.C:
	}
	return true
}

// waitForGuard returns true once the guard is in place, or false if ctx ends first.
func (r *runner) waitForGuard(ctx context.Context) bool {
	for r.guard() != nil {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(guardPoll):
		}
	}
	return ctx.Err() == nil
}

// once runs a task. It returns how soon to try again, or less than zero if it's done until its
// next turn.
func (r *runner) once(ctx context.Context, turn *turn, t task) time.Duration {
	if t.asks() {
		err := r.engine.Ask(ctx, t.iface)
		if err != nil {
			r.log.DebugContext(ctx, "couldn't send the light queries", "interface", t.iface, "error", err)
			return askSoon
		}
		return -1
	}
	result, err := r.engine.Run(ctx, t.job())
	if errors.Is(err, collect.ErrNotConfigured) {
		return switching
	}
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, collect.ErrBusy) {
			r.log.WarnContext(ctx, "couldn't start a run", "job", t.job().String(), "error", err)
			return soon
		}
		return -1
	}
	r.hand(result)
	if result.More {
		return 0
	}
	if t.names > 0 && t.method != reverseDNS {
		wake(turn.names)
	}
	return retry(result.Snapshot.GetHeader())
}

// hand passes on what a run has found, unless that says nothing at all.
func (r *runner) hand(result *collect.Result) {
	s := result.Snapshot
	r.complaints.hear(s.GetHeader())
	// Nobody had to be asked for a name most of the time, and a missing row means nothing.
	if s.GetHeader().GetMethod() == reverseDNS && len(s.GetReverseDns().GetRows()) == 0 {
		return
	}
	r.keep(result.ConfigVersion, s)
	h := s.GetHeader()
	r.log.Debug("a run is over, and what it found is stored", "method", methodName(h.GetMethod()), "target", targetName(h.GetTarget()), "complete", h.GetComplete())
}

// retry is how soon to try again after a run that failed.
func retry(h *envelopev1.SnapshotHeader) time.Duration {
	if h.GetComplete() {
		return -1
	}
	failed := func(codes ...envelopev1.SnapshotErrorCode) bool {
		return slices.ContainsFunc(h.GetErrors(), func(e *envelopev1.SnapshotError) bool { return slices.Contains(codes, e.GetCode()) })
	}
	switch {
	case failed(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED):
		return 0 // as soon as the guard is back, or under the new config
	case failed(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE):
		return soon
	}
	return -1
}

// trigger runs every task that wanted says right away. It returns how many it has started, and
// how many of the others were running already.
func (r *runner) trigger(wanted func(collector) bool) (started, already int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c, t := range r.turns {
		switch {
		case t.task.asks() || !wanted(c):
		case t.busy:
			already++
		default:
			started++
			wake(t.now)
		}
	}
	return started, already
}

func methodName(m envelopev1.Method) string { return enumName(m, "METHOD_") }

// targetName is the ID of a range or of an infrastructure device, or the name of an interface.
func targetName(t *envelopev1.Target) string {
	if r := t.GetRange(); r != nil {
		return r.GetRangeId()
	}
	if d := t.GetDevice(); d != nil {
		return d.GetInfrastructureDeviceId()
	}
	if a := t.GetAddresses(); a != nil {
		return a.GetDiscoveryId()
	}
	return t.GetInterface().GetName()
}

func enumName(e fmt.Stringer, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(e.String(), prefix))
}
