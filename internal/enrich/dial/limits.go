package dial

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// MaxAge is how old the knowledge of what's excluded may get. Without anything newer, there are
// no more connections. Together with how long one may last, that's under two minutes.
const MaxAge = 75 * time.Second

// ErrOutdated means that the worker hasn't been able to find out lately what it must leave alone,
// so it leaves everything alone.
var ErrOutdated = errors.New("it isn't known what's excluded right now")

// ErrBlockStopped means that whole-block scans are stopped for this address space, range, or device.
var ErrBlockStopped = errors.New("whole blocks are stopped here right now")

// BlockStops says what holds for whole-block scans in one address space.
type BlockStops struct {
	Off        bool
	Exclusions []netip.Prefix
}

// Limits are what a worker must leave alone as of now, in all of its address spaces. What a job
// says about that is from when it was issued. These count for every connection of every job,
// including the ones that are open when they change.
//
// The zero value allows nothing.
type Limits struct {
	mu          sync.Mutex
	spaces      map[string][]netip.Prefix
	asOf        time.Duration // by clock
	known       bool
	blocks      map[string]BlockStops
	blocksAsOf  time.Duration
	blocksKnown bool
	// news is closed when there's something newer.
	news chan struct{}
	// notBefore is when Forget was called last. An answer from before that says nothing any more.
	notBefore time.Duration
	// changed is called when something newer is there, without the lock.
	changed []func()

	// clock is for tests. It returns the time since the machine started, including the time that
	// it was asleep: a laptop that wakes up knows nothing about what's been excluded meanwhile.
	clock func() time.Duration
}

// Moment returns the time by the clock that Set takes.
func Moment() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		panic(err) // every Linux since 2.6.39 has it
	}
	return time.Duration(ts.Nano())
}

func (l *Limits) now() time.Duration {
	if l.clock != nil {
		return l.clock()
	}
	return Moment()
}

// Set says what's excluded in each address space that the worker is assigned to. asOf is a
// Moment at which that was still so: take it before asking, not after.
func (l *Limits) Set(asOf time.Duration, spaces map[string][]netip.Prefix) {
	l.mu.Lock()
	if l.known && asOf < l.asOf || asOf < l.notBefore {
		l.mu.Unlock()
		return // an answer that took longer than the one to a later question
	}
	l.spaces, l.asOf, l.known = spaces, asOf, true
	if l.news != nil {
		close(l.news)
		l.news = nil
	}
	changed := l.changed
	l.mu.Unlock()
	for _, f := range changed {
		f()
	}
}

// Forget allows nothing any more, from right now until something newer is set. Connections that are open end.
func (l *Limits) Forget() {
	l.mu.Lock()
	l.known, l.notBefore = false, l.now()
	changed := l.changed
	l.mu.Unlock()
	for _, f := range changed {
		f()
	}
}

// Assigned reports whether the worker is assigned to an address space, going by the newest
// answer, however old it is. Before the first one, it isn't assigned to any.
func (l *Limits) Assigned(space string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.spaces[space]
	return ok
}

// Fresh reports whether it's known what's excluded.
func (l *Limits) Fresh() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fresh()
}

func (l *Limits) fresh() bool { return l.known && l.now()-l.asOf < MaxAge }

func (l *Limits) blocksFresh() bool { return l.blocksKnown && l.now()-l.blocksAsOf < MaxAge }

// SetBlocks updates the block-only stops returned by CheckWorker. asOf is a Moment taken before asking.
func (l *Limits) SetBlocks(asOf time.Duration, stops map[string]BlockStops) {
	l.mu.Lock()
	if l.blocksKnown && asOf < l.blocksAsOf {
		l.mu.Unlock()
		return
	}
	l.blocks, l.blocksAsOf, l.blocksKnown = stops, asOf, true
	changed := l.changed
	l.mu.Unlock()
	for _, f := range changed {
		f()
	}
}

// CheckBlock returns ErrOutdated if CheckWorker has not reported block stops within MaxAge (75s),
// ErrBlockStopped if whole blocks are off for this space or excluded for ip, or any regular Check error.
func (l *Limits) CheckBlock(space string, ip netip.Addr) error {
	l.mu.Lock()
	if !l.fresh() || !l.blocksFresh() {
		l.mu.Unlock()
		return ErrOutdated
	}
	bs, ok := l.blocks[space]
	if !ok || bs.Off || in(bs.Exclusions, ip) {
		l.mu.Unlock()
		return ErrBlockStopped
	}
	l.mu.Unlock()
	return l.Check(space, ip)
}

// Check returns an error if nothing in this address space may be connected to right now, or not
// this address.
func (l *Limits) Check(space string, ip netip.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.fresh() {
		return ErrOutdated
	}
	list, assigned := l.spaces[space]
	if !assigned {
		return &RefusedError{Addr: ip, Why: Forbidden}
	}
	if in(list, ip) {
		return &RefusedError{Addr: ip, Why: Excluded}
	}
	return nil
}

// Wait returns once it's known what's excluded, or when ctx is over.
func (l *Limits) Wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		if l.fresh() {
			l.mu.Unlock()
			return nil
		}
		if l.news == nil {
			l.news = make(chan struct{})
		}
		news := l.news
		l.mu.Unlock()
		select {
		case <-news:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
