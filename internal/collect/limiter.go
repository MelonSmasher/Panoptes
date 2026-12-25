package collect

import (
	"context"
	"math"
	"slices"
	"sync"
	"time"
)

// A limiter keeps the packets that share it under a rate. In any stretch of time, however
// short, it lets through at most burst packets more than the rate allows for that stretch.
//
// Time that nobody uses is lost, not saved up. A sender that was held up doesn't get to
// catch up afterwards.
type limiter struct {
	queue    *queue
	interval time.Duration // between two packets at the full rate
	slack    time.Duration // how far ahead of the rate a burst may run

	// These are guarded by the queue's mutex. next is when the packet after the last one is due, at
	// the full rate. used is how much of it each kind has had, by its share, and fair is where that was
	// for the last packet.
	next time.Time
	used [kinds]float64
	fair float64
}

// newLimiter allows perSecond packets a second. Timers wake a little late, so at high
// rates a burst of up to 10 ms' worth of packets makes up for it.
func newLimiter(q *queue, perSecond int) *limiter {
	return limitTo(q, float64(perSecond), limiterBurst(perSecond))
}

func limitTo(q *queue, perSecond float64, burst int) *limiter {
	interval := time.Duration(math.Ceil(float64(time.Second) / perSecond))
	return &limiter{queue: q, interval: interval, slack: time.Duration(max(burst, 1)-1) * interval}
}

// free returns when the next packet may go.
func (l *limiter) free() time.Time { return l.next.Add(-l.slack) }

func (l *limiter) take(now time.Time) {
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(l.interval)
}

func limiterBurst(perSecond int) int { return max(perSecond/100, 1) }

// probeLimits keep the probes of IP sweeps under one rate.
//
// The kernel sends the second SYN of a connect by itself, a second after the first. If echo
// requests and connects shared one limiter, a second with only connects could be followed by
// one with only echo requests, and the second SYNs would come on top. So each kind has a
// part of the rate to itself: a fifth for echo requests, two fifths for first SYNs, and the
// same again for the second ones. That's about what an empty range needs.
type probeLimits struct{ echo, syn *limiter }

func newProbeLimits(q *queue, perSecond int) probeLimits {
	rate, burst := float64(perSecond), limiterBurst(perSecond)
	return probeLimits{echo: limitTo(q, rate/5, burst/5), syn: limitTo(q, rate*2/5, burst*2/5)}
}

// kind is what a packet is for. When a limiter is too tight for everybody, each kind that wants to send
// gets its share of it, so nobody has to wait for a long sweep to end, or keeps it from ending.
type kind int

const (
	checks    kind = iota // whether hosts that are known are still there
	sweeps                // for hosts that aren't known yet
	questions             // about names and services
	kinds
)

var shares = [kinds]float64{checks: 6, sweeps: 3, questions: 1}

// A queue is where packets wait for their limiters. All limiters that a packet can need together belong
// to the same one.
type queue struct {
	clk Clock

	mu      sync.Mutex
	waiting []*waiter // in the order they came
	stop    func()    // the timer for the next one, if somebody waits
}

type waiter struct {
	kind   kind
	limits []*limiter
	turn   chan struct{} // closes when the packet may go
}

func newQueue(clk Clock) *queue { return &queue{clk: clk, stop: func() {}} }

// waitFor waits until every one of the limiters lets a packet through at the same moment.
// Taking them one after the other wouldn't do: packets that one limiter had let through
// could pile up behind the next, and then leave together.
//
// The last limiter is the one that everybody shares, and the kinds share that. Somebody who's held up
// by another limiter isn't in the way of those who aren't.
func waitFor(ctx context.Context, k kind, limits ...*limiter) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	q, w := limits[0].queue, &waiter{kind: k, limits: limits, turn: make(chan struct{})}
	q.mu.Lock()
	q.waiting = append(q.waiting, w)
	q.release()
	q.mu.Unlock()
	select {
	case <-w.turn:
		// After the wait as well as before it: a caller that was told to stop must not send.
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return nil
	case <-ctx.Done():
		q.mu.Lock()
		defer q.mu.Unlock()
		if i := slices.Index(q.waiting, w); i >= 0 {
			q.waiting = slices.Delete(q.waiting, i, i+1)
			q.release() // nobody else may need the timer
		}
		return context.Cause(ctx)
	}
}

// release lets go whoever can by now, and sets the timer for the next one.
func (q *queue) release() {
	q.stop()
	for {
		now := q.clk.Now()
		next, soonest := -1, time.Duration(math.MaxInt64)
		for i, w := range q.waiting {
			var wait time.Duration
			for _, l := range w.limits {
				wait = max(wait, l.free().Sub(now))
			}
			switch {
			case wait > 0:
				soonest = min(soonest, wait)
			case next < 0 || w.before(q.waiting[next]):
				next = i
			}
		}
		if next < 0 {
			q.stop = func() {}
			if len(q.waiting) > 0 {
				q.stop = q.clk.AfterFunc(soonest, func() {
					q.mu.Lock()
					defer q.mu.Unlock()
					q.release()
				})
			}
			return
		}
		w := q.waiting[next]
		q.waiting = slices.Delete(q.waiting, next, next+1)
		for _, l := range w.limits {
			l.take(now)
		}
		all := w.limits[len(w.limits)-1]
		all.fair = w.had()
		all.used[w.kind] = all.fair + 1/shares[w.kind]
		close(w.turn)
	}
}

// had is how much of the shared limiter this kind has used. A kind that wanted nothing for a while
// doesn't get to catch up.
func (w *waiter) had() float64 {
	all := w.limits[len(w.limits)-1]
	return max(all.used[w.kind], all.fair)
}

// before reports whether w goes ahead of somebody who came first. Between two that share nothing, it
// doesn't matter.
func (w *waiter) before(first *waiter) bool {
	return w.limits[len(w.limits)-1] == first.limits[len(first.limits)-1] && w.had() < first.had()
}
