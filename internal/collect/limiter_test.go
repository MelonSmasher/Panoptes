package collect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestLimiterSpacesPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLimiter(newQueue(SystemClock()), 10)
		start := time.Now()
		for i := range 5 {
			if err := waitFor(t.Context(), sweeps, l); err != nil {
				t.Fatal(err)
			}
			if got, want := time.Since(start), time.Duration(i)*100*time.Millisecond; got != want {
				t.Errorf("packet %d went after %v, want %v", i, got, want)
			}
		}
	})
}

func TestLimiterDoesNotSaveUpIdleTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLimiter(newQueue(SystemClock()), 10)
		time.Sleep(time.Hour)
		start := time.Now()
		for range 11 {
			if err := waitFor(t.Context(), sweeps, l); err != nil {
				t.Fatal(err)
			}
		}
		if got := time.Since(start); got != time.Second {
			t.Errorf("11 packets after an idle hour took %v, want 1s", got)
		}
	})
}

func TestLimiterStopsWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLimiter(newQueue(SystemClock()), 1)
		reason := errors.New("told to stop")
		ctx, cancel := context.WithCancelCause(t.Context())
		if err := waitFor(ctx, sweeps, l); err != nil {
			t.Fatal(err)
		}
		// One waits for the rate, and the others for their turn.
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				if err := waitFor(ctx, sweeps, l); !errors.Is(err, reason) {
					t.Errorf("got %v, want the reason it was stopped", err)
				}
			})
		}
		time.Sleep(time.Second / 2) // the next packet is due after a whole one
		start := time.Now()
		cancel(reason)
		wg.Wait()
		if d := time.Since(start); d != 0 {
			t.Errorf("stopping took %v", d)
		}
		if err := waitFor(ctx, sweeps, newLimiter(newQueue(SystemClock()), 1)); !errors.Is(err, reason) {
			t.Errorf("a stopped caller was let through a free limiter: %v", err)
		}
	})
}

// Whatever mix of callers shares whatever limiters, none of the rates is ever exceeded.
func TestPropertyLimiterKeepsTheRate(t *testing.T) {
	for seed := range seeds(t, 200) {
		rnd := randomFor(seed)
		synctest.Test(t, func(t *testing.T) {
			shared, q := 1+rnd.IntN(500), newQueue(SystemClock())
			all := newLimiter(q, shared)
			var mu sync.Mutex
			var total []time.Time
			var wg sync.WaitGroup
			for range 1 + rnd.IntN(3) {
				own := 1 + rnd.IntN(500)
				limit := newLimiter(q, own)
				var mine []time.Time
				var users sync.WaitGroup
				for range 1 + rnd.IntN(8) {
					packets, pause := 1+rnd.IntN(30), time.Duration(rnd.IntN(50))*time.Millisecond
					what := kind(rnd.IntN(int(kinds)))
					users.Go(func() {
						for range packets {
							time.Sleep(pause)
							if err := waitFor(t.Context(), what, limit, all); err != nil {
								t.Error(err)
							}
							mu.Lock()
							now := time.Now()
							mine, total = append(mine, now), append(total, now)
							mu.Unlock()
						}
					})
				}
				wg.Go(func() {
					users.Wait()
					if err := checkRate(mine, own, limiterBurst(own), 0); err != nil {
						t.Errorf("seed %d: one's own rate of %d: %v", seed, own, err)
					}
				})
			}
			wg.Wait()
			if err := checkRate(total, shared, limiterBurst(shared), 0); err != nil {
				t.Errorf("seed %d: the shared rate of %d: %v", seed, shared, err)
			}
		})
		if t.Failed() {
			return
		}
	}
}

// When there's too little for everybody, each kind gets its share. What one doesn't need goes to the
// others.
func TestEveryKindGetsItsShare(t *testing.T) {
	for name, c := range map[string]struct {
		who  []kind
		want [kinds]int // in 10 seconds
	}{
		"everybody":             {[]kind{sweeps, questions, checks}, [kinds]int{checks: 120, sweeps: 60, questions: 20}},
		"a check and a sweep":   {[]kind{sweeps, checks}, [kinds]int{checks: 133, sweeps: 67}},
		"a sweep and questions": {[]kind{questions, sweeps}, [kinds]int{sweeps: 150, questions: 50}},
		"only a sweep":          {[]kind{sweeps}, [kinds]int{sweeps: 200}},
		// Many who ask are still one kind.
		"a crowd that asks": {[]kind{questions, questions, questions, questions, questions, sweeps}, [kinds]int{sweeps: 150, questions: 50}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				link := newLimiter(newQueue(SystemClock()), 20)
				ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
				defer stop()
				var mu sync.Mutex
				var sent [kinds]int
				var senders sync.WaitGroup
				for _, k := range c.who {
					senders.Go(func() {
						for waitFor(ctx, k, link) == nil {
							mu.Lock()
							sent[k]++
							mu.Unlock()
						}
					})
				}
				senders.Wait()
				for k, want := range c.want {
					if d := sent[k] - want; d < -3 || d > 3 {
						t.Errorf("%v packets of each kind, want %v", sent, c.want)
						break
					}
				}
			})
		})
	}
}

// A range that's to get little doesn't hold up the others on its link, and nobody saves up their share.
func TestNobodyWaitsForSomebodyElsesLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newQueue(SystemClock())
		link, gentle := newLimiter(q, 20), newLimiter(q, 1)
		ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
		defer stop()
		var slow, fast int
		var senders sync.WaitGroup
		senders.Go(func() {
			for waitFor(ctx, checks, gentle, link) == nil {
				slow++
			}
		})
		senders.Go(func() {
			for waitFor(ctx, sweeps, link) == nil {
				fast++
			}
		})
		senders.Wait()
		if slow < 9 || slow > 11 || fast < 188 || fast > 192 {
			t.Errorf("%d packets to the range, and %d to the others", slow, fast)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		link := newLimiter(newQueue(SystemClock()), 20)
		ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
		defer stop()
		var checked, swept int // since the checks began
		from := time.Now().Add(10 * time.Second)
		var senders sync.WaitGroup
		senders.Go(func() {
			for waitFor(ctx, sweeps, link) == nil {
				if !time.Now().Before(from) {
					swept++
				}
			}
		})
		senders.Go(func() {
			time.Sleep(time.Until(from))
			for waitFor(ctx, checks, link) == nil {
				checked++
			}
		})
		senders.Wait()
		if checked < 130 || checked > 137 || swept < 63 || swept > 70 {
			t.Errorf("after ten seconds without any, there were %d checks and %d packets of the sweep", checked, swept)
		}
	})
}
