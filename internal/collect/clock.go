package collect

import (
	"context"
	"time"
)

// Clock tells the time, and wakes a caller later. Everything in this package that needs
// either goes through one.
//
// The times it returns need Go's monotonic reading, or have to be steady in some other way:
// waits and rates are worked out from the difference between two of them.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f in a goroutine of its own after d, unless stop is called first.
	AfterFunc(d time.Duration, f func()) (stop func())
}

// SystemClock is the host's clock.
func SystemClock() Clock { return systemClock{} }

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) AfterFunc(d time.Duration, f func()) func() {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}

// after returns a channel that closes after d, and a function that releases it early.
func after(clk Clock, d time.Duration) (over <-chan struct{}, stop func()) {
	c := make(chan struct{})
	return c, clk.AfterFunc(d, func() { close(c) })
}

// sleep waits for d. It returns early, with the reason, when ctx ends.
func sleep(ctx context.Context, clk Clock, d time.Duration) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if d <= 0 {
		return nil
	}
	over, stop := after(clk, d)
	defer stop()
	select {
	case <-over:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}
