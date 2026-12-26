package ingest

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A chore that fails is due again after ten minutes, and the others aren't done more often because of it.
func TestChoresAreDueOneByOne(t *testing.T) {
	t.Parallel()
	var good, bad int
	c := &chores{every: time.Hour, steps: []step{
		func(context.Context, string, time.Time) error { good++; return nil },
		func(context.Context, string, time.Time) error { bad++; return errors.New("no") },
	}}
	began := time.Now()
	for n := range 240 { // two hours, every 30 seconds
		if err := c.do(t.Context(), "acme", began.Add(time.Duration(n)*30*time.Second)); (err != nil) != (n%20 == 0) {
			t.Fatalf("after %d half minutes: %v", n, err)
		}
	}
	if good != 2 || bad != 12 {
		t.Errorf("in two hours, one was done %d times and the one that fails %d times, want 2 and 12", good, bad)
	}
	if err := c.do(t.Context(), "other", began); err == nil || good != 3 {
		t.Errorf("another organization has chores of its own: %d, %v", good, err)
	}
	// Those that are due every few minutes anyway don't wait longer.
	quick := 0
	c = &chores{every: 2 * time.Minute, steps: []step{func(context.Context, string, time.Time) error { quick++; return errors.New("no") }}}
	for n := range 20 {
		_ = c.do(t.Context(), "acme", began.Add(time.Duration(n)*30*time.Second))
	}
	if quick != 5 {
		t.Errorf("in ten minutes, it was done %d times, want 5", quick)
	}
}
