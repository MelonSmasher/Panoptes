package api

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestShares(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newShares(2, 3)
		sam, kim := user{orgID: "acme", id: "sam"}, user{orgID: "acme", id: "kim"}
		take := func(who user) func() {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			done, err := s.take(ctx, who)
			if err != nil {
				t.Fatalf("%s: %v", who.id, err)
			}
			return done
		}
		first, second := take(sam), take(sam)

		// The next ones wait, and too many of them don't get to.
		got := make(chan error, 3)
		for range 3 {
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				done, err := s.take(ctx, sam)
				if err == nil {
					time.Sleep(time.Second)
					done()
				}
				got <- err
			}()
		}
		synctest.Wait()
		if _, err := s.take(t.Context(), sam); !errors.Is(err, errCrowd) {
			t.Errorf("one too many: %v", err)
		}
		// None of that is anybody else's concern.
		take(kim)()

		first()
		for range 3 {
			if err := <-got; err != nil {
				t.Errorf("one that waited: %v", err)
			}
		}
		// Whoever gives up doesn't count any more.
		first = take(sam)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := s.take(ctx, sam); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("one that waited in vain: %v", err)
		}
		first()
		second()
		if len(s.of) != 0 {
			t.Errorf("it still remembers %d users", len(s.of))
		}
	})
}
