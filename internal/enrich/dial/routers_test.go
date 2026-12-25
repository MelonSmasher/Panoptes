package dial

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// A worker that has just started has nothing saved up, and one that has just joined next to nothing. Once its share is
// there, whoever is waiting goes on.
func TestJoiningWorkers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		g.SetRouted(map[string]int{"home": 1})
		start := time.Now()
		time.AfterFunc(20*time.Second, func() { g.SetRouted(map[string]int{"home": 600}) }) // ten a second
		for range 101 {
			if err := waitFor(t.Context(), g.routers.limit("home")); err != nil {
				t.Fatal(err)
			}
		}
		if took := time.Since(start); took < 29*time.Second || took > 32*time.Second {
			t.Errorf("101 connections took %v, want 20 seconds of waiting and 10 for them", took)
		}

		fresh := g.routers.limit("lab") // 1,800 a minute
		start = time.Now()
		for range 31 {
			if err := waitFor(t.Context(), fresh); err != nil {
				t.Fatal(err)
			}
		}
		if took := time.Since(start); took < time.Second {
			t.Errorf("31 connections of a new worker took %v, want a second at least", took)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		g.SetRouted(map[string]int{"lab": 1})
		if err := waitFor(ctx, fresh); err == nil {
			t.Error("it went on although its time was up")
		}
	})
}
