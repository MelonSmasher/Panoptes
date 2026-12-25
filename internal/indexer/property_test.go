//go:build integration

package indexer

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

// To try other seeds, or more of them:
//
//	PANOPTES_SEED_OFFSET=1000 PANOPTES_SEED_ROUNDS=200 \
//		go test -tags integration -run TestIntegrationPropertyConverges ./internal/indexer
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

func fromEnv(t *testing.T, name string, def int) int {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// Whatever happens, and in whatever order, the index ends up matching the devices: devices
// that change, retire and return, several indexers, rebuilds that follow each other, builders
// that die, an OpenSearch that goes away, and one that forgets its deletes.
func TestIntegrationPropertyConverges(t *testing.T) {
	t.Parallel()
	offset, rounds := fromEnv(t, seedOffset, 0), fromEnv(t, seedRounds, 4)
	for i := range rounds {
		seed := uint64(offset + i) //nolint:gosec // not negative
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			defer func() {
				if t.Failed() {
					t.Logf("to see this again: %s=%d %s=1", seedOffset, seed, seedRounds)
				}
			}()
			converges(t, seed)
		})
	}
}

func converges(t *testing.T, seed uint64) {
	r := newRig(t)
	rnd := rand.New(rand.NewPCG(seed, 1))
	name := func(i int) Key { return Key{"acme", fmt.Sprintf("dev%02d", i)} }
	devices := 5 + rnd.IntN(40)
	edit := func(rnd *rand.Rand) func(*Device) {
		if rnd.IntN(3) == 0 {
			return gone
		}
		return host(fmt.Sprint("host", rnd.IntN(1000)), fmt.Sprint("192.0.2.", rnd.IntN(255)))
	}
	for i := range devices {
		r.src.change(name(i), edit(rnd))
	}

	// Each part has its own randomness, so that a seed always does the same things, if not
	// always at the same moments.
	split := func() *rand.Rand { return rand.New(rand.NewPCG(seed, rnd.Uint64())) }
	pause := func(rnd *rand.Rand, most time.Duration) { time.Sleep(time.Duration(rnd.Int64N(int64(most)))) }

	var changes, programs sync.WaitGroup
	for range 1 + rnd.IntN(3) {
		rnd := split()
		changes.Go(func() {
			for range 20 + rnd.IntN(200) {
				k := name(rnd.IntN(devices + 5))
				r.src.change(k, edit(rnd))
				pause(rnd, 3*time.Millisecond) // the relay takes a moment
				r.trigger(k)
			}
		})
	}
	outages := split()
	changes.Go(func() {
		for range outages.IntN(4) {
			pause(outages, 300*time.Millisecond)
			r.shut.Store(true)
			pause(outages, 100*time.Millisecond)
			r.shut.Store(false)
		}
	})

	// One version of the program after another, each with its own format. The old ones go on
	// running, unless they die in the middle of a build.
	ctx, stop := context.WithCancel(context.Background())
	defer programs.Wait()
	defer stop()
	ensured := make(chan struct{}, 100)
	builds := 1 + rnd.IntN(4)
	alive := 0
	for n := range builds {
		cfg := quick
		cfg.Page, cfg.Batch, cfg.Rebuild = 1+rnd.IntN(10), 1+rnd.IntN(20), fmt.Sprint(n)
		x := r.indexer(cfg)
		ctx, die := context.WithCancel(ctx)
		steps, dies := split(), rnd.IntN(3) == 0 && n+1 < builds
		diesAt := []string{"created", "copied", "swapped"}[rnd.IntN(3)]
		if !dies {
			alive++
		}
		var mu sync.Mutex // both halves of an indexer call step
		settled := false
		x.step = func(at string) {
			mu.Lock()
			d := time.Duration(steps.Int64N(int64(4 * time.Millisecond)))
			restart := at == "read" && steps.IntN(4) == 0
			first := at == "ensured" && !settled
			settled = settled || first
			mu.Unlock()
			switch {
			case first && !dies:
				ensured <- struct{}{}
			case dies && at == diesAt:
				panic(errDied)
			case restart:
				// Closing an index and opening it again makes it forget its deletes, as a
				// restart does. Until it's open, it takes no writes.
				for _, what := range []string{"_close", "_open"} {
					if err := r.os.Do(context.Background(), http.MethodPost, "/"+r.alias+"-v*/"+what, nil, nil); err != nil {
						t.Errorf("%s: %v", what, err)
					}
				}
			}
			time.Sleep(d)
		}
		programs.Go(func() { x.consume(ctx) })
		programs.Go(func() {
			defer die()
			defer func() {
				if p := recover(); p != nil && p != any(errDied) { //nolint:errorlint // the very same value
					panic(p)
				}
			}()
			x.maintain(ctx)
		})
		pause(rnd, 200*time.Millisecond)
	}
	for range alive {
		select {
		case <-ensured:
		case <-time.After(time.Minute):
			t.Fatal("a program never got its index")
		}
	}
	changes.Wait()
	r.settled()
}

// errDied is what a program that's killed panics with.
var errDied = errors.New("died")
