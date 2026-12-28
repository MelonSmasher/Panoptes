package outbox

import (
	"fmt"
	"iter"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The property test runs a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=20000 go test -run TestProperty ./internal/eye/outbox
//
// A failure prints its seed and what happened.
func seeds(t *testing.T, rounds uint64) iter.Seq[uint64] {
	t.Helper()
	first := uint64(0)
	for name, value := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*value = n
		}
	}
	return func(yield func(uint64) bool) {
		for i := range rounds {
			if !yield(first + i) {
				return
			}
		}
	}
}

// reader is the central side. It takes in what's delivered, in order.
type reader struct {
	arrived map[string]int             // by message ID, with the position of the first delivery
	gaps    []*envelopev1.GapMarker    // in the order they arrived
	gapAt   []int                      // their positions
	chunks  map[string]map[uint32]bool // by snapshot
	n       int
}

func (r *reader) take(env *envelopev1.Envelope) {
	r.n++
	if _, again := r.arrived[env.GetMessageId()]; again {
		return
	}
	r.arrived[env.GetMessageId()] = r.n
	if g := env.GetGap(); g != nil {
		r.gaps, r.gapAt = append(r.gaps, g), append(r.gapAt, r.n)
	}
	if s := env.GetSnapshot(); s != nil {
		id := s.GetHeader().GetSnapshotId()
		if r.chunks[id] == nil {
			r.chunks[id] = map[uint32]bool{}
		}
		r.chunks[id][s.GetChunkIndex()] = true
	}
}

// held returns the IDs of everything in the outbox.
func (b *box) held(t *testing.T) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	if err := b.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(queueBucket).ForEach(func(k, v []byte) error {
			m, err := decode(k, v)
			ids[m.ID] = true
			return err
		})
	}); err != nil {
		t.Fatal(err)
	}
	return ids
}

func spanOf(env *envelopev1.Envelope) (from, to time.Time) {
	if h := env.GetSnapshot().GetHeader(); h != nil {
		return h.GetStartedAt().AsTime(), h.GetCompletedAt().AsTime()
	}
	at := env.GetPassive().GetObservedAt().AsTime()
	return at, at
}

// Whatever happens, everything that was added either arrives or is inside a gap that's
// reported, and before anything that was added after it.
func TestPropertyNothingIsLostInSilence(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 60) {
		var story strings.Builder
		if !t.Run(fmt.Sprint(seed), func(t *testing.T) { oneStory(t, seed, &story) }) {
			t.Fatalf("seed %d:\n%s", seed, story.String())
		}
	}
}

// The last delivery empties several pages in the same write that records a new loss.
func TestGapAfterTheLastDelivery(t *testing.T) {
	t.Parallel()
	oneStory(t, 20815369430196, &strings.Builder{})
}

func oneStory(t *testing.T, seed uint64, story *strings.Builder) {
	r := rand.New(rand.NewPCG(seed, 1))
	b := newBox(t, Options{MaxBytes: 4000 + r.Int64N(8000), MaxAge: 3 * time.Hour})
	interrupted := 0
	got := &reader{arrived: map[string]int{}, chunks: map[string]map[uint32]bool{}}
	var all []*envelopev1.Envelope // what was collected, in order
	tell := func(format string, args ...any) { fmt.Fprintf(story, format+"\n", args...) }

	dropped := map[string]int{} // how much had arrived when a message was dropped
	look := func() {
		held := b.held(t)
		for _, env := range all {
			id := env.GetMessageId()
			if _, known := dropped[id]; !known && !held[id] && got.arrived[id] == 0 {
				dropped[id] = got.n
				tell("  dropped the message from %v", env.GetCreatedAt().AsTime().Sub(t0))
			}
		}
	}

	send := func(chance int) {
		list := b.next(t)
		var arrived []Message
		// They're sent at the same time, so they arrive in any order.
		for _, i := range r.Perm(len(list)) {
			if r.IntN(100) >= chance {
				continue // it's lost on the way
			}
			got.take(sent(t, list[i]))
			if r.IntN(10) > 0 { // or only the answer is
				arrived = append(arrived, list[i])
			}
		}
		if r.IntN(4) == 0 { // more is collected before the answers come
			env := arp(b.clk.now, r.IntN(2000))
			all = append(all, env)
			b.add(t, env)
			tell("  meanwhile, an event")
		}
		switch n := r.IntN(24); {
		case n > 1:
			b.done(t, arrived...)
			tell("sent %d, and %d arrived", len(list), len(arrived))
		case n == 1:
			b.reopen(t)
			tell("sent %d, and stopped", len(list))
		default:
			b.crash(t)
			interrupted++
			tell("sent %d, and crashed", len(list))
		}
	}
	for range 10 + r.IntN(60) {
		b.clk.now = b.clk.now.Add(time.Duration(1 + r.Int64N(int64(4*time.Minute))))
		switch n := r.IntN(100); {
		case n < 35:
			env := arp(b.clk.now, r.IntN(1500))
			all = append(all, env)
			b.add(t, env)
			tell("%v an event", b.clk.now.Sub(t0))
		case n < 60:
			id, chunks := sweep(b.clk.now, 1+r.IntN(5), r.IntN(1500))
			b.clk.now = b.clk.now.Add(2 * time.Second)
			all = append(all, chunks...)
			b.add(t, chunks...)
			tell("%v a snapshot in %d chunks, %s", b.clk.now.Sub(t0), len(chunks), id)
		case n < 65:
			env := arp(b.clk.now, 10)
			all = append(all, env)
			b.Lost(env)
			tell("%v an event is lost on the way", b.clk.now.Sub(t0))
			b.add(t)
		case n < 68:
			b.reopen(t)
			tell("a restart")
		case n < 71: // the disk is full for a while, and maybe for longer than the eye runs
			works := b.fillDisk()
			for range 1 + r.IntN(4) {
				env := arp(b.clk.now, r.IntN(1500))
				all = append(all, env)
				if err := b.Add(env); err == nil {
					t.Fatal("it could be stored on a full disk")
				}
				tell("%v an event on a full disk", b.clk.now.Sub(t0))
				b.clk.now = b.clk.now.Add(time.Duration(r.Int64N(int64(20 * time.Minute))))
			}
			switch r.IntN(3) {
			case 0:
				works()
				tell("and there's room again")
			case 1:
				if err := b.Finish(); err == nil {
					t.Fatal("it could be finished on a full disk")
				}
				works()
				b.crash(t)
				interrupted++
				tell("and it stops")
			default:
				works()
				b.crash(t)
				interrupted++
				tell("and it's killed")
			}
		case n < 73: // what was collected in the last seconds isn't in the outbox yet when it's killed
			env := arp(b.clk.now, r.IntN(1500))
			all = append(all, env)
			b.clk.now = b.clk.now.Add(time.Duration(r.Int64N(int64(time.Minute))))
			b.crash(t)
			interrupted++
			tell("%v an event, and it's killed", b.clk.now.Sub(t0))
		case n < 75:
			b.clk.now = b.clk.now.Add(time.Duration(r.Int64N(int64(90 * time.Minute))))
			if err := b.Tidy(); err != nil {
				t.Fatal(err)
			}
			tell("%v a pause", b.clk.now.Sub(t0))
		case n < 78:
			if list := b.next(t); len(list) > 0 && list[0].Kind != envelopev1.Kind_KIND_GAP {
				if err := b.Reject(list[r.IntN(len(list))]); err != nil {
					t.Fatal(err)
				}
				tell("one is rejected")
			}
		default:
			send(r.IntN(101))
		}
		look()
		h := b.Health()
		// In an outbox this small, the markers themselves count.
		if h.Bytes > h.MaxBytes+1500 {
			t.Fatalf("it holds %d bytes of %d", h.Bytes, h.MaxBytes)
		}
	}
	b.add(t) // the eye does this every minute
	for h := b.Health(); h.Messages > 0; h = b.Health() {
		send(100)
		look()
		if got.n > 100_000 {
			t.Fatal("it never gets empty")
		}
	}

	unsure := 0
	for _, g := range got.gaps {
		if g.GetReason() == envelopev1.GapReason_GAP_REASON_INTERRUPTED {
			unsure++
		}
	}
	if unsure > interrupted {
		t.Fatalf("%d markers say that it was interrupted, and it was %d times", unsure, interrupted)
	}

	covers := func(g *envelopev1.GapMarker, env *envelopev1.Envelope) bool {
		from, to := spanOf(env)
		return !g.GetLostFrom().AsTime().After(from) && !g.GetLostTo().AsTime().Before(to)
	}
	first := func(match func(*envelopev1.GapMarker) bool) int {
		if i := slices.IndexFunc(got.gaps, match); i >= 0 {
			return got.gapAt[i]
		}
		return 0
	}
	for i, env := range all {
		if got.arrived[env.GetMessageId()] > 0 {
			continue
		}
		from, _ := spanOf(env)
		gap := first(func(g *envelopev1.GapMarker) bool { return covers(g, env) })
		if gap == 0 {
			t.Fatalf("message %d, from %v, is lost, and no marker says so", i, from.Sub(t0))
		}
		// What had arrived before it was dropped couldn't wait for the marker.
		for _, later := range all[i+1:] {
			if at := got.arrived[later.GetMessageId()]; at > dropped[env.GetMessageId()] && at < gap {
				t.Fatalf("message %d, from %v, was dropped after %d deliveries. A later one was delivery %d, and the marker only %d",
					i, from.Sub(t0), dropped[env.GetMessageId()], at, gap)
			}
		}
	}
	for _, env := range all {
		s := env.GetSnapshot()
		if s == nil {
			continue
		}
		id := s.GetHeader().GetSnapshotId()
		if n := len(got.chunks[id]); n > 0 && n < int(s.GetChunkCount()) {
			if first(func(g *envelopev1.GapMarker) bool { return slices.Contains(g.GetBrokenSnapshotIds(), id) }) == 0 {
				t.Fatalf("%d of %d chunks of %s have arrived, and no marker says that there won't be more", n, s.GetChunkCount(), id)
			}
		}
	}
}
