package query

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
	"time"
)

// To try other seeds, or more of them:
//
//	PANOPTES_SEED_OFFSET=1000 PANOPTES_SEED_ROUNDS=1000000 go test -run TestProperty ./internal/query
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

// property runs a test with many seeds, and says which one failed.
func property(t *testing.T, rounds int, test func(*testing.T, *rand.Rand)) {
	t.Helper()
	env := func(name string, def int) int {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return n
		}
		return def
	}
	offset := env(seedOffset, 0)
	for i := range env(seedRounds, rounds) {
		seed := offset + i
		test(t, rand.New(rand.NewPCG(uint64(seed), 0))) //nolint:gosec // a test has to be repeatable
		if t.Failed() {
			t.Fatalf("to see this again: %s=%d %s=1", seedOffset, seed, seedRounds)
		}
	}
}

// An age means the same as in the words that explain it: how long ago something was, or for a
// time that's to come, how long it still takes. It goes on meaning that once the query is written
// out in full.
func TestPropertyAges(t *testing.T) {
	t.Parallel()
	holds := map[string]func(took, age time.Duration) bool{
		"<": func(a, b time.Duration) bool { return a < b }, "<=": func(a, b time.Duration) bool { return a <= b },
		">": func(a, b time.Duration) bool { return a > b }, ">=": func(a, b time.Duration) bool { return a >= b },
	}
	pick := func(r *rand.Rand) (text string, op string, age time.Duration) {
		op = []string{"<", "<=", ">", ">="}[r.IntN(4)]
		n, unit := r.IntN(100), []byte("mhdw")[r.IntN(4)]
		return fmt.Sprintf("%s%d%c", op, n, unit), op, time.Duration(n) * units[unit]
	}
	property(t, 2000, func(t *testing.T, r *rand.Rand) {
		now := time.Date(2026, 12, 10, r.IntN(24), r.IntN(60), r.IntN(60), 0, time.UTC)
		for name, sign := range map[string]time.Duration{"last_seen": -1, "service.first_seen": -1, "ssl.cert.expires": 1} {
			a, opA, ageA := pick(r)
			b, opB, ageB := pick(r)
			text := name + ":" + a + "," + b
			q := Parse(text, Options{Phase: 5})
			if q.Err() != nil {
				t.Errorf("%s: %v", text, q.Err())
				return
			}
			again := Parse(q.Normalized, Options{Phase: 5})
			for _, at := range []time.Duration{0, ageA, ageB, ageA + 1, ageB - 1, time.Duration(r.Int64N(int64(100 * 7 * day)))} {
				want := holds[opA](at, ageA) && holds[opB](at, ageB)
				for _, q := range []*Query{q, again} {
					term := append(q.Alternatives[0].Device, termsOf(q.Alternatives[0].Present)...)[0]
					got := true
					for _, in := range term.Intervals(now) {
						got = got && in.has(now.Add(sign*at))
					}
					if got != want {
						t.Errorf("%s, with %s to go or gone by: %v, want %v", q.Text, at, got, want)
					}
				}
			}
		}
	})
}

func termsOf(objects []*Object) (all []Term) {
	for _, o := range objects {
		all = append(all, o.Terms...)
	}
	return all
}

// has reports whether a moment is in the interval, the way the index compares them.
func (in Interval) has(t time.Time) bool {
	if !in.From.IsZero() && (t.Before(in.From) || in.AfterFrom && t.Equal(in.From)) {
		return false
	}
	return in.To.IsZero() || t.Before(in.To) || in.ToIncluded && t.Equal(in.To)
}
