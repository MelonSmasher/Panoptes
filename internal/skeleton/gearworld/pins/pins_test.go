package pins

import (
	"fmt"
	"slices"
	"testing"
)

func TestStories(t *testing.T) {
	t.Parallel()
	for _, where := range Places {
		for _, x := range Stories {
			t.Run(string(where)+"/"+x.Name, func(t *testing.T) {
				t.Parallel()
				for seed := uint64(1); seed <= 5; seed++ {
					w := x.Play(t, where, seed, NewReference(NoMistake))
					if seed == 1 && w.Accepted+w.AsToday+w.Strangers > 0 {
						t.Logf("accepted: %d with the right engine, %d of an older eye, %d tries to strangers with a mark", w.Accepted, w.AsToday, w.Strangers)
					}
				}
			})
		}
	}
}

// Each mistake is found, or the stories wouldn't be worth much.
func TestMistakesAreFound(t *testing.T) {
	t.Parallel()
	for _, m := range Mistakes {
		t.Run(string(m), func(t *testing.T) {
			t.Parallel()
			for _, where := range Places {
				for _, x := range Stories {
					if heard := plays(t, x, where, m); len(heard) > 0 {
						t.Logf("%s, %q: %s", where, x.Name, heard[0])
						return
					}
				}
			}
			t.Error("no story has found it")
		})
	}
}

// listener has what a story complains about.
type listener struct {
	testing.TB
	heard []string
}

func (l *listener) Helper()                   {}
func (l *listener) Failed() bool              { return len(l.heard) > 0 }
func (l *listener) Logf(string, ...any)       {}
func (l *listener) Errorf(s string, a ...any) { l.heard = append(l.heard, fmt.Sprintf(s, a...)) }

func plays(t *testing.T, x Story, where Where, m Mistake) []string {
	t.Helper()
	l := &listener{TB: t}
	for seed := uint64(1); seed <= 5 && len(l.heard) == 0; seed++ { // which of two gets a message is chance
		x.Play(l, where, seed, NewReference(m))
	}
	return slices.Clone(l.heard)
}

func TestDays(t *testing.T) {
	t.Parallel()
	for _, where := range Places {
		for seed := uint64(1); seed <= 10; seed++ {
			t.Run(fmt.Sprintf("%s/%d", where, seed), func(t *testing.T) {
				t.Parallel()
				w := Days(t, where, seed, 5, NewReference(NoMistake))
				t.Logf("accepted: %d with the right engine, %d of an older eye, %d tries to strangers with a mark, in %d readings", w.Accepted, w.AsToday, w.Strangers, len(w.readers))
			})
		}
	}
}
