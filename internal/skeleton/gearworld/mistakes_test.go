package gearworld

import (
	"fmt"
	"slices"
	"testing"
)

// Each mistake is found by the world, or it wouldn't be worth much. It logs which rule has found it, and when.
func TestMistakesAreFound(t *testing.T) {
	t.Parallel()
	for _, m := range Mistakes {
		t.Run(string(m), func(t *testing.T) {
			t.Parallel()
			// The stories are short, and some mistakes take what hardly ever happens by chance.
			for _, x := range slices.Concat(Stories, ByHand, More) {
				if found := plays(t, x, m); len(found) > 0 && len(plays(t, x, NoMistake)) == 0 {
					t.Logf("story %q: %s", x.Name, found[0])
					return
				}
			}
			for seed := uint64(1); seed <= 20; seed++ {
				w := SixtyDays(NewReference(ByDesign, m), seed)
				if len(w.Broken) > 0 {
					// It only counts if it's the mistake that was found.
					if right := SixtyDays(NewReference(ByDesign, NoMistake), seed); len(right.Broken) > 0 {
						t.Fatalf("network %d finds something without the mistake, too: %v", seed, right.Broken)
					}
					t.Logf("network %d, day %d: %s: %s", seed, w.hour/24+1, w.Broken[0].Rule, w.Broken[0].What)
					return
				}
			}
			t.Error("no story has found it, and 20 networks haven't either")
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
func (l *listener) Error(args ...any)         { l.heard = append(l.heard, fmt.Sprint(args...)) }
func (l *listener) Errorf(s string, a ...any) { l.heard = append(l.heard, fmt.Sprintf(s, a...)) }

func plays(t *testing.T, x Story, m Mistake) []string {
	l := &listener{TB: t}
	x.Play(l, NewReference(ByDesign, m))
	return slices.Clone(l.heard)
}
