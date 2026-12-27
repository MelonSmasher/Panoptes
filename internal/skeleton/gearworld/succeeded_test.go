package gearworld

import (
	"testing"
	"time"
)

// Only what was set by hand goes out of service at once, and only if other hardware has answered at its address since, and is read there. In all other cases, the
// rule that nobody who's alive is retired holds.
func TestWhoCountsAsASuccessor(t *testing.T) {
	t.Parallel()
	old, next := &box{name: "old"}, &box{name: "next"}
	here, there := at(home, "192.0.2.1"), at(home, "192.0.2.7")
	for name, x := range map[string]struct {
		network bool // a network has found it
		other   Gear
		by      *box
		at      Place // where that one has answered last
		before  bool  // that was before the old one has
		want    bool
	}{
		"other hardware is read there":                  {other: Gear{ID: "2", At: here, State: Read, History: []int{0, 1}}, by: next, at: here, want: true},
		"a network has found the old one":               {network: true, other: Gear{ID: "2", At: here, State: Read, History: []int{0, 1}}, by: next, at: here},
		"it has only answered somewhere else until now": {other: Gear{ID: "2", At: here, State: Read, History: []int{0, 1}}, by: next, at: there},
		"it has only answered there before the old one": {other: Gear{ID: "2", At: here, State: Read, History: []int{0, 1}}, by: next, at: here, before: true},
		"it's the same hardware in another entry":       {other: Gear{ID: "2", At: here, State: Read, History: []int{0, 1}}, by: old, at: here},
		"it isn't read":                {other: Gear{ID: "2", At: here, State: Unreachable, History: []int{0, 1}}, by: next, at: here},
		"it has never answered":        {other: Gear{ID: "2", At: here, State: Read}, by: next, at: here},
		"it's somewhere else":          {other: Gear{ID: "2", At: there, State: Read, History: []int{0, 1}}, by: next, at: there},
		"it's only the old one itself": {other: Gear{ID: "1", At: here, State: Read, History: []int{0, 1}}, by: next, at: here},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			when := noon.Add(time.Hour)
			if x.before {
				when = noon.Add(-time.Hour)
			}
			w := &World{answers: []*box{old, x.by}, answeredAt: []given{{at: here, when: noon}, {at: x.at, when: when}}, allowed: ledger{hand: map[Place]SetByHand{here: {At: here}}}}
			if x.network {
				w.allowed.hand = nil
			}
			g := Gear{ID: "1", At: here, State: Retired, History: []int{0}}
			if got := w.succeeded(g, old, []Gear{g, x.other}); got != x.want {
				t.Errorf("it counts as a successor: %v, want %v", got, x.want)
			}
		})
	}
}
