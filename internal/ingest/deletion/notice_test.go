package deletion

import (
	"testing"
	"time"
)

// A notice is forgotten after a month without any deletion, unless people were told of others since.
func TestHowLongANoticeHolds(t *testing.T) {
	t.Parallel()
	today := time.Date(2028, 5, 8, 12, 0, 0, 0, time.UTC)
	ago := func(days int) *time.Time {
		at := today.AddDate(0, 0, -days)
		return &at
	}
	for what, c := range map[string]struct {
		state State
		want  bool
	}{
		"nobody was told":                   {State{}, false},
		"a month ago":                       {State{Announced: ago(36)}, true},
		"longer ago":                        {State{Announced: ago(38)}, false},
		"longer ago, and one went lately":   {State{Announced: ago(90), Last: ago(3)}, true},
		"longer ago, and of others lately":  {State{Announced: ago(38), Told: ago(5)}, true},
		"longer ago, and of others as well": {State{Announced: ago(90), Told: ago(38)}, false},
		"by a clock that was ahead":         {State{Announced: ago(38), Told: ago(-300)}, false},
	} {
		if _, ok := c.state.From(today); ok != c.want {
			t.Errorf("%s: it holds: %t, want %t", what, ok, c.want)
		}
	}
}
