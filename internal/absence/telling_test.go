package absence_test

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
)

// A router tells from its first reading that does, for as long as every one does and none is missing for long.
func TestSinceWhenARouterTells(t *testing.T) {
	t.Parallel()
	type reading struct {
		minute         int
		tells, reached bool
	}
	every := func(from, to, step int) (out []reading) {
		for m := from; m <= to; m += step {
			out = append(out, reading{m, true, m == from})
		}
		return out
	}
	for name, tt := range map[string]struct {
		readings             []reading
		from, until, reached int           // -1: never
		set                  time.Duration // how often it's to be read, if that's not every 5 minutes
	}{
		"every five minutes":                           {every(0, 100, 5), 0, 100, 0, 0},
		"one is missing":                               {append(every(0, 50, 5), every(60, 100, 5)...), 0, 100, 60, 0},
		"none for two days":                            {append(every(0, 50, 5), every(2940, 3000, 5)...), 2940, 3000, 2940, 0},
		"one leaves it out":                            {append(append(every(0, 50, 5), reading{55, false, false}), every(60, 100, 5)...), 60, 100, 60, 0},
		"the newest leaves it out":                     {append(every(0, 50, 5), reading{55, false, false}), -1, 55, 0, 0},
		"that one comes late":                          {append(every(0, 100, 5), reading{52, false, false}), 100, 100, 0, 0},
		"one from before comes late":                   {append(every(30, 100, 5), reading{10, false, false}), 30, 100, 30, 0},
		"it's read every hour":                         {every(0, 600, 60), -1, 600, 0, time.Hour},
		"it's read every 20 minutes":                   {every(0, 600, 20), 0, 600, 0, 20 * time.Minute},
		"an hour, then two readings":                   {append(every(0, 600, 20), every(660, 680, 20)...), 0, 680, 660, 20 * time.Minute},
		"over an hour":                                 {append(every(0, 600, 20), every(680, 700, 20)...), 680, 700, 680, 20 * time.Minute},
		"it's set to daily, and read every 20 minutes": {append(every(0, 600, 20), every(1200, 1260, 20)...), 1200, 1260, 1200, 24 * time.Hour},
		// No pause was longer than three times what's set, and that isn't rare.
		"it's set to ten minutes, and read every 25": {every(0, 600, 25), -1, 600, 0, 10 * time.Minute},
		"it's set to hourly, and read every five":    {every(0, 600, 5), 5, 600, 0, time.Hour},
		// Each reading was a break, and the pause before it wasn't learned, so that went on for good.
		"it's set to 20 after five":                          {append(every(0, 100, 5), every(120, 600, 20)...), 200, 600, 120, 20 * time.Minute},
		"it's set to 20, and somebody new came every minute": {append(every(0, 10, 1), every(30, 600, 20)...), 110, 590, 30, 20 * time.Minute},
		"it's set to five, and read every 20 at first":       {append(every(0, 600, 20), every(605, 700, 5)...), 600, 700, 605, 5 * time.Minute},
		"a minute apart, and then five":                      {append(every(0, 12, 1), every(17, 100, 5)...), 0, 97, 17, 0},
		// The first outage passed for the usual pause then.
		"two outages with a reading in between": {append(append(every(0, 50, 5), reading{2990, true, true}), every(4490, 4500, 5)...), 4490, 4500, 4490, 0},
		// A router that had reached nobody for days restarted, and all that it had said before counted.
		"it reaches nobody for a day, and then somebody":  {append(every(0, 1435, 5), every(1440, 1500, 5)...), 1440, 1500, 1440, 0},
		"it reaches somebody just before the day is over": {append(every(0, 1430, 5), every(1435, 1500, 5)...), 0, 1500, 1435, 0},
		// An outage of 25 minutes was learned, and then a longer one passed for no break.
		"it's set to hourly, read every five, and not for 25": {append(append(every(0, 5, 5), every(30, 30, 5)...), every(75, 90, 5)...), 75, 90, 75, time.Hour},
		"it's never told":               {[]reading{{0, false, false}, {5, false, false}}, -1, 5, -1, 0},
		"twice within the same reading": {append(every(0, 50, 5), reading{50, true, true}), 0, 50, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var x absence.Telling
			for _, r := range tt.readings {
				x = x.Read(at(r.minute), max(tt.set, 5*time.Minute), absence.Said{Told: r.tells, Reached: r.reached, Otherwise: r.tells})
			}
			when := func(t time.Time) int {
				if t.IsZero() {
					return -1
				}
				return minute(t)
			}
			if got := [3]int{when(x.From), when(x.Until), when(x.Reached)}; got != [3]int{tt.from, tt.until, tt.reached} {
				t.Errorf("from, until, reached = %v, want %v", got, [3]int{tt.from, tt.until, tt.reached})
			}
		})
	}
}
