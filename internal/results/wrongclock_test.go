package results

import (
	"strings"
	"testing"
	"time"
)

func TestSteady(t *testing.T) {
	t.Parallel()
	noon := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	type at struct {
		back           int
		elapsed, apart time.Duration // apart is how far the database is ahead of this host
		jumped         time.Duration // how far both have been set since the start
	}
	every := func(minutes, from, to int, change func(*at)) (all []at) {
		for m := from; m <= to; m += minutes {
			a := at{back: 1, elapsed: time.Duration(m) * time.Minute}
			if change != nil {
				change(&a)
			}
			all = append(all, a)
		}
		return all
	}
	for name, tt := range map[string]struct {
		looks []at
		want  bool
	}{
		"for an hour":          {every(1, 0, 60, nil), true},
		"not quite an hour":    {every(1, 0, 59, nil), false},
		"half a minute apart":  {every(1, 0, 60, func(a *at) { a.apart = 30 * time.Second }), true},
		"two minutes apart":    {every(1, 0, 90, func(a *at) { a.apart = 2 * time.Minute }), false},
		"once apart":           {append(append(every(1, 0, 30, nil), at{1, 31 * time.Minute, -2 * time.Minute, 0}), every(1, 32, 91, nil)...), false},
		"an hour after that":   {append(append(every(1, 0, 30, nil), at{1, 31 * time.Minute, -2 * time.Minute, 0}), every(1, 32, 92, nil)...), true},
		"both set meanwhile":   {append(every(1, 0, 30, nil), every(1, 31, 90, func(a *at) { a.jumped = -3 * 24 * time.Hour })...), false},
		"it went back again":   {append(every(1, 0, 30, nil), every(1, 31, 90, func(a *at) { a.back = 2 })...), false},
		"nobody looked for it": {[]at{{back: 1}, {back: 1, elapsed: 61 * time.Minute}}, false},
	} {
		var s steady
		var got bool
		for _, l := range tt.looks {
			here := noon.Add(l.elapsed + l.jumped)
			got = s.look(l.back, l.elapsed, here, here.Add(l.apart))
		}
		if got != tt.want {
			t.Errorf("%s: the clock is right: %t", name, got)
		}
	}
}

// Go subtracts two times that are both from time.Now by a clock that nobody sets, so that setting the real one would never be noticed.
func TestSteadyGoesByTheRealClock(t *testing.T) {
	t.Parallel()
	var s steady
	now := time.Now()
	s.look(1, time.Minute, now, now)
	if text := s.since.String(); strings.Contains(text, " m=") || !s.since.Equal(now) { // that's how it writes its own clock
		t.Errorf("it remembers %s", text)
	}
}
