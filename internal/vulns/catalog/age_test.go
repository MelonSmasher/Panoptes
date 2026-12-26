package catalog

import (
	"testing"
	"time"
)

func TestAge(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	before := func(d time.Duration) time.Time { return now.Add(-d) }
	for name, tt := range map[string]struct {
		age   time.Duration // of the data
		tried time.Duration // how long ago
		err   string
		want  Age
	}{
		"new":                                  {age: day, tried: time.Hour, want: Current},
		"a failed try, and new all the same":   {age: day, tried: time.Hour, err: "no route to host", want: Current},
		"holidays":                             {age: 4 * day, tried: 30 * time.Minute, want: Current},
		"asked for once a day":                 {age: 9 * day, tried: 25 * time.Hour, want: Current},
		"a failed try":                         {age: 4 * day, tried: 30 * time.Minute, err: "no route to host", want: Old},
		"no try for two days":                  {age: 4 * day, tried: 2 * day, want: Old},
		"tried while the clock was ahead":      {age: 4 * day, tried: -2 * day, want: Old},
		"the data is from tomorrow":            {age: -20 * time.Hour, tried: time.Hour, want: Current},
		"nothing new for a month":              {age: 31 * day, tried: time.Hour, want: Quiet},
		"nothing for a month, and a failure":   {age: 31 * day, tried: time.Hour, err: "404", want: Old},
		"nothing for a month, and nobody asks": {age: 31 * day, tried: 2 * day, want: Old},
	} {
		s := Source{AsOf: before(tt.age), TriedAt: before(tt.tried), AppliedAt: before(tt.tried + time.Second), Error: tt.err}
		if got := s.Age(now); got != tt.want {
			t.Errorf("%s: %d, want %d", name, got, tt.want)
		}
	}
	// A bundle that somebody has just imported doesn't say what the source has by now.
	if got := (Source{AsOf: before(4 * day), AppliedAt: before(time.Minute), TriedAt: before(time.Minute)}).Age(now); got != Old {
		t.Errorf("an older bundle: %d, want %d", got, Old)
	}
	if got := (Source{TriedAt: before(time.Minute)}).Age(now); got != Old {
		t.Errorf("no data: %d, want %d", got, Old)
	}
}
