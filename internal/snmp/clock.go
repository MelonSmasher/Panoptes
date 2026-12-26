package snmp

import (
	"time"

	"golang.org/x/sys/unix"
)

// A Moment is a time that can be asked how long ago it was, with the time that the computer slept. Go's own clock stands still meanwhile, so
// what was looked up before would count as fresh when a computer wakes up somewhere else. The zero value was never.
type Moment struct {
	at   time.Time
	boot time.Duration
}

// Now is this moment.
func Now() Moment { return Moment{time.Now(), sinceBoot()} }

// Within reports whether it was less than d ago.
func (m Moment) Within(d time.Duration) bool {
	return !m.at.IsZero() && max(time.Since(m.at), sinceBoot()-m.boot) < d
}

func sinceBoot() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0 // Linux has had it since 2.6.39, and without it there's Go's
	}
	return time.Duration(ts.Nano())
}
