// Package boottime reads elapsed time for the outbox independently of the host guard.
package boottime

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Moment pairs a wall time with elapsed time since boot, including suspend.
type Moment struct {
	Time   time.Time     `json:"time"`
	Boot   string        `json:"boot_id"`
	Uptime time.Duration `json:"uptime_ns"`
}

// Now reads the kernel's boot ID and clocks.
func Now() (Moment, error) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return Moment{}, err
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return Moment{}, err
	}
	return Moment{Time: time.Now().UTC(), Boot: strings.TrimSpace(string(id)), Uptime: time.Duration(ts.Nano())}, nil
}
