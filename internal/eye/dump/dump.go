// Package dump asks the kernel for lists over netlink, such as that of the host's interfaces.
//
// The kernel hands out a long list in parts. If something changes in between, it says that the list may have
// gaps, and that's all that it does. On a host where containers come and go, that's an everyday thing.
package dump

import (
	"errors"
	"time"

	"github.com/vishvananda/netlink"
)

const (
	attempts = 14
	// pause is how long to wait before the second attempt, and twice as long before each one after that, up to
	// longest. Starting a container changes several things within some milliseconds, so there's no sense in hurrying.
	// Starting many of them, each with networks of its own, can go on for more than a second. All of the pauses
	// together take less than 4 s.
	pause   = 5 * time.Millisecond
	longest = 500 * time.Millisecond
)

// Whole calls list until the kernel says that nothing has changed while it was answering. If that never
// happens, the error is netlink.ErrDumpInterrupted. No other error is worth another attempt.
//
// Whatever comes with an error isn't to be used: what's missing in it may be there all the same.
func Whole[T any](list func() (T, error)) (T, error) {
	for i := 0; ; i++ {
		all, err := list()
		if err == nil {
			return all, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) || i == attempts-1 {
			var none T
			return none, err
		}
		time.Sleep(min(pause<<i, longest))
	}
}
