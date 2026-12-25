package dump

import (
	"errors"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func TestWhole(t *testing.T) {
	t.Parallel()
	other := errors.New("no such thing")
	for name, tc := range map[string]struct {
		interrupted int   // how often
		then        error // after that
		want        error
		calls       int
	}{
		"at once":          {calls: 1},
		"at the last":      {interrupted: attempts - 1, calls: attempts},
		"never":            {interrupted: 1000, want: netlink.ErrDumpInterrupted, calls: attempts},
		"something else":   {then: other, want: other, calls: 1},
		"both, one by one": {interrupted: 2, then: other, want: other, calls: 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls, begun := 0, time.Now()
			got, err := Whole(func() ([]string, error) {
				if calls++; calls <= tc.interrupted {
					return []string{"a part of it"}, netlink.ErrDumpInterrupted
				}
				return []string{"all", "of it"}, tc.then
			})
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Errorf("after %d calls: %v, want %v after %d", calls, err, tc.want, tc.calls)
			}
			// A list with gaps would look as if something were gone.
			if (err != nil) != (got == nil) || err == nil && len(got) != 2 {
				t.Errorf("it returns %q, with %v", got, err)
			}
			if took := time.Since(begun); tc.calls == attempts && took < 3*time.Second {
				t.Errorf("%d attempts within %v, which is too fast to see the end of a change", calls, took)
			}
		})
	}
}
