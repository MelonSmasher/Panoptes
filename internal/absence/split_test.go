package absence_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// operate does what a user does with one or two devices.
func (l *lab) operate(minute int, op func(st *identity.State) (*identity.Changes, error), ids ...identity.DeviceID) {
	l.Helper()
	st, err := l.eng.LoadDevices(l.Context(), l.Store, "org1", ids...)
	if err != nil {
		l.Fatal(err)
	}
	ch, err := op(st)
	if err != nil {
		l.Fatal(err)
	}
	if err := l.commit(ch); err != nil {
		l.Fatal(err)
	}
}

// Rule: a device is gone once somebody has listened for the freshness interval and not heard it, and not because a user
// took it apart from another one. Here, two sweeps miss its only address, but its MAC address was heard just before.
func TestSplitLeavesItToTheRules(t *testing.T) {
	t.Parallel()
	for _, undo := range []bool{false, true} {
		for name, tc := range map[string]struct {
			watches []absence.Watch
			want    map[int]string // the status after a look at that minute
		}{
			"somebody goes on listening": {
				[]absence.Watch{{Reporter: "eye1", From: at(-60)}}, map[int]string{70: "active", 117: "active", 118: "stale at 118", 400: "stale at 118"},
			},
			// For nearly four hours, nothing was heard, and nothing was missed.
			"there's an outage": {
				[]absence.Watch{{Reporter: "eye1", From: at(-60), Until: at(70)}, {Reporter: "eye1", From: at(300)}},
				map[int]string{70: "active", 118: "active", 299: "active", 347: "active", 400: "stale at 348"},
			},
			"nobody listens any more": {
				[]absence.Watch{{Reporter: "eye1", From: at(-60), Until: at(70)}}, map[int]string{118: "active", 400: "active"},
			},
		} {
			l := newLab(t)
			l.watches = tc.watches
			l.see(saw(identity.MethodARPSweep, 0, ip1, macA), saw(identity.MethodARPSweep, 0, ip2, macB))
			a, b := l.device(macA).ID, l.device(macB).ID
			l.operate(5, func(st *identity.State) (*identity.Changes, error) { return l.eng.Merge(st, b, a, at(5)) }, a, b)
			for _, m := range []int{30, 60} {
				l.see(saw(identity.MethodARPSweep, m, ip1, macA), saw(identity.MethodARP, m-2, "", macB)) // without an address
				l.miss(arpSweep(m))
			}
			l.want(name+": the address that the sweeps missed", l.binding(ip2), "closed at 61")
			off := identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: mac(macB)}}}
			l.operate(62, func(st *identity.State) (*identity.Changes, error) {
				if undo {
					return l.eng.Unmerge(st, b, off, identity.Past{}, at(62))
				}
				_, ch, err := l.eng.Split(st, a, off, at(62))
				return ch, err
			}, a, b)
			l.want(name+": right after the split", l.status(l.device(macB)), "active")
			for _, m := range slices.Sorted(maps.Keys(tc.want)) {
				l.tick(m)
				l.want(fmt.Sprintf("%s: the status at %d (undone: %v)", name, m, undo), l.status(l.device(macB)), tc.want[m])
			}
		}
	}
}
