package collect

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// The collectors leave out what's excluded before they get here. But the gate is what everything goes
// through, so it has to hold by itself, whatever a collector forgets.
func TestTheGateRefusesWhatIsExcluded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newQueue(SystemClock())
		link, probes := newLimiter(q, 1), newProbeLimits(q, 10)
		g := &gate{
			kind: checks, excluded: newAddrSet(cidrs("192.0.2.9/32", "198.51.100.0/24", "2001:db8::9/128")...),
			link: link, paces: func() []pace { return nil }, echo: []*limiter{probes.echo}, syn: []*limiter{probes.syn},
			entries: newEntries(SystemClock(), func() (conntrackTable, error) {
				return conntrackTable{tracked: true, max: 1000, synTimeout: time.Second, icmpTimeout: time.Second}, nil
			}),
		}
		began := time.Now()
		ways := map[string]func(context.Context, netip.Addr) error{"a frame": g.clear, "an echo request": g.clearEcho, "a connect": g.clearConnect}
		for what, clear := range ways {
			for _, to := range []string{"192.0.2.9", "198.51.100.77", "2001:db8::9"} {
				if err := clear(t.Context(), ip(to)); !errors.Is(err, errExcluded) {
					t.Errorf("%s to %s: %v", what, to, err)
				}
			}
		}
		if took := time.Since(began); took > 0 {
			t.Errorf("it took %v to refuse, as if something had been sent", took)
		}
		for what, clear := range ways {
			if err := clear(t.Context(), ip("192.0.2.10")); err != nil {
				t.Errorf("%s to an address next to it: %v", what, err)
			}
		}
	})
}
