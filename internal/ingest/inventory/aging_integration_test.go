//go:build integration

package inventory

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Which routers forget hosts that are gone, by hosts that come and go at random: Postgres says the
// same as the engine's own store.
func TestIntegrationWhichRoutersForget(t *testing.T) {
	t.Parallel()
	w := newTwin(t, dbtest.NewBeside(t, dbtest.Usual).Seen)
	r := rand.New(rand.NewPCG(1, 2))
	at := func(hours int) time.Time { return start.Add(time.Duration(hours) * time.Hour) }
	const hosts, hours = 12, 80
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}) }
	// The first router forgets a host within three hours, the second never does, and in the VRF, it
	// depends on the host.
	keeps := map[identity.Table]func(int) int{
		routerCaches[0]: func(int) int { return 3 }, routerCaches[1]: func(i int) int { return i % 3 * 20 }, routerCaches[2]: func(int) int { return 1000 },
	}
	var left [hosts]int // the hour in which each host goes, and later, comes back
	for i := range left {
		left[i] = 1 + r.IntN(40)
	}
	said := map[string]int{}
	for h := range hours {
		b := identity.Batch{Org: org, Now: at(h)}
		for _, table := range routerCaches {
			p := identity.CachePoll{Table: table, StartedAt: at(h), ReceivedAt: at(h), Interval: time.Hour}
			for i, gone := range left {
				if h < gone+keeps[table](i) || i%4 == 0 && h >= gone+15 {
					p.Entries = append(p.Entries, identity.CacheEntry{Space: "lan", Site: "hq", IP: addr(i), MAC: identity.MAC{2, 0, 0, 0, 0, byte(i)}})
				}
			}
			b.CachePolls = append(b.CachePolls, p)
		}
		// Some come back later, and an eye hears them, but no router does.
		for i, gone := range left {
			if back := gone + 6 + i; i%2 == 1 && h >= back && h < back+4 {
				b.Observations = append(b.Observations, identity.Observation{Space: "lan", Site: "hq", IP: addr(i), MAC: identity.MAC{2, 0, 0, 0, 0, byte(i)}, Method: identity.MethodARPSweep,
					Reporter: "east", ObservedAt: at(h), ReceivedAt: at(h)})
			}
		}
		w.apply(t, fmt.Sprintf("the polls of hour %d", h), b)
		gone := identity.Absence{Org: org}
		for i := range left {
			if b, held := w.mem.Holder(identity.AddrKey{Space: "lan", IP: addr(i)}); held && (left[i] == h || i%2 == 1 && left[i]+10+i == h) {
				gone.Closed = append(gone.Closed, identity.Closure{Binding: b.ID, Addr: b.Addr, At: at(h)})
			}
		}
		if _, err := w.do(t, fmt.Sprintf("who left in hour %d", h), func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
			st, err := e.LoadAbsence(t.Context(), l, gone)
			if err != nil {
				return nil, err
			}
			return e.ApplyAbsence(st, gone, at(h))
		}); err != nil {
			t.Fatal(err)
		}
		want, _ := w.mem.Aging(t.Context(), org, routerCaches, at(h)) // it can't fail
		if err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			got, err := tx.Aging(ctx, org, routerCaches, at(h))
			if diff := cmp.Diff(want, got, equate...); diff != "" {
				t.Errorf("hour %d (-memory +postgres):\n%s", h, diff)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		said[fmt.Sprint(want)]++
	}
	if len(said) < 2 || said["[{r1 }]"] == 0 {
		t.Errorf("the routers that forget hosts were only ever %v", said)
	}
}
