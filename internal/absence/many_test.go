package absence_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// crowd is an inventory in which many bindings have gone quiet: their eye is away. It has swept each of its
// ranges twice an hour for two weeks.
type crowd struct {
	*world
	bindings []identity.Binding
	asked    []absence.Near
}

func (c *crowd) Bindings(context.Context, absence.Query) ([]identity.Binding, error) {
	return c.bindings, nil
}

func (c *crowd) Runs(ctx context.Context, org identity.OrgID, near []absence.Near) ([]absence.Run, error) {
	c.asked = near
	return c.world.Runs(ctx, org, near)
}

func newCrowd(t testing.TB, bindings, ranges int, now, left time.Time) *crowd {
	t.Helper()
	w, err := newWorld()
	if err != nil {
		t.Fatal(err)
	}
	c := &crowd{world: w}
	w.watches = []absence.Watch{{Reporter: "eye1", From: now.Add(-14 * 24 * time.Hour), Until: left}}
	prefix := func(r int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r >> 8), byte(r), 0}), 24)
	}
	for n := range bindings {
		ip := netip.AddrFrom4([4]byte{10, byte(n % ranges >> 8), byte(n % ranges), byte(1 + n/ranges)})
		c.bindings = append(c.bindings, identity.Binding{
			ID: identity.BindingID(fmt.Sprintf("b%06d", n)), Addr: identity.AddrKey{Space: "s1", IP: ip}, MAC: identity.MAC{2, 0, 0, byte(n >> 16), byte(n >> 8), byte(n)},
			OpenedAt: left.Add(-time.Hour), GenerationAt: left.Add(-time.Hour), LastObserved: left, LastConfirmedAlive: left, Interval: interval,
			Sources: []identity.Source{{Method: identity.MethodARPSweep, Reporter: "eye1", Last: left}},
		})
	}
	for r := range ranges {
		for at := now.Add(-14 * 24 * time.Hour); at.Before(left); at = at.Add(interval) {
			w.runs = append(w.runs, absence.Run{
				ID: fmt.Sprintf("%d-%d", r, at.Unix()), Reporter: "eye1", Method: identity.MethodARPSweep, Range: fmt.Sprint(r), Space: "s1", Prefix: prefix(r),
				StartedAt: at, FinishedAt: at.Add(time.Minute), Complete: true,
			})
		}
	}
	return c
}

// One binding that nobody could decide about for long doesn't make a story of weeks out of all the others.
func TestOneOldBindingDoesNotTakeEverybodysRuns(t *testing.T) {
	t.Parallel()
	now := t0.Add(14 * 24 * time.Hour)
	left := now.Add(-2 * time.Hour)
	c := newCrowd(t, 40, 20, now, left)
	old := &c.bindings[7]
	old.LastObserved, old.LastConfirmedAlive = now.Add(-10*24*time.Hour), now.Add(-10*24*time.Hour)
	if _, err := c.rules.Decide(t.Context(), c, absence.Batch{Org: "org1", Now: now}); err != nil {
		t.Fatal(err)
	}
	if len(c.asked) != 20 {
		t.Errorf("it asked for %d networks, want 20", len(c.asked))
	}
	for _, n := range c.asked {
		want := left
		if n.Prefix.Contains(old.Addr.IP) {
			want = old.LastObserved
		}
		if !n.Since.Equal(want) {
			t.Errorf("it asked for the runs around %v since %v, want %v", n.Prefix, n.Since, want)
		}
	}
	slices.Reverse(c.bindings)
	before := slices.Clone(c.asked)
	if _, err := c.rules.Decide(t.Context(), c, absence.Batch{Org: "org1", Now: now}); err != nil || !slices.Equal(before, c.asked) {
		t.Errorf("in another order, it asked for %v and got %v", c.asked, err)
	}
}

// With 50,000 quiet bindings, one of them old, and 134,000 runs, this used to take minutes: it went through all
// of those for each binding.
func BenchmarkQuietBindings(b *testing.B) {
	now := t0.Add(14 * 24 * time.Hour)
	c := newCrowd(b, 50_000, 200, now, now.Add(-2*time.Hour))
	c.bindings[7].LastObserved, c.bindings[7].LastConfirmedAlive = now.Add(-13*24*time.Hour), now.Add(-13*24*time.Hour)
	for b.Loop() {
		if _, err := c.rules.Decide(b.Context(), c, absence.Batch{Org: "org1", Now: now}); err != nil {
			b.Fatal(err)
		}
	}
}
