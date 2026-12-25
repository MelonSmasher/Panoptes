package ingest

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// However many others there are, the one that sends the most is found, and later on the next one.
func TestLoudest(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2))
	p, at := pool{"acme", "east", "heard vlan30"}, time.Now()
	var s senders
	if _, _, ok := s.loudest(p); ok {
		t.Error("somebody is the loudest before anyone has said anything")
	}
	flood := func(who sender) {
		for range 20_000 {
			at = at.Add(50 * time.Millisecond)
			from := who
			if r.IntN(10) < 7 {
				from.mac = identity.MAC{2, byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32()), 1, 1}
			}
			s.count(p, from, at)
		}
	}
	for n := range byte(2) {
		want := sender{"vlan30", identity.MAC{0, 0, 0x5e, 0, 0x53, n}}
		flood(want)
		if got, percent, ok := s.loudest(p); !ok || got != want || percent < 20 || percent > 35 {
			t.Errorf("the loudest is %v with %d%%, want %v with nearly 30%%", got, percent, want)
		}
	}
	if n := len(s.pools[p].of); n > maxLoud {
		t.Errorf("%d senders are counted", n)
	}
}
