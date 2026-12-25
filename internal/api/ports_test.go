package api

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// A list of ports comes out in order, with the same ports in it, or it's refused.
func TestPropertyPorts(t *testing.T) {
	t.Parallel()
	property(t, 2000, func(t *testing.T, r *rand.Rand) {
		var ports []uint32
		most := pick(r, []uint32{10, 70_000, 65_535})
		bad := false
		for range pick(r, []int{0, 3, 50, maxCommonPorts + 10}) {
			p := r.Uint32N(most + 1)
			if r.IntN(200) > 0 {
				p = max(1, min(p, 65_535))
			}
			bad = bad || p == 0 || p > 65_535
			ports = append(ports, p)
		}
		want := slices.Clone(ports)
		slices.Sort(want)
		want = slices.Compact(want)
		got, err := checkPorts(ports)
		if refused := bad || len(want) > maxCommonPorts; refused != (err != nil) {
			t.Errorf("%v: %v, want it refused: %v", ports, err, refused)
			return
		}
		if err == nil && (got == nil || !slices.Equal(unsigned(got), want)) {
			t.Errorf("%v becomes %v, want %v", ports, got, want)
		}
	})
}
