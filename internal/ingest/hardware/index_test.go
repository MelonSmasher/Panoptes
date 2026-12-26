package hardware

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// With the few that an index finds, Who says the same as with all, whatever there is. The worlds are small, so that a lot is in common.
func TestAnIndexChangesNothing(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	places := map[Place]int{}
	fewer := 0
	for seed := range uint64(20000) {
		r := rand.New(rand.NewPCG(seed, 1))
		at := func() netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(r.IntN(6))}) }
		ago := func(minutes int) time.Time { return now.Add(-time.Duration(r.IntN(minutes)) * time.Minute) }
		answer := func() Answer {
			a := Answer{At: at(), Space: []string{"lan", "lab"}[r.IntN(8)/7], Boots: uint32(r.IntN(2)), Started: now.Add(-time.Duration(1+r.IntN(2)) * time.Hour)}
			for range r.IntN(3) {
				a.Serials = append(a.Serials, fmt.Sprint("S", r.IntN(8)))
			}
			unit := byte(4 * r.IntN(8))
			for port := range r.IntN(4) {
				a.Ports = append(a.Ports, identity.MAC{unit & 2, 0, 0x5e, 0, unit, byte(port)})
			}
			if r.IntN(3) > 0 {
				a.Engine = fmt.Sprint("engine ", r.IntN(6))
			}
			for range r.IntN(3) {
				a.Own = append(a.Own, at())
			}
			return a
		}
		var all []Known
		for i := range r.IntN(12) {
			k := Known{ID: fmt.Sprint("known ", i), Answer: answer(), Signed: r.IntN(5) > 0, Read: ago(120), Displaced: r.IntN(5) == 0, Out: r.IntN(6) == 0, Replaced: r.IntN(5) == 0, Silent: r.IntN(9)}
			if r.IntN(2) == 0 {
				k.Failed = ago(90)
			}
			if r.IntN(3) == 0 {
				k.Refused = ago(90)
			}
			all = append(all, k)
		}
		f := Found{Answer: answer(), Read: ago(60), Looked: r.IntN(2) == 0}
		where, who, why := Who(f, all, now)
		near := NewIndex(all).Near(f)
		if len(near) < len(all) {
			fewer++
		}
		if where2, who2, why2 := Who(f, near, now); where != where2 || who != who2 || why != why2 {
			t.Fatalf("seed %d: with all, it's %v %q (%s), and with the few, %v %q (%s)\nfound %+v\nknown %+v", seed, where, who, why, where2, who2, why2, f, all)
		}
		places[where]++
	}
	for p := Waiting; p <= Doubtful; p++ {
		if places[p] == 0 {
			t.Errorf("none of them was %v", p)
		}
	}
	if fewer < 10000 {
		t.Errorf("the index has left out something only %d times", fewer)
	}
}
