package collect

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// However many are to be asked, no more than ten questions leave in any second, and those of the range's own rate if that's lower. An address
// that the eye mustn't ask never comes here, but the gate is the same as for a sweep.
func TestHowFastNeighborsAreAsked(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		rate int // the range's own
		most int
	}{"without a rate of its own": {0, 10}, "with a low one": {2, 3}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				e, err := New(Options{Guard: func() error { return nil }})
				if err != nil {
					t.Fatal(err)
				}
				lan := netip.MustParsePrefix("192.0.2.0/24")
				var paces []pace
				if tt.rate > 0 {
					paces = append(paces, pace{lan, newLimiter(e.queue, tt.rate)})
				}
				g := &gate{kind: checks, link: newLimiter(e.queue, 100), paces: func() []pace { return paces }}
				var at []time.Time
				for range 40 {
					if err := g.clearWithin(t.Context(), netip.MustParseAddr("192.0.2.9"), e.asksOn("eth0")); err != nil {
						t.Fatal(err)
					}
					at = append(at, time.Now())
				}
				for i := range at {
					n := 0
					for _, o := range at[i:] {
						if o.Sub(at[i]) < time.Second {
							n++
						}
					}
					if n > tt.most {
						t.Fatalf("%d questions have left within a second", n)
					}
				}
			})
		})
	}
}

func TestNeighborOf(t *testing.T) {
	t.Parallel()
	mac := []byte{0, 0, 0x5e, 0, 0x53, 1}
	if n, ok := NeighborOf([]byte{192, 0, 2, 1}, mac); !ok || n.IP != netip.MustParseAddr("192.0.2.1") || n.MAC != identity.MAC(mac) {
		t.Errorf("got %v, %v", n, ok)
	}
	for _, bad := range [][2][]byte{{nil, mac}, {{192, 0, 2, 1}, mac[:5]}, {netip.MustParseAddr("2001:db8::1").AsSlice(), mac}} {
		if n, ok := NeighborOf(bad[0], bad[1]); ok {
			t.Errorf("%x with %x is %v", bad[0], bad[1], n)
		}
	}
}

// A server can have a lot of bridges for containers and virtual machines. The eye's network is behind none of them.
func TestWhatLeadsOutside(t *testing.T) {
	t.Parallel()
	h := hostState{links: []hostLink{
		{index: 1, name: "lo", kind: "device", alone: true},
		{index: 2, name: "eno1", kind: "device"},
		{index: 3, name: "eno2", kind: "device", bridge: 10},
		{index: 4, name: "eno1.20", kind: "vlan"},
		{index: 5, name: "bond0", kind: "bond"},
		{index: 10, name: "vmbr0", kind: "bridge"},
		{index: 11, name: "docker0", kind: "bridge"},
		{index: 12, name: "veth1", kind: "veth", bridge: 11},
		{index: 13, name: "virbr0", kind: "bridge"},
		{index: 14, name: "vnet0", kind: "tun", bridge: 13},
		{index: 15, name: "br-0123456789ab", kind: "bridge"},
		{index: 16, name: "tun0", kind: "tun", alone: true},
		{index: 17, name: "wg0", kind: "wireguard", alone: true},
		{index: 18, name: "dummy0", kind: "dummy"},
	}}
	want := map[string]bool{"eno1": true, "eno2": true, "eno1.20": true, "bond0": true, "vmbr0": true}
	for _, l := range h.links {
		if got := h.outside(l); got != want[l.name] {
			t.Errorf("%s leads outside: %v", l.name, got)
		}
	}
}
