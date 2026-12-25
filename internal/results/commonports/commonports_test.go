package commonports

import (
	"slices"
	"testing"
)

func TestDefault(t *testing.T) {
	t.Parallel()
	p := Default()
	if !slices.IsSorted(p.TCP) || !slices.IsSorted(p.UDP) {
		t.Errorf("the ports aren't in order: %v", p)
	}
	for _, tt := range []struct {
		transport string
		port      uint32
		want      bool
	}{{"tcp", 22, true}, {"udp", 22, false}, {"udp", 5353, true}, {"tcp", 23, false}, {"tcp", 6379, false}, {"tcp", 22 + 1<<16, false}, {"tcp", 22 + 1<<31, false}} {
		if got := p.Has(tt.transport, tt.port); got != tt.want {
			t.Errorf("%d/%s is common: %v", tt.port, tt.transport, got)
		}
	}
	if (Ports{}).Has("tcp", 0) {
		t.Error("an empty list has something in it")
	}
}
