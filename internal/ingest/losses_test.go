package ingest

import (
	"math"
	"slices"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// An eye says what it has lost, and can say it as often as fits into a message. What's kept has a limit, and nothing that
// was lost is left out of the sums.
func TestLossesHaveALimit(t *testing.T) {
	t.Parallel()
	method := func(m envelopev1.Method, n uint64) *envelopev1.GapLoss {
		return &envelopev1.GapLoss{Source: &envelopev1.GapLoss_Method{Method: m}, Messages: n}
	}
	arp := &envelopev1.GapLoss{Source: &envelopev1.GapLoss_Protocol{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP}, Messages: 5}
	if got := lossesOf(&envelopev1.GapMarker{Losses: []*envelopev1.GapLoss{method(envelopev1.Method_METHOD_ARP_SWEEP, 3), arp, arp}}); !slices.Equal(got, []loss{{"arp_sweep", 3}, {"arp", 5}, {"arp", 5}}) {
		t.Errorf("what an eye says is kept as %v", got)
	}

	g := &envelopev1.GapMarker{}
	for i := range 50_000 {
		g.Losses = append(g.Losses, method(envelopev1.Method_METHOD_ARP_SWEEP, 1), arp, method(envelopev1.Method(1000+i), 2), &envelopev1.GapLoss{Messages: 1}) //nolint:gosec // it's small
	}
	got := lossesOf(g)
	if len(got) > 300 {
		t.Errorf("%d entries are kept", len(got))
	}
	sums := map[string]uint64{}
	for _, l := range got {
		sums[l.Source] += l.Messages
	}
	if len(sums) != 3 || sums["arp_sweep"] != 50_000 || sums["arp"] != 250_000 || sums["unknown"] != 150_000 {
		t.Errorf("together, that's %v", sums)
	}

	g.Losses = append(g.Losses, method(envelopev1.Method_METHOD_ARP_SWEEP, math.MaxUint64))
	if got := lossesOf(g); !slices.ContainsFunc(got, func(l loss) bool { return l.Source == "arp_sweep" && l.Messages == math.MaxUint64 }) {
		t.Error("a sum that's too large begins at zero again")
	}
}
