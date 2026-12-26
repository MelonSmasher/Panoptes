package client

import (
	"net/netip"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func TestWhatAWorkerSaysAboutItsGuard(t *testing.T) {
	t.Parallel()
	if got := (Report{Host: "scanner"}).reach(); got != nil {
		t.Errorf("without a guard, it says %v", got)
	}
	n := status.Network{Network: netip.MustParsePrefix("192.0.2.0/24"), Interface: "vlan10"}
	got := (Report{Host: "scanner", Reach: &status.Reach{Only: true, Open: []status.Network{n}}}).reach()
	want := &enrollv1.GuardReach{Host: "scanner", Only: true, Open: []*enrollv1.GuardNetwork{{Network: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24}, Interface: "vlan10"}}}
	if !proto.Equal(got, want) {
		t.Errorf("it says %v, want %v", got, want)
	}
	if got := (Report{Host: "scanner", Reach: &status.Reach{Only: true}, GuardAllows: true}).reach(); !proto.Equal(got, &enrollv1.GuardReach{Host: "scanner", Only: true, CanAllow: true}) {
		t.Errorf("with a guard that has the command allow, it says %v", got)
	}
	if got := (Report{Reach: &status.Reach{Closed: slices.Repeat([]status.Network{n}, enroll.MaxGuardNetworks+1)}}).reach(); got != nil {
		t.Errorf("with too many, it says %d", len(got.GetClosed()))
	}
}
