package profile

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

func TestWorkersTakeTheProfiles(t *testing.T) {
	t.Parallel()
	for _, p := range []*enrichv1.Profile{Default(), Full()} {
		err := contract.CheckJob(&enrichv1.Job{
			JobId: "j", OrgId: "o", AddressSpaceId: "a", DeviceId: "d", IssuedAt: timestamppb.Now(), StartBefore: timestamppb.Now(),
			Targets: []*enrichv1.Target{{Ip: []byte{192, 0, 2, 1}, Generation: 1}}, Profile: p,
		})
		if err != nil {
			t.Errorf("%s: %v", p.GetName(), err)
		}
		ports, err := contract.PortsIn(p.GetTcpPorts())
		if err != nil {
			t.Fatal(err)
		}
		// Whether there's time for every port, even if none of them answers.
		n := len(ports.List())
		silent := time.Duration(n) * p.GetConnectTimeout().AsDuration() / time.Duration(p.GetConcurrency())
		paced := time.Duration(n) * time.Second / time.Duration(p.GetRate())
		if limit := p.GetTimeLimit().AsDuration(); silent > limit/2 || paced > limit/2 {
			t.Errorf("%s: %d ports take %v or %v, and there's %v", p.GetName(), n, silent, paced, limit)
		}
	}
	ports, err := contract.PortsIn(Default().GetTcpPorts())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(ports.List()); n < 1200 || n > 1500 {
		t.Errorf("the default profile has %d ports", n)
	}
	if !contract.Ports(1, 22, 443, 1024, 8080, 62078).Within(ports) {
		t.Error("the default profile lacks ports")
	}
	a, b := Default(), Default()
	a.TcpPorts[0].First = 7
	if proto.Equal(a, b) {
		t.Error("two callers share a profile")
	}
}

func TestAllow(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what     string
		p        *enrichv1.Profile
		targets  int
		min, max time.Duration
	}{
		{"a device with one address", Default(), 1, 30 * time.Minute, 30 * time.Minute},
		// About 4.5 minutes for each, if nothing answers and it's behind a router.
		{"one with eight", Default(), 8, 30 * time.Minute, 40 * time.Minute},
		{"a router", Default(), 40, 150 * time.Minute, 200 * time.Minute},
		{"every port", Full(), 1, 2 * time.Hour, 2 * time.Hour},
		{"every port of eight addresses", Full(), 8, contract.MaxTimeLimit, contract.MaxTimeLimit},
		{"more than there's time for", Full(), 200, contract.MaxTimeLimit, contract.MaxTimeLimit},
	} {
		Allow(c.p, c.targets)
		if got := c.p.GetTimeLimit().AsDuration(); got < c.min || got > c.max {
			t.Errorf("%s gets %v, want %v to %v", c.what, got, c.min, c.max)
		}
	}
}

// Those that come first are among the usual ones, and few enough for a few seconds.
func TestTheFirstPorts(t *testing.T) {
	t.Parallel()
	usual, err := contract.PortsIn(Default().GetTcpPorts())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range First() {
		if !usual.Has(p) {
			t.Errorf("port %d comes first, and isn't a usual one", p)
		}
	}
	if n := len(contract.Ports(First()...).List()); n != len(First()) || n < 80 || n > 120 {
		t.Errorf("%d ports come first, %d of them different ones", len(First()), n)
	}
}

// Nobody asks a device more before it's known whether it's a machine, and that's only known if its ports are tried.
func TestTheUsualPortsHaveThoseOfMachines(t *testing.T) {
	t.Parallel()
	for _, p := range []*enrichv1.Profile{Default(), Full()} {
		ports, err := contract.PortsIn(p.GetTcpPorts())
		if err != nil {
			t.Fatal(err)
		}
		if !contract.Ports(dial.Machines()...).Within(ports) {
			t.Errorf("%s leaves out ports of machines", p.GetName())
		}
	}
}
