package eye

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/home"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	mac "github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

func TestUncertainNetworkSurvivesRestore(t *testing.T) {
	t.Parallel()
	o := home.Options{Owner: "east", File: filepath.Join(t.TempDir(), "networks.json"), Log: slog.New(slog.DiscardHandler)}
	o.Host = home.Host{
		WayTo: func(netip.Addr) (collect.Way, error) {
			return collect.Way{Interface: "eth0", Index: 1, Direct: true}, nil
		},
		Attachments: func() ([]collect.Attachment, error) {
			return []collect.Attachment{{Name: "eth0", Index: 1, Ready: true}}, nil
		},
	}
	s := &service{home: home.New(o)}
	s.recognize(&enrollv1.EyeConfig{Networks: []*enrollv1.KnownNetwork{{NetworkId: "office", Interface: "eth0", UnknownYet: true}}})
	s.home = home.New(o) // the eye restarts, and the restored server doesn't know about the hold
	s.recognize(&enrollv1.EyeConfig{})
	if err := s.home.May(t.Context(), "core", netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Fatal("a missing network cleared the hold")
	}
	s.recognize(&enrollv1.EyeConfig{Networks: []*enrollv1.KnownNetwork{{NetworkId: "office", Over: true}}})
	if checks := s.home.Checks(); len(checks) != 0 {
		t.Fatalf("still tracking the retired network: %v", checks)
	}
}

// An eye starts in a strange network with the config that it has on its disk. Whoever has its switch's address there gets nothing, and the
// server hears why. Once it's home, it reads its switch, and nobody has done anything.
func TestAnEyeThatWasCarriedAway(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}}
	agent := smallSwitch(t)
	at := agent.Serve(t)
	o := Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Version: "1.2.3", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	guarding(t, o.GuardDir, status.Status{State: status.OK, Management: []string{"lo"}})

	var mu sync.Mutex
	gateway := mac.MAC{0, 0, 0x5e, 0, 0x53, 0xc9} // somebody else's
	changes := uint32(1)
	router := netip.MustParseAddr("192.0.2.1")
	host := home.Host{
		Attachments: func() ([]collect.Attachment, error) {
			mu.Lock()
			defer mu.Unlock()
			return []collect.Attachment{{Name: "lo", Index: 1, Ready: true, Changes: changes, Routers: []netip.Addr{router}}}, nil
		},
		Carrier: func(int) (uint32, bool, error) { mu.Lock(); defer mu.Unlock(); return changes, true, nil },
		Ask: func(_ context.Context, _ string, about []collect.Neighbor, _ func([]collect.Neighbor) bool) ([]collect.Neighbor, error) {
			mu.Lock()
			defer mu.Unlock()
			is := collect.Neighbor{IP: router, MAC: gateway}
			if slices.ContainsFunc(about, func(n collect.Neighbor) bool { return n.IP == router && (n.MAC.IsZero() || n.MAC == gateway) }) {
				return []collect.Neighbor{is}, nil
			}
			return nil, nil
		},
		SendsTo: func(int, netip.Addr) (mac.MAC, bool, error) { return mac.MAC{}, false, nil },
		WayTo: func(netip.Addr) (collect.Way, error) {
			return collect.Way{Interface: "lo", Index: 1, Router: router, Host: true}, nil
		},
	}
	closet := infra("closet", at.Addr().String())
	closet.Port = uint32(at.Port())
	own := mac.MAC{0, 0, 0x5e, 0, 0x53, 1}
	id.set(&enrollv1.EyeConfig{Version: 1, InfrastructureDevices: []*enrollv1.InfrastructureDevice{closet}, Networks: []*enrollv1.KnownNetwork{{
		NetworkId: "n1", Interface: "lo", Gateways: []*enrollv1.KnownNetwork_Neighbor{{Ip: router.AsSlice(), Mac: own[:]}},
	}}})

	var latest *eyev1.Heartbeat
	if _, err := srv.Admin(t).Subscribe(bus.Heartbeats, func(m *nats.Msg) {
		if h, err := bus.OpenHeartbeat(m.Subject, m.Data); err == nil {
			mu.Lock()
			defer mu.Unlock()
			latest = h.Heartbeat
		}
	}); err != nil {
		t.Fatal(err)
	}
	s := newService(o, id)
	s.engine, s.host = &fakeEngine{start: time.Now()}, host
	runUntilCleanup(t, s)
	state := func() *eyev1.NetworkCheck {
		mu.Lock()
		defer mu.Unlock()
		if n := latest.GetNetworks(); len(n) == 1 {
			return n[0]
		}
		return nil
	}
	waitFor(t, "it says who's there", func() bool { return len(state().GetGateways()) == 1 })
	time.Sleep(3 * time.Second)
	if n := len(agent.Requests()) + len(agent.Refused()); n > 0 {
		t.Errorf("abroad, it has asked %d times", n)
	}
	if n := state(); n.GetState() != eyev1.NetworkCheckState_NETWORK_CHECK_STATE_NOT_KNOWN || !slices.Equal(n.GetGateways()[0].GetMac(), gateway[:]) || n.GetNetworkId() != "n1" {
		t.Errorf("it says %v", n)
	}
	mu.Lock()
	gateway, changes = own, changes+2
	mu.Unlock()
	waitFor(t, "it's home", func() bool { return state().GetState() == eyev1.NetworkCheckState_NETWORK_CHECK_STATE_OWN })
	waitFor(t, "it reads its switch", func() bool { return len(agent.Requests()) > 0 })
}
