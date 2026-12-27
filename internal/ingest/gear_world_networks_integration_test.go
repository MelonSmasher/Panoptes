//go:build integration

package ingest

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	netcollect "github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye"
	eyehome "github.com/melonsmasher/panoptes/internal/eye/home"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/skeleton/gearworld"
)

type gearWithNetworks struct {
	*realGear
	links map[string]*gearLink
}

var _ gearworld.Looks = (*gearWithNetworks)(nil)

// Received is separate from Config. The world inspects the server's configs even for disconnected eyes.
func (g *gearWithNetworks) Received(id string) {
	l := g.links[id]
	if l == nil {
		l = &gearLink{}
		l.keeper = eyehome.New(eyehome.Options{Owner: id, Host: l.host(), Log: slog.New(slog.DiscardHandler)})
		g.links[id] = l
	}
	eye.RecognizeForTest(l.keeper, g.config(id))
}

func (g *gearWithNetworks) MaySend(id string, now time.Time, task gearworld.Task, around gearworld.Around) bool {
	l := g.links[id]
	// An hour in the world can pass within the lifetime of a cached answer. Invalidate it on each new hour.
	if !l.now.Equal(now) {
		l.now, l.around = now, around
		l.changes++
	}
	return l.keeper.May(g.t.Context(), task.Gear, task.At.IP) == nil
}

type gearLink struct {
	keeper  *eyehome.Keeper
	now     time.Time
	changes uint32
	around  gearworld.Around
}

// host is the eye's single attached interface. All answers, including the next hop on a routed path,
// come from the current scene. Nothing consults the machine running the test.
func (l *gearLink) host() eyehome.Host {
	return eyehome.Host{
		Attachments: func() ([]netcollect.Attachment, error) {
			a := netcollect.Attachment{Name: "eth0", Index: 1, Ready: true, Outside: true, Changes: l.changes, Addrs: []netip.Prefix{l.around.Network}}
			if router := l.around.Gateway.At.IP; router.IsValid() {
				a.Routers = []netip.Addr{router}
			}
			return []netcollect.Attachment{a}, nil
		},
		Carrier: func(int) (uint32, bool, error) { return l.changes, true, nil },
		WayTo: func(ip netip.Addr) (netcollect.Way, error) {
			w := netcollect.Way{Interface: "eth0", Index: 1, Direct: l.around.Network.Contains(ip)}
			if !w.Direct {
				w.Router = l.around.Gateway.At.IP
			}
			return w, nil
		},
		SendsTo: func(_ int, ip netip.Addr) (identity.MAC, bool, error) {
			g := l.around.Gateway
			return g.MAC, ip == g.At.IP, nil
		},
		Ask: func(_ context.Context, _ string, about []netcollect.Neighbor, _ func([]netcollect.Neighbor) bool) ([]netcollect.Neighbor, error) {
			var answers []netcollect.Neighbor
			for _, n := range append(slices.Clone(l.around.There), l.around.Gateway) {
				for _, q := range about {
					if n.At.IP == q.IP && (q.MAC.IsZero() || q.MAC == n.MAC) {
						answers = append(answers, netcollect.Neighbor{IP: n.At.IP, MAC: n.MAC})
						break
					}
				}
			}
			return answers, nil
		},
	}
}
