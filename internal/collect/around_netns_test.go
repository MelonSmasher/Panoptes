//go:build netns

package collect

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

func atOnce(context.Context, netip.Addr) error { return nil }

// Two networks have the same addresses, and the cable goes from one to the other. Only who answers now counts, and not what the kernel
// remembers. The cable is behind a switch, so nothing about the host's own link changes.
func TestNetnsAskNeighbors(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host, home, away := netnstest.New(t), netnstest.New(t), netnstest.New(t)
	sw := netnstest.New(t)
	netnstest.Join(t, host, "eth0", sw, "p0")
	netnstest.Join(t, sw, "p1", home, "eth0")
	netnstest.Join(t, sw, "p2", away, "eth0")
	run := func(ns *netnstest.NS, args string) { t.Helper(); ns.Run(t, "ip", strings.Fields(args)...) }
	run(sw, "link add lan type bridge")
	for _, port := range []string{"p0", "p1", "p2"} {
		run(sw, "link set "+port+" master lan")
		run(sw, "link set "+port+" up")
	}
	run(sw, "link set lan up")
	run(home, "link set eth0 address 00:00:5e:00:53:01")
	run(away, "link set eth0 address 00:00:5e:00:53:c9")
	for _, ns := range []*netnstest.NS{home, away} {
		ns.AddAddr(t, "eth0", "192.0.2.1/24")
		ns.AddAddr(t, "eth0", "192.0.2.11/24")
	}
	host.AddAddr(t, "eth0", "192.0.2.250/24")
	run(host, "route add default via 192.0.2.1")
	run(sw, "link set p2 down")

	mac := func(last byte) identity.MAC { return identity.MAC{0, 0, 0x5e, 0, 0x53, last} }
	at := func(ip string, m identity.MAC) Neighbor { return Neighbor{netip.MustParseAddr(ip), m} }
	ask := func(what string, about, want []Neighbor) {
		t.Helper()
		host.Do(t, func() {
			got, err := askNeighbors(t.Context(), "eth0", about, nil, atOnce)
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%s: %v, %v, want %v", what, got, err, want)
			}
		})
	}
	anybody := []Neighbor{at("192.0.2.1", identity.MAC{}), at("192.0.2.11", identity.MAC{}), at("192.0.2.77", identity.MAC{})}
	known := []Neighbor{at("192.0.2.1", mac(1)), at("192.0.2.11", mac(1))}
	ask("everybody at home", anybody, known)
	ask("the known ones, each alone", known, known)
	ask("one that's another device", []Neighbor{at("192.0.2.1", mac(0xc9))}, nil)
	ask("the host itself", []Neighbor{at("192.0.2.250", identity.MAC{})}, nil)

	var before uint32
	host.Do(t, func() {
		list, err := Attachments()
		i := slices.IndexFunc(list, func(a Attachment) bool { return a.Name == "eth0" })
		if err != nil || i < 0 || !list[i].Ready || !slices.Equal(list[i].Routers, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
			t.Fatalf("the host's interfaces are %+v, %v", list, err)
		}
		changes, ready, err := CarrierChanges(list[i].Index)
		if err != nil || !ready || changes != list[i].Changes {
			t.Errorf("the carrier: %d, %v, %v, and the list says %+v", changes, ready, err, list[i])
		}
		before = changes
	})
	run(host, "neigh replace 192.0.2.1 lladdr 00:00:5e:00:53:01 nud stale dev eth0")
	run(sw, "link set p1 down")
	run(sw, "link set p2 up")
	run(sw, "link set lan type bridge ageing_time 0")
	ask("the known ones in the other network", known, nil) // each alone, so nobody else hears it, and the kernel learns nothing
	host.Do(t, func() {
		link, ok := func() (hostLink, bool) { h, _ := readHost(); return h.link("eth0") }()
		if !ok {
			t.Fatal("eth0 is gone")
		}
		if m, known, err := SendsTo(link.index, netip.MustParseAddr("192.0.2.1")); err != nil || !known || m != mac(1) {
			t.Errorf("the kernel sends to %v, %v, %v, want the old one", m, known, err)
		}
		if changes, _, _ := CarrierChanges(link.index); changes != before {
			t.Errorf("the carrier has changed %d times", changes-before)
		}
	})
	ask("everybody in the other network", anybody, []Neighbor{at("192.0.2.1", mac(0xc9)), at("192.0.2.11", mac(0xc9))})
	run(sw, "link set p0 down")
	host.Do(t, func() {
		link, _ := func() (hostLink, bool) { h, _ := readHost(); return h.link("eth0") }()
		if changes, ready, err := CarrierChanges(link.index); err != nil || ready || changes == before {
			t.Errorf("after the cable was pulled, the carrier is %d, %v, %v", changes, ready, err)
		}
		if _, err := askNeighbors(t.Context(), "eth0", anybody, nil, atOnce); err == nil {
			t.Error("it asks without a cable")
		}
	})
}
