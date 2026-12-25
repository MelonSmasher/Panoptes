package snmp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func lookAt(ips ...string) Network {
	n := gear
	n.Look = "look"
	for _, ip := range ips {
		n.Only = append(n.Only, netip.MustParseAddr(ip))
	}
	return n
}

func askedOf(t *testing.T, c *envelopev1.SnapshotChunk) string {
	t.Helper()
	a := c.GetHeader().GetTarget().GetAddresses()
	if a.GetDiscoveryId() != "gear" || a.GetLookId() != "look" || a.GetAddressSpaceId() != "lan" || c.GetHeader().GetTarget().GetRange() != nil {
		t.Errorf("it's about %v", c.GetHeader().GetTarget())
	}
	var out []string
	for _, b := range a.GetAskedIps() {
		ip, _ := netip.AddrFromSlice(b)
		out = append(out, ip.String())
	}
	return strings.Join(out, " ")
}

// A look asks just its addresses, at the usual pace, and says which ones it asked. It never says that it was the network.
func TestALookAsksOnlyItsAddresses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLAN(t)
		l.device("192.0.2.2", "core")
		l.device("192.0.2.5", "leave me alone")
		l.device("192.0.2.9", "nobody asked me")
		started := time.Now()
		may := func(ip netip.Addr) (int, bool) { return 0, ip != netip.MustParseAddr("192.0.2.5") }
		// One is in there twice, one is excluded, one is the network's own, and one is in another network.
		n := lookAt("192.0.2.7", "192.0.2.2", "192.0.2.2", "192.0.2.5", "192.0.2.0", "198.51.100.1")
		c := n.snapshot(t.Context(), may, noGuard, func() (net.PacketConn, error) { return l, nil })
		if got := strings.Join(l.asked, " "); got != "192.0.2.2 192.0.2.7" {
			t.Errorf("it asked %s", got)
		}
		if got := askedOf(t, c); got != "192.0.2.2 192.0.2.7" {
			t.Errorf("it says that it asked %s", got)
		}
		if got := found(c.GetEngineDiscovery().GetRows()); got != "192.0.2.2 core 3 3600" || !c.GetHeader().GetComplete() {
			t.Errorf("it found %s, complete: %v", got, c.GetHeader().GetComplete())
		}
		if took := time.Since(started); took != 2*time.Second/AskRate+askSettle {
			t.Errorf("it took %v", took)
		}
	})
}

// Whoever was asked a moment before a look was cut short had no time to answer, so it doesn't say that they're silent.
func TestALookThatsCutShortCallsNobodySilent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLAN(t)
		l.device("192.0.2.3", "quick")
		n := lookAt("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5")
		n.Rate = 1 // so the first one has had its three seconds after the fourth
		ctx, stop := context.WithCancel(t.Context())
		time.AfterFunc(4500*time.Millisecond, stop)
		c := n.snapshot(ctx, func(netip.Addr) (int, bool) { return 0, true }, noGuard, func() (net.PacketConn, error) { return l, nil })
		if got := strings.Join(l.asked, " "); got != "192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4" {
			t.Errorf("it asked %s", got)
		}
		if got := askedOf(t, c); got != "192.0.2.1 192.0.2.3" || len(c.GetHeader().GetTarget().GetAddresses().GetUnsettledIps()) != 2 || c.GetHeader().GetComplete() || len(c.GetHeader().GetErrors()) == 0 {
			t.Errorf("it says that it asked %s, in %v", got, c.GetHeader())
		}
	})
}

// deaf is a socket that can't send to one address, as when an interface is gone or a firewall is in the way.
type deaf struct {
	*lan
	to string
}

func (d *deaf) WriteTo(b []byte, to net.Addr) (int, error) {
	if to.(*net.UDPAddr).AddrPort().Addr().Unmap().String() == d.to {
		return 0, errors.New("network is down")
	}
	return d.lan.WriteTo(b, to)
}

// What couldn't be sent has asked nobody, so nobody is silent there.
func TestWhatCouldntBeSentAskedNobody(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n, sent := lookAt("192.0.2.1", "192.0.2.2", "192.0.2.3"), 0
		n.AllSent = func() { sent++ }
		c := n.snapshot(t.Context(), func(netip.Addr) (int, bool) { return 0, true }, noGuard, func() (net.PacketConn, error) { return &deaf{newLAN(t), "192.0.2.2"}, nil })
		if got := askedOf(t, c); got != "192.0.2.1 192.0.2.3" || len(c.GetHeader().GetTarget().GetAddresses().GetUnsettledIps()) != 0 || !c.GetHeader().GetComplete() {
			t.Errorf("it says that it asked %s, in %v", got, c.GetHeader())
		}
		if sent != 1 {
			t.Errorf("it said %d times that everything is out", sent)
		}
	})
}

// A run of a whole network says whom it couldn't ask: who's excluded or can't be reached, and where sending fails.
func TestARunSaysWhomItCouldntAsk(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := gear
		may := func(ip netip.Addr) (int, bool) {
			return 0, ip != netip.MustParseAddr("192.0.2.8") && ip != netip.MustParseAddr("192.0.2.9")
		}
		c := n.snapshot(t.Context(), may, noGuard, func() (net.PacketConn, error) { return &deaf{newLAN(t), "192.0.2.2"}, nil })
		var skipped []string
		for _, p := range c.GetHeader().GetTarget().GetRange().GetSkipped() {
			ip, _ := netip.AddrFromSlice(p.GetNetworkIp())
			skipped = append(skipped, netip.PrefixFrom(ip, int(p.GetLength())).String())
		}
		if got := strings.Join(skipped, " "); got != "192.0.2.2/32 192.0.2.8/31" || !c.GetHeader().GetComplete() {
			t.Errorf("it says that it skipped %s, complete: %v", got, c.GetHeader().GetComplete())
		}
	})
}

// However many those are, the list stays short, and none of them is missing.
func TestWhomARunCouldntAskFitsInAMessage(t *testing.T) {
	t.Parallel()
	n := Network{ID: "gear", Prefix: netip.MustParsePrefix("10.1.0.0/16")}
	for name, reached := range map[string]func(i int) bool{
		"nobody": func(int) bool { return false }, "everybody": func(int) bool { return true }, "every other one": func(i int) bool { return i%2 == 0 },
		"one of 50": func(i int) bool { return i%50 == 0 }, "all but one in 50": func(i int) bool { return i%50 != 0 },
	} {
		sent, i := map[netip.Addr]bool{}, 0
		for ip := range n.addresses() {
			if i++; reached(i) {
				sent[ip] = true
			}
		}
		list := n.without(sent)
		if len(list) > maxSkipped || name == "everybody" && len(list) != 0 {
			t.Errorf("%s: the list has %d networks", name, len(list))
		}
		at := 0
		for ip := range n.addresses() {
			for at < len(list) && !list[at].Contains(ip) && list[at].Addr().Less(ip) {
				at++
			}
			if !sent[ip] && (at == len(list) || !list[at].Contains(ip)) {
				t.Fatalf("%s: nobody asked %v, and it isn't in the list", name, ip)
			}
		}
	}
}
