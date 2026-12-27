package api

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

const (
	router   = "00:00:5e:00:53:01"
	attacker = "00:00:5e:00:53:66"
)

func TestWhoCountsAsTheGateway(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var known []gateway
	at := func(iface, ip, mac string) gateway {
		return gateway{iface: iface, ip: netip.MustParseAddr(ip), mac: mac}
	}
	says := func(after time.Duration, said ...gateway) {
		now = now.Add(after)
		known = settle(known, said, now)
	}
	// For some time, each half an hour.
	goesOn := func(long time.Duration, said ...gateway) {
		for end := now.Add(long); now.Before(end); {
			says(30*time.Minute, said...)
		}
	}
	is := func(what, ip, want string) {
		t.Helper()
		for _, g := range known {
			if g.ip.String() == ip {
				if g.mac != want {
					t.Errorf("%s: %q counts as the gateway at %s, want %q", what, g.mac, ip, want)
				}
				return
			}
		}
		t.Errorf("%s: nothing is known about %s", what, ip)
	}

	says(0, at("eth0", "192.0.2.1", router))
	is("the first one", "192.0.2.1", router)

	// Somebody takes over the address, for days, and the router comes back.
	goesOn(6*24*time.Hour, at("eth0", "192.0.2.1", attacker))
	is("after six days of an attack", "192.0.2.1", router)
	says(30*time.Minute, at("eth0", "192.0.2.1", router))
	goesOn(2*24*time.Hour, at("eth0", "192.0.2.1", attacker))
	is("after two more", "192.0.2.1", router)

	// Two that take turns never settle.
	for range 30 {
		says(6*time.Hour, at("eth0", "192.0.2.1", attacker))
		says(30*time.Minute, at("eth0", "192.0.2.1", router))
	}
	is("while they take turns", "192.0.2.1", router)

	for range 10 * 24 { // ten days
		says(30*time.Minute, at("eth0", "192.0.2.1", attacker))
		says(30*time.Minute, at("eth0", "192.0.2.1", "00:00:5e:00:53:67"))
	}
	is("while two strangers take turns", "192.0.2.1", router)

	// Neither does one that's only named now and then, or that was there before a long silence.
	for range 5 {
		says(48*time.Hour, at("eth0", "192.0.2.1", attacker))
	}
	is("after a few words in ten days", "192.0.2.1", router)

	// Whoever hands out addresses names another gateway.
	says(30*time.Minute, at("eth0", "192.0.2.66", attacker))
	is("at another address", "192.0.2.66", "")
	is("and the old one", "192.0.2.1", router)
	says(30*time.Minute, at("eth0", "192.0.2.2", router))
	is("the same router at a new address", "192.0.2.2", router)
	says(30*time.Minute, at("eth1", "198.51.100.1", attacker))
	is("the first one on another interface", "198.51.100.1", attacker)
	says(30*time.Minute, at("eth0", "2001:db8::1", attacker))
	is("the first one over IPv6", "2001:db8::1", attacker)

	// A new router stays.
	goesOn(settleFor+time.Hour, at("eth0", "192.0.2.1", "00:00:5e:00:53:02"))
	is("a new router, after a week", "192.0.2.1", "00:00:5e:00:53:02")

	// What an eye doesn't name any more is forgotten.
	goesOn(gatewayKept+time.Hour, at("eth0", "192.0.2.1", "00:00:5e:00:53:02"))
	if len(known) != 1 {
		t.Errorf("after a month, %d are known", len(known))
	}
	// An eye without a gateway, or an older one, changes nothing.
	says(time.Hour)
	is("without a word", "192.0.2.1", "00:00:5e:00:53:02")
}

func TestNamedGateways(t *testing.T) {
	t.Parallel()
	good := &eyev1.DefaultGateway{Interface: "eth0", Ip: []byte{192, 0, 2, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}}
	with := func(change func(g *eyev1.DefaultGateway)) *eyev1.DefaultGateway {
		g := &eyev1.DefaultGateway{Interface: good.GetInterface(), Ip: good.GetIp(), Mac: good.GetMac()}
		change(g)
		return g
	}
	list := []*eyev1.DefaultGateway{
		nil, good, good,
		with(func(g *eyev1.DefaultGateway) { g.Interface = "" }),
		with(func(g *eyev1.DefaultGateway) { g.Mac = nil }),
		with(func(g *eyev1.DefaultGateway) { g.Mac = []byte{1, 0, 0x5e, 0, 0, 1} }),
		with(func(g *eyev1.DefaultGateway) { g.Mac = make([]byte, 6) }),
		with(func(g *eyev1.DefaultGateway) { g.Mac = []byte{1, 2} }),
		with(func(g *eyev1.DefaultGateway) { g.Ip = []byte{1} }),
		with(func(g *eyev1.DefaultGateway) { g.Ip = make([]byte, 4) }),
		with(func(g *eyev1.DefaultGateway) { g.Ip = netip.MustParseAddr("fe80::1").AsSlice() }),
	}
	if got := namedGateways(&eyev1.Heartbeat{DefaultGateways: list}); len(got) != 1 || got[0].mac != router || got[0].iface != "eth0" {
		t.Errorf("it names %+v", got)
	}
	var many []*eyev1.DefaultGateway
	for i := range byte(50) {
		many = append(many, with(func(g *eyev1.DefaultGateway) { g.Ip = []byte{192, 0, 2, i} }))
	}
	if got := namedGateways(&eyev1.Heartbeat{DefaultGateways: many}); len(got) != maxGateways {
		t.Errorf("of 50, %d are taken in", len(got))
	}
}

// Whoever hands out addresses, or has taken over the eye, can name new gateways all the time. The real one isn't
// forgotten because of that.
func TestKnownGatewaysHaveALimit(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	real := gateway{iface: "eth0", ip: netip.MustParseAddr("192.0.2.1"), mac: router}
	known := settle(nil, []gateway{real}, now)
	var said []gateway
	for i := range 20 {
		said = nil
		for j := range maxGateways {
			said = append(said, gateway{iface: "eth0", ip: netip.AddrFrom4([4]byte{198, 51, 100, byte(i*maxGateways + j)}), mac: attacker})
		}
		now = now.Add(time.Minute)
		known = settle(known, said, now)
	}
	if len(known) != 64 {
		t.Errorf("%d gateways are known", len(known))
	}
	if !slices.ContainsFunc(known, func(g gateway) bool { return g.samePlace(real) && g.mac == router }) {
		t.Error("the real one is forgotten")
	}
	for _, s := range said {
		if !slices.ContainsFunc(known, s.samePlace) {
			t.Errorf("%s isn't known, and it was named just now", s.ip)
		}
	}
	// Of those that never counted, the ones from before go.
	if old := netip.MustParseAddr("198.51.100.0"); slices.ContainsFunc(known, func(g gateway) bool { return g.ip == old }) {
		t.Error("the oldest is still there")
	}
}

func TestNamesOfInterfacesFromEyes(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]int{"eth0.30": 1, "": 0, "\x00": 0, "eth\x000": 0, "\xff": 0, strings.Repeat("e", 65): 0} {
		h := &eyev1.Heartbeat{DefaultGateways: []*eyev1.DefaultGateway{{Interface: name, Ip: []byte{192, 0, 2, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}}}}
		if got := namedGateways(h); len(got) != want {
			t.Errorf("on %q, it names %+v", name, got)
		}
	}
	for text, want := range map[string]string{"fine": "fine", "a\xffb": "ab", "a\x00b": "ab", "\x00": "", strings.Repeat("ä", maxStatusText+1): strings.Repeat("ä", maxStatusText) + "…"} {
		if got := cut(text); got != want {
			t.Errorf("%.20q is cut to %.20q", text, got)
		}
	}
}

func FuzzHeartbeatInputs(f *testing.F) {
	hb := &eyev1.Heartbeat{
		DefaultGateways: []*eyev1.DefaultGateway{{Interface: "eth0", Ip: []byte{192, 0, 2, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}}},
		OwnMacs:         [][]byte{{0, 0, 0x5e, 0, 0x53, 2}},
		HostAddresses:   []*eyev1.HostAddress{{Interface: "eth0", Ip: []byte{192, 0, 2, 2}, PrefixLength: 24, Up: true}},
	}
	raw, _ := proto.Marshal(hb)
	f.Add(raw, "status\x00text\nline")
	f.Add([]byte{}, strings.Repeat("x", maxStatusText+50))
	f.Fuzz(func(t *testing.T, data []byte, text string) {
		if len(data) > 512<<10 || len(text) > 64<<10 {
			return
		}
		if c := cut(text); strings.ContainsRune(c, 0) || len([]rune(c)) > maxStatusText+1 {
			t.Fatalf("bad cut(%q) = %q", text, c)
		}
		var h eyev1.Heartbeat
		if proto.Unmarshal(data, &h) != nil {
			return
		}
		gws := namedGateways(&h)
		if len(gws) > maxGateways {
			t.Fatalf("namedGateways returned %d > %d", len(gws), maxGateways)
		}
		for _, g := range gws {
			if !g.ip.IsGlobalUnicast() || g.ip.Is4In6() || strings.ContainsRune(g.iface, 0) {
				t.Fatalf("bad gateway: %+v", g)
			}
		}
		cards := namedCards(&h)
		if len(cards) > maxCards {
			t.Fatalf("namedCards returned %d > %d", len(cards), maxCards)
		}
		addrs := ownAddresses(&h)
		if len(addrs) > maxOwnAddresses {
			t.Fatalf("ownAddresses returned %d > %d", len(addrs), maxOwnAddresses)
		}
		for _, a := range addrs {
			if !a.ip.IsValid() || a.ip.Is4In6() || a.length < 0 || a.length > a.ip.BitLen() || !printable(a.iface, 64) {
				t.Fatalf("bad ownAddress: %+v", a)
			}
		}
	})
}
