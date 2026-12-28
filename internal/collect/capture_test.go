package collect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/miekg/dns"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	onARP     = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP
	onDHCP    = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP
	onDHCPv6  = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6
	onMDNS    = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS
	onSSDP    = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP
	onNetBIOS = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS
	onNDP     = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP
	onLLDP    = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP
	onCDP     = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
)

var allProtocols = []envelopev1.PassiveProtocol{onARP, onDHCP, onDHCPv6, onMDNS, onSSDP, onNetBIOS, onNDP, onLLDP, onCDP}

func addrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func udpFrame(from macAddr, src, dst string, payload []byte) []byte {
	return appendUDP(nil, from, broadcastMAC, addrPort(src), addrPort(dst), 64, payload)
}

func mdnsPacket(response bool, records ...string) []byte {
	m := new(dns.Msg)
	m.Response, m.Authoritative = response, response
	for _, line := range records {
		rr, err := dns.NewRR(line)
		if err != nil {
			panic(err)
		}
		if response {
			m.Answer = append(m.Answer, rr)
		} else {
			m.Question = append(m.Question, dns.Question{Name: rr.Header().Name, Qtype: rr.Header().Rrtype, Qclass: 1})
		}
	}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

const ssdpAlive = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n" +
	"USN: uuid:1::upnp:rootdevice\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.0.2.9/d.xml\r\n\r\n"

func arpClaim(m macAddr, a string) []byte {
	return appendARP(nil, m, broadcastMAC, arpPacket{op: arpRequest, senderMAC: m, senderIP: ip(a), targetIP: ip("192.0.2.1")})
}

func dhcpDiscover(m macAddr) []byte {
	d := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 7, ClientHWAddr: m[:],
		Options: layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{1}), layers.NewDHCPOption(layers.DHCPOptEnd, nil)},
	}
	buf := gopacket.NewSerializeBuffer()
	if err := d.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		panic(err)
	}
	return udpFrame(m, "0.0.0.0:68", "255.255.255.255:67", buf.Bytes())
}

func ndpFrame(m macAddr, src, dst string, msg []byte) []byte {
	return appendIPv6(nil, m, allNodesMAC, ip(src), ip(dst), unix.IPPROTO_ICMPV6, 255, msg, 2)
}

func advertisement(target string, m macAddr, flags byte) []byte {
	na := append([]byte{ndpNA, 0, 0, 0, flags, 0, 0, 0}, ip(target).AsSlice()...)
	return append(append(na, ndpTargetLink, 1), m[:]...)
}

func solicitation(target string, m macAddr) []byte {
	ns := append([]byte{ndpNS, 0, 0, 0, 0, 0, 0, 0}, ip(target).AsSlice()...)
	return append(append(ns, ndpSourceLink, 1), m[:]...)
}

func lldpFrame(m macAddr) []byte {
	f := append([]byte{0x01, 0x80, 0xc2, 0, 0, 0x0e}, m[:]...)
	f = append(f, 0x88, 0xcc, 2, 7, 4)
	f = append(f, m[:]...)
	return append(f, 4, 3, 7, '1', '2', 6, 2, 0, 120, 0, 0)
}

func cdpFrame(m macAddr) []byte {
	cdp := []byte{2, 180, 0, 0, 0, 1, 0, 9, 's', 'w', '-', 'e', 'x'} // version, TTL, checksum, device ID
	f := append([]byte{0x01, 0, 0x0c, 0xcc, 0xcc, 0xcc}, m[:]...)
	f = binary.BigEndian.AppendUint16(f, uint16(8+len(cdp)))
	f = append(f, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0)
	return append(append(f, cdp...), make([]byte, 20)...)
}

// samples has a frame of each protocol.
func samples() map[envelopev1.PassiveProtocol][]byte {
	return map[envelopev1.PassiveProtocol][]byte{
		onARP:     arpClaim(mac(9), "192.0.2.9"),
		onDHCP:    dhcpDiscover(mac(9)),
		onDHCPv6:  udpFrame(mac(9), "[fe80::9]:546", "[ff02::1:2]:547", []byte{1, 0, 0, 7, 0, 1, 0, 4, 0, 3, 0, 1}),
		onMDNS:    udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", mdnsPacket(true, "host.local. 120 A 192.0.2.9")),
		onSSDP:    udpFrame(mac(9), "192.0.2.9:50000", "239.255.255.250:1900", []byte(ssdpAlive)),
		onNetBIOS: udpFrame(mac(9), "192.0.2.9:137", "192.0.2.255:137", append([]byte{0, 7, 1, 16}, nodeStatusName("EXAMPLE")...)),
		onNDP:     ndpFrame(mac(9), "fe80::9", "ff02::1", advertisement("fe80::9", mac(9), 0x20)),
		onLLDP:    lldpFrame(mac(9)),
		onCDP:     cdpFrame(mac(9)),
	}
}

// nodeStatusName is the rest of a NetBIOS name query, after its flags.
func nodeStatusName(name string) []byte {
	b := []byte{0, 1, 0, 0, 0, 0, 0, 0, 32}
	for _, c := range []byte(fmt.Sprintf("%-15s\x00", name)) {
		b = append(b, 'A'+c>>4, 'A'+c&0xf)
	}
	return append(b, 0, 0, 0x20, 0, 1)
}

func passes(t testing.TB, filter []bpf.Instruction, frame []byte) bool {
	t.Helper()
	if _, err := bpf.Assemble(append(ownFrames(), filter...)); err != nil {
		t.Fatalf("the kernel can't run the filter: %v", err)
	}
	vm, err := bpf.NewVM(filter)
	if err != nil {
		t.Fatal(err)
	}
	n, err := vm.Run(frame)
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestUDPFramesAreWhatGopacketMakes(t *testing.T) {
	for _, c := range []struct{ src, dst string }{
		{"192.0.2.2:5353", "224.0.0.251:5353"}, {"[fe80::ee]:5353", "[ff02::fb]:5353"},
	} {
		src, dst := addrPort(c.src), addrPort(c.dst)
		for _, payload := range []string{"", "odd", "even"} {
			got := appendUDP(nil, eyeMAC, groupMAC(dst.Addr()), src, dst, 255, []byte(payload))
			eth := &layers.Ethernet{SrcMAC: eyeMAC[:], DstMAC: net.HardwareAddr(got[:6])}
			udp := &layers.UDP{SrcPort: layers.UDPPort(src.Port()), DstPort: layers.UDPPort(dst.Port())}
			var network gopacket.SerializableLayer
			if src.Addr().Is4() {
				eth.EthernetType = layers.EthernetTypeIPv4
				v4 := &layers.IPv4{Version: 4, TTL: 255, Protocol: layers.IPProtocolUDP, SrcIP: src.Addr().AsSlice(), DstIP: dst.Addr().AsSlice(), Flags: layers.IPv4DontFragment}
				_ = udp.SetNetworkLayerForChecksum(v4)
				network = v4
			} else {
				eth.EthernetType = layers.EthernetTypeIPv6
				v6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolUDP, SrcIP: src.Addr().AsSlice(), DstIP: dst.Addr().AsSlice()}
				_ = udp.SetNetworkLayerForChecksum(v6)
				network = v6
			}
			buf := gopacket.NewSerializeBuffer()
			err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, network, udp, gopacket.Payload(payload))
			if err != nil {
				t.Fatal(err)
			}
			// Ethernet's padding isn't ours to add.
			if want := buf.Bytes()[:len(got)]; !slices.Equal(got, want) {
				t.Errorf("%s with %q:\ngot  % x\nwant % x", c.dst, payload, got, want)
			}
			gotSrc, gotDst, gotPayload, ok := parseUDP(append(got, 0, 0, 0))
			if !ok || gotSrc != src || gotDst != dst || string(gotPayload) != payload {
				t.Errorf("read back as %v, %v, %q, %v", gotSrc, gotDst, gotPayload, ok)
			}
		}
	}
	if got := groupMAC(ip("239.255.255.250")); got != (macAddr{0x01, 0, 0x5e, 0x7f, 0xff, 0xfa}) {
		t.Errorf("the SSDP group is at %v", got)
	}
}

func TestFilterAcceptsWhatIsListenedForAndNothingElse(t *testing.T) {
	frames := samples()
	for on := range 1 << len(allProtocols) {
		listen := protocols{}
		for i, p := range allProtocols {
			if on>>i&1 == 1 {
				listen[p] = true
			}
		}
		filter := passiveFilter(listen, searchPort)
		for _, p := range allProtocols {
			if got := passes(t, filter, frames[p]); got != listen[p] {
				t.Fatalf("listening for %v: a frame of %v passes: %v", listen, p, got)
			}
		}
	}
	all := passiveFilter(protocols{onDHCP: true, onMDNS: true, onSSDP: true, onNetBIOS: true, onNDP: true, onCDP: true, onDHCPv6: true}, searchPort)
	fragment := udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", make([]byte, 40))
	fragment[21] = 100
	options := slices.Concat(fragment[:14], []byte{0x46}, fragment[15:34], []byte{1, 1, 1, 1}, fragment[34:])
	options[21] = 0
	for name, c := range map[string]struct {
		frame []byte
		want  bool
	}{
		"an answer to a search":       {udpFrame(mac(9), "192.0.2.9:3000", "192.0.2.2:40000", nil), true},
		"an answer about names":       {udpFrame(mac(9), "192.0.2.9:137", "192.0.2.2:40000", nil), true},
		"SSDP over IPv6":              {udpFrame(mac(9), "[fe80::9]:3000", "[ff02::c]:1900", nil), true},
		"other UDP":                   {udpFrame(mac(9), "192.0.2.9:53", "192.0.2.2:40001", nil), false},
		"other UDP over IPv6":         {udpFrame(mac(9), "[fe80::9]:53", "[fe80::ee]:40000", nil), false},
		"a later fragment":            {fragment, false},
		"a header with options":       {options, true},
		"an ICMPv6 echo request":      {ndpFrame(mac(9), "fe80::9", "ff02::1", []byte{128, 0, 0, 0, 0, 0, 0, 0}), false},
		"a redirect":                  {ndpFrame(mac(9), "fe80::9", "ff02::1", []byte{137, 0, 0, 0, 0, 0, 0, 0}), false},
		"a router advertisement":      {ndpFrame(mac(9), "fe80::9", "ff02::1", make([]byte, 16)), false},
		"another protocol over SNAP":  {append(slices.Clone(cdpFrame(mac(9))[:20]), 0x20, 4, 0, 0, 0, 0), false},
		"a frame that ends too early": {arpClaim(mac(9), "192.0.2.9")[:13], false},
	} {
		if len(c.frame) > 54 && name == "a router advertisement" {
			c.frame[54], c.want = ndpRA, true
		}
		if got := passes(t, all, c.frame); got != c.want {
			t.Errorf("%s passes: %v", name, got)
		}
	}
}

func listenConfig(listen ...envelopev1.PassiveProtocol) Config {
	cfg := attachedConfig("192.0.2.0/24")
	cfg.Interfaces[0].Listen = listen
	return cfg
}

// listenEngine returns an engine that listens on a wire, once it does.
func listenEngine(t testing.TB, w *wire, listen ...envelopev1.PassiveProtocol) *Engine {
	t.Helper()
	e := newTestEngine(t, w, Config{})
	e.host = func() (hostState, error) {
		h := testHost()
		h.links[1].addrs = append(h.links[1].addrs, cidr("2001:db8::2/64"))
		return h, nil
	}
	if err := e.Apply(listenConfig(listen...)); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return e
}

func (w *wire) hears(frames ...[]byte) {
	for _, f := range frames {
		w.deliver(0, f)
		synctest.Wait()
		time.Sleep(time.Millisecond) // timers of the same moment run in any order
		synctest.Wait()
	}
}

func TestListeningReportsEachProtocol(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, allProtocols...)
		defer e.Stop()
		for _, p := range allProtocols {
			at := time.Now()
			w.hears(samples()[p])
			got := w.taken()
			if len(got) != 1 || got[0].ConfigVersion != 7 {
				t.Errorf("%v: %d events", p, len(got))
				continue
			}
			ev := got[0].Event
			if ev.Protocol != p || ev.Interface.Name != testLink || ev.Interface.GetAddressSpaceId() != testSpace ||
				!ev.ObservedAt.AsTime().Equal(at) || macAddr(ev.Source.Mac) != mac(9) {
				t.Errorf("%v: %v", p, ev)
			}
			hasIP := p != onARP && p != onLLDP && p != onCDP
			if (ev.Source.Ip != nil) != hasIP {
				t.Errorf("%v: its source is %v", p, ev.Source)
			}
			// The contract pairs each protocol with one field.
			if n := ev.ProtoReflect().WhichOneof(ev.ProtoReflect().Descriptor().Oneofs().ByName("event")).Number(); int(n) != 100+int(p) {
				t.Errorf("%v has field %d", p, n)
			}
		}
		h := e.Health().Listeners
		if len(h) != 1 || !h[0].Listening || h[0].Err != nil || h[0].Interface != testLink ||
			h[0].Frames != 9 || h[0].Events != 9 || h[0].Malformed != 0 {
			t.Errorf("health %+v", h)
		}
		if !w.joined.all || !slices.Contains(w.joined.join, macAddr{0x01, 0x80, 0xc2, 0, 0, 0x0e}) || !slices.Contains(w.joined.join, macAddr{0x01, 0, 0x0c, 0xcc, 0xcc, 0xcc}) {
			t.Errorf("joined %+v", w.joined)
		}
	})
}

func TestARPAndNDPEvents(t *testing.T) {
	router := []byte{ndpRA, 0, 0, 0, 64, 0xc0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}
	router = append(router, 1, 1, 2, 0, 0x5e, 0, 0x53, 1)                                                                           // source link
	router = append(router, 5, 1, 0, 0, 0, 0, 0x05, 0xdc)                                                                           // MTU
	router = append(append(router, 3, 4, 64, 0xc0, 0, 1, 0x51, 0x80, 0, 0, 0x38, 0x40, 0, 0, 0, 0), ip("2001:db8::7").AsSlice()...) // prefix, with host bits
	router = append(append(router, 25, 3, 0, 0, 0, 0, 0, 60), ip("2001:db8::53").AsSlice()...)                                      // DNS
	router = append(router, 200, 1, 0, 0, 0, 0, 0, 0)                                                                               // unknown
	arp := func(op envelopev1.ArpOperation, sender, target macAddr, from, to string) *envelopev1.PassiveEvent {
		return &envelopev1.PassiveEvent{Protocol: onARP, Source: &envelopev1.PacketSource{Mac: sender[:]}, Event: &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{
			Operation: op, SenderMac: sender[:], SenderIp: ip(from).AsSlice(), TargetMac: target[:], TargetIp: ip(to).AsSlice(),
		}}}
	}
	ndp := func(m macAddr, from string, e *envelopev1.NdpEvent) *envelopev1.PassiveEvent {
		return &envelopev1.PassiveEvent{Protocol: onNDP, Source: &envelopev1.PacketSource{Mac: m[:], Ip: ip(from).AsSlice()}, Event: &envelopev1.PassiveEvent_Ndp{Ndp: e}}
	}
	m1, m9 := mac(1), mac(9)
	for name, c := range map[string]struct {
		frame     []byte
		want      *envelopev1.PassiveEvent
		malformed int
		sighting  string
	}{
		"an ARP request": {
			appendARP(nil, m9, broadcastMAC, arpPacket{op: 1, senderMAC: m9, senderIP: ip("192.0.2.9"), targetIP: ip("192.0.2.1")}),
			arp(1, m9, macAddr{}, "192.0.2.9", "192.0.2.1"), 0, "192.0.2.9 " + m9.String(),
		},
		"an ARP probe": {
			appendARP(nil, m9, broadcastMAC, arpPacket{op: 1, senderMAC: m9, senderIP: ip("0.0.0.0"), targetIP: ip("192.0.2.9")}),
			arp(1, m9, macAddr{}, "0.0.0.0", "192.0.2.9"), 0, "",
		},
		"an ARP reply": {
			appendARP(nil, m9, m1, arpPacket{op: 2, senderMAC: m9, senderIP: ip("192.0.2.9"), targetMAC: m1, targetIP: ip("192.0.2.1")}),
			arp(2, m9, m1, "192.0.2.9", "192.0.2.1"), 0, "192.0.2.9 " + m9.String(),
		},
		"a neighbor solicitation": {
			ndpFrame(m9, "fe80::9", "ff02::1:ff00:1", solicitation("fe80::1", m9)),
			ndp(m9, "fe80::9", &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborSolicitation{NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{
				TargetIp: ip("fe80::1").AsSlice(), SourceLinkMac: m9[:],
			}}}), 0, "fe80::9 " + m9.String(),
		},
		"a duplicate address check": {
			ndpFrame(m9, "::", "ff02::1:ff00:9", solicitation("fe80::9", m9)[:24]),
			ndp(m9, "::", &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborSolicitation{NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{
				TargetIp: ip("fe80::9").AsSlice(),
			}}}), 0, "",
		},
		"a neighbor advertisement": {
			ndpFrame(m9, "fe80::9", "ff02::1", advertisement("2001:db8::9", m9, 0xa0)),
			ndp(m9, "fe80::9", &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborAdvertisement{NeighborAdvertisement: &envelopev1.NdpNeighborAdvertisement{
				TargetIp: ip("2001:db8::9").AsSlice(), TargetLinkMac: m9[:], Router: true, Override: true,
			}}}), 0, "2001:db8::9 " + m9.String(),
		},
		"an advertisement with a group's MAC, and an option that's too long": {
			ndpFrame(m9, "fe80::9", "ff02::1", append(advertisement("fe80::9", broadcastMAC, 0x40), 1, 9)),
			ndp(m9, "fe80::9", &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborAdvertisement{NeighborAdvertisement: &envelopev1.NdpNeighborAdvertisement{
				TargetIp: ip("fe80::9").AsSlice(), Solicited: true,
			}}}), 2, "",
		},
		"a router advertisement": {
			ndpFrame(m1, "fe80::1", "ff02::1", router),
			ndp(m1, "fe80::1", &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_RouterAdvertisement{RouterAdvertisement: &envelopev1.NdpRouterAdvertisement{
				RouterLifetimeSeconds: 1800, Managed: true, OtherConfig: true, SourceLinkMac: m1[:], Mtu: new(uint32(1500)),
				Prefixes: []*envelopev1.NdpPrefix{{
					Prefix: &envelopev1.IpPrefix{NetworkIp: ip("2001:db8::").AsSlice(), Length: 64}, OnLink: true, Autonomous: true,
					ValidLifetimeSeconds: 86400, PreferredLifetimeSeconds: 14400,
				}},
				DnsServerIps: [][]byte{ip("2001:db8::53").AsSlice()},
			}}}), 0, "",
		},
	} {
		p := &captured{frame: c.frame, mac: macAddr(c.frame[6:])}
		parse := parseNDPEvent
		if c.want.Protocol == onARP {
			parse = parseARPEvent
		}
		got, malformed, err := parse(p)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if diff := cmp.Diff(c.want, got, protocmp.Transform()); diff != "" || len(malformed) != c.malformed {
			t.Errorf("%s: malformed %q, (-want +got)\n%s", name, malformed, diff)
		}
		seen := ""
		if a, m, ok := sighting(got); ok {
			seen = fmt.Sprintf("%v %v", a, m)
		}
		if seen != c.sighting {
			t.Errorf("%s shows %q, want %q", name, seen, c.sighting)
		}
	}

	remote := ndpFrame(m9, "2001:db8:9::9", "ff02::1", advertisement("fe80::9", m9, 0))
	remote[ethernetHeader+7] = 254
	for name, frame := range map[string][]byte{
		"from outside the link": remote,
		"about a group":         ndpFrame(m9, "fe80::9", "ff02::1", advertisement("ff02::9", m9, 0)),
		"cut short":             ndpFrame(m9, "fe80::9", "ff02::1", advertisement("fe80::9", m9, 0)[:20]),
		"with a code":           ndpFrame(m9, "fe80::9", "ff02::1", append([]byte{ndpNA, 1}, advertisement("fe80::9", m9, 0)[2:]...)),
		"an IPv4 address":       ndpFrame(m9, "fe80::9", "ff02::1", advertisement("::ffff:192.0.2.9", m9, 0)),
	} {
		if ev, _, err := parseNDPEvent(&captured{frame: frame, mac: m9}); err == nil {
			t.Errorf("a message %s was read as %v", name, ev)
		}
	}
}

func TestRepeatsAreReportedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP, onMDNS, onSSDP)
		defer e.Stop()
		count := func(frames ...[]byte) int {
			w.hears(frames...)
			return len(w.taken())
		}
		a, b := arpClaim(mac(9), "192.0.2.9"), arpClaim(mac(8), "192.0.2.9")
		if n := count(a, a, a); n != 1 {
			t.Errorf("the same request three times gave %d events", n)
		}
		// Two hosts on one address: every turn counts.
		if n := count(b, a, b, b, a); n != 4 {
			t.Errorf("four turns gave %d events", n)
		}
		time.Sleep(repeatWindow)
		if n := count(a, a); n != 1 {
			t.Errorf("a minute later, %d events", n)
		}
		query := udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", mdnsPacket(false, "_ipp._tcp.local. 0 PTR x."))
		if n := count(query, query); n != 1 {
			t.Errorf("the same mDNS query twice gave %d events", n)
		}
		// Announcements say that something is still there.
		alive := samples()[onSSDP]
		byebye := udpFrame(mac(9), "192.0.2.9:50000", "239.255.255.250:1900", []byte(strings.Replace(ssdpAlive, "alive", "byebye", 1)))
		if n := count(alive, byebye, alive, alive); n != 4 {
			t.Errorf("four announcements gave %d events", n)
		}
		if h := e.Health().Listeners[0]; h.Repeated != 5 {
			t.Errorf("health %+v, want 5 repeats", h)
		}
	})
}

func TestAnswersToTheEyesOwnProbesAreNotReportedTwice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(9), ip: ip("192.0.2.9")})
		e := listenEngine(t, w, onARP)
		defer e.Stop()
		mustRun(t, e, sweepJob)
		w.taken()
		mustRun(t, e, refreshJob)
		if got := w.taken(); len(got) > 0 {
			t.Errorf("the answer to a refresh was reported: %v", got)
		}
		// Another host answers in its place.
		w.hears(appendARP(nil, mac(8), eyeMAC, arpPacket{op: arpReply, senderMAC: mac(8), senderIP: ip("192.0.2.9"), targetMAC: eyeMAC, targetIP: ip("192.0.2.2")}))
		if got := w.taken(); len(got) != 1 {
			t.Errorf("an answer from another MAC gave %d events", len(got))
		}
		// The host talks to someone else.
		w.hears(arpClaim(mac(9), "192.0.2.9"))
		if got := w.taken(); len(got) != 1 {
			t.Errorf("a request of the host's own gave %d events", len(got))
		}
	})
}

func TestSightingsAreRemembered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP, onNDP)
		defer e.Stop()
		w.hears(arpClaim(mac(9), "192.0.2.9"), arpClaim(mac(8), "203.0.113.8"), // this one doesn't belong here
			ndpFrame(mac(7), "2001:db8::7", "ff02::1", solicitation("fe80::1", mac(7))))
		all := func(netip.Addr) bool { return true }
		if got := e.names.due(testLink, time.Now(), DefaultNamesGoodFor, all); !slices.Equal(got, ips("192.0.2.9", "2001:db8::7")) {
			t.Errorf("addresses to look up: %v", got)
		}
		if got := e.known.pairs(testLink, everyIPv6); !slices.Equal(got, []arpPair{{ip("2001:db8::7"), mac(7)}}) {
			t.Errorf("IPv6 hosts to probe: %v", got)
		}
		if got := e.known.pairs(testLink, everyIPv4); len(got) > 0 {
			t.Errorf("IPv4 hosts to refresh: %v", got)
		}
	})
}

func TestHostileFramesAreCountedAndLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP, onMDNS, onLLDP)
		defer e.Stop()
		w.hears(udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", []byte("not DNS")),
			// Not from the mDNS port, and not from this link.
			udpFrame(mac(9), "192.0.2.9:4000", "192.0.2.2:5353", mdnsPacket(true, "a.local. 120 A 192.0.2.9")),
			udpFrame(mac(9), "198.51.100.9:5353", "192.0.2.2:5353", mdnsPacket(true, "a.local. 120 A 192.0.2.9")),
			append(slices.Clone(lldpFrame(mac(9))[:14]), 0))
		if got := w.taken(); len(got) > 0 {
			t.Errorf("events %v", got)
		}
		if h := e.Health().Listeners[0]; h.Malformed != 2 || !strings.Contains(h.LastMalformed, mac(9).String()) {
			t.Errorf("health %+v", h)
		}
		time.Sleep(time.Second)
		for i := range 3 * maxEvents {
			w.deliver(0, arpClaim(macAddr{2, 0, 0, 0, byte(i >> 8), byte(i)}, fmt.Sprintf("192.0.2.%d", i%250+3)))
		}
		synctest.Wait()
		if got := w.taken(); len(got) != maxEvents {
			t.Errorf("%d events within a second, and %d are allowed", len(got), maxEvents)
		}
		if h := e.Health().Listeners[0]; h.OverLimit != 2*maxEvents {
			t.Errorf("health %+v", h)
		}
		time.Sleep(time.Second)
		w.hears(arpClaim(mac(77), "192.0.2.77"))
		if got := w.taken(); len(got) != 1 {
			t.Errorf("%d events a second later", len(got))
		}
	})
}

func TestListeningRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		var host atomic.Pointer[hostState]
		var guard atomic.Pointer[error]
		host.Store(new(hostState))
		e, err := New(Options{Events: w.report, Guard: func() error {
			if err := guard.Load(); err != nil {
				return *err
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		e.host = func() (hostState, error) { return *host.Load(), nil }
		e.openLink = w.open
		joined := 0
		e.joinGroups = func(hostLink, protocols) (uint16, func(), error) {
			joined++
			return searchPort, func() { joined-- }, nil
		}
		if err := e.Apply(listenConfig(onARP)); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()
		state := func() ListenHealth { synctest.Wait(); return e.Health().Listeners[0] }
		if h := state(); h.Listening || h.Err == nil || !strings.Contains(h.Err.Error(), "vlan5 is missing") {
			t.Errorf("without its interface: %+v", h)
		}
		host.Store(new(testHost()))
		time.Sleep(listenRetry)
		if h := state(); !h.Listening || h.Err != nil {
			t.Errorf("once it's there: %+v", h)
		}
		w.fail(unix.ENETDOWN)
		if h := state(); h.Listening || h.Err == nil {
			t.Errorf("when it goes down: %+v", h)
		}
		time.Sleep(listenRetry)
		if h := state(); !h.Listening {
			t.Errorf("once it's back: %+v", h)
		}
		guard.Store(new(errors.New("the guard is gone")))
		time.Sleep(guardInterval)
		if h := state(); h.Listening || h.Err == nil || !strings.Contains(h.Err.Error(), "the guard is gone") {
			t.Errorf("without a guard: %+v", h)
		}
		w.hears(arpClaim(mac(9), "192.0.2.9"))
		if got := w.taken(); len(got) > 0 {
			t.Errorf("events without a guard: %v", got)
		}
		guard.Store(nil)
		time.Sleep(listenRetry)
		w.hears(arpClaim(mac(9), "192.0.2.9"))
		if got := w.taken(); len(got) != 1 {
			t.Errorf("%d events once the guard is back", len(got))
		}
		at := time.Now()
		e.Stop()
		if took := time.Since(at); took > 0 {
			t.Errorf("it took %v to stop", took)
		}
		w.hears(arpClaim(mac(8), "192.0.2.8"))
		if got := w.taken(); len(got) > 0 || joined != 0 || len(w.conns) != 0 {
			t.Errorf("after Stop: events %v, %d groups joined, %d connections", got, joined, len(w.conns))
		}
	})
}

func TestListenConfigValidation(t *testing.T) {
	c := listenConfig(onLLDP, onCDP)
	c.Interfaces = append(c.Interfaces, Interface{Name: "eth0", Listen: []envelopev1.PassiveProtocol{onLLDP, onCDP}})
	if err := c.Validate(); err != nil {
		t.Errorf("a good config: %v", err)
	}
	c.Interfaces[1].Listen = append(c.Interfaces[1].Listen, onARP)
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "no address space") {
		t.Errorf("ARP without an address space: %v", err)
	}
	if err := new(listenConfig(99)).Validate(); err == nil || !strings.Contains(err.Error(), "no parser") {
		t.Errorf("an unknown protocol: %v", err)
	}
	e, err := New(Options{Guard: func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(listenConfig(onARP)); err == nil {
		t.Error("a config that listens was applied, and nobody takes the events")
	}
}

const ippService = `_ipp._tcp.local. 120 PTR Front\032Desk._ipp._tcp.local.`

// questionsSent returns when each mDNS query over IPv4 was sent, and what it asked for.
func (w *wire) questionsSent() (at []time.Time, names []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.sent {
		src, dst, payload, ok := parseUDP(s.frame)
		if !ok || dst != mdnsGroup4 {
			continue
		}
		m := new(dns.Msg)
		if src != addrPort("192.0.2.2:5353") || m.Unpack(payload) != nil || m.Response || m.RecursionDesired || m.Id != 0 {
			names = append(names, "malformed")
			continue
		}
		for _, q := range m.Question {
			at, names = append(at, s.at), append(names, q.Name)
		}
	}
	return at, names
}

// An eye that's only to listen doesn't ask for a service that runs out, and doesn't say that nobody answered.
// That goes from the moment when the config changes, also if nothing else does.
func TestAQuietEyeAsksForNothing(t *testing.T) {
	announce := udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", mdnsPacket(true, ippService))
	quietly := func(quiet bool) Config {
		cfg := listenConfig(onMDNS, onSSDP, onNetBIOS)
		cfg.Interfaces[0].Quiet = quiet
		return cfg
	}
	for name, change := range map[string][]bool{"from the start": {true}, "after it has asked": {false, true}, "and it asks again later": {true, false}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &wire{}
				e := listenEngine(t, w)
				defer e.Stop()
				for _, quiet := range change {
					if err := e.Apply(quietly(quiet)); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					before, _ := w.questionsSent()
					w.hears(announce)
					if got := w.taken(); len(got) != 1 || got[0].Event.GetMdns().GetMessage() == nil {
						t.Fatalf("quiet %t: it heard %v", quiet, got)
					}
					time.Sleep(3 * time.Minute)
					synctest.Wait()
					after, names := w.questionsSent()
					if asked := len(after) - len(before); asked > 0 == quiet {
						t.Errorf("quiet %t: it asked %d times, for %v", quiet, asked, names)
					}
					if events := w.taken(); len(events) > 0 == quiet {
						t.Errorf("quiet %t: it reported %d times that nobody answers", quiet, len(events))
					}
					if err := e.Ask(t.Context(), testLink); errors.Is(err, ErrQuiet) != quiet {
						t.Errorf("quiet %t: told to ask, it says %v", quiet, err)
					}
				}
			})
		})
	}
}

func TestServicesAreAskedForAgain(t *testing.T) {
	announce := udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", mdnsPacket(true, ippService))
	// The tracker's own tests cover when it asks. These cover that it's driven.
	t.Run("and reported when nobody answers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			e := listenEngine(t, w, onMDNS)
			defer e.Stop()
			heard := time.Now()
			w.hears(announce)
			w.taken()
			time.Sleep(2 * time.Minute)
			synctest.Wait()
			at, names := w.questionsSent()
			if len(at) != 4 || slices.ContainsFunc(names, func(n string) bool { return n != "_ipp._tcp.local." }) {
				t.Fatalf("asked for %v at %v", names, at)
			}
			for i, percent := range []time.Duration{80, 85, 90, 95} {
				if got, want := at[i].Sub(heard), 2*time.Minute/100*percent; got < want || got > want+time.Second {
					t.Errorf("question %d came after %v, want %v", i, got, want)
				}
			}
			got := w.taken()
			if len(got) != 1 {
				t.Fatalf("%d events", len(got))
			}
			u := got[0].Event.GetMdns().GetUnanswered()
			if u.GetName() != "_ipp._tcp.local." || len(u.GetQueriedAt()) != 4 || got[0].Event.Interface.GetName() != testLink ||
				got[0].Event.Source != nil || !u.LastHeardAt.AsTime().Equal(heard) || got[0].Event.ObservedAt == nil {
				t.Errorf("event %v", got[0].Event)
			}
		})
	})
	t.Run("and kept when somebody does", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			e := listenEngine(t, w, onMDNS)
			defer e.Stop()
			w.hears(announce)
			w.mu.Lock()
			w.hear = func(frame []byte) { w.deliver(20*time.Millisecond, announce) }
			w.mu.Unlock()
			time.Sleep(10 * time.Minute)
			for _, ev := range w.taken() {
				if ev.Event.GetMdns().GetUnanswered() != nil {
					t.Fatalf("event %v", ev.Event)
				}
			}
		})
	})
	t.Run("and silence means nothing if frames were dropped", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			e := listenEngine(t, w, onMDNS)
			defer e.Stop()
			w.hears(announce)
			w.taken()
			time.Sleep(110 * time.Second)
			w.mu.Lock()
			w.dropped = 1
			w.mu.Unlock()
			time.Sleep(time.Minute)
			if got := w.taken(); len(got) > 0 {
				t.Errorf("event %v", got[0].Event)
			}
			if h := e.Health().Listeners[0]; h.Dropped == 0 {
				t.Errorf("health %+v", h)
			}
		})
	})
	t.Run("across a new config", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			e := listenEngine(t, w, onMDNS)
			defer e.Stop()
			w.hears(announce)
			time.Sleep(time.Minute)
			if err := e.Apply(listenConfig(onMDNS, onARP)); err != nil {
				t.Fatal(err)
			}
			w.taken()
			time.Sleep(2 * time.Minute)
			if got := w.taken(); len(got) != 1 || got[0].Event.GetMdns().GetUnanswered() == nil {
				t.Errorf("events %v", got)
			}
		})
	})
}

func TestAsk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(9), ip: ip("192.0.2.9")}, &arpHost{mac: mac(8), ip: ip("192.0.2.8")})
		e := listenEngine(t, w, onMDNS, onSSDP, onNetBIOS)
		defer e.Stop()
		mustRun(t, e, sweepJob)
		cfg := listenConfig(onMDNS, onSSDP, onNetBIOS)
		cfg.Exclude = cidrs("192.0.2.8/32") // it was swept before that
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		w.mu.Lock()
		w.sent = nil
		w.hear = func(frame []byte) {
			if _, dst, payload, ok := parseUDP(frame); ok && dst == mdnsGroup4 {
				m := new(dns.Msg)
				if m.Unpack(payload) == nil && m.Question[0].Name == allTypes {
					w.deliver(100*time.Millisecond, udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353",
						mdnsPacket(true, allTypes+" 4500 PTR _ipp._tcp.local.", allTypes+" 4500 PTR _smb._tcp.local.")))
				}
			}
		}
		w.mu.Unlock()
		if err := e.Ask(t.Context(), testLink); err != nil {
			t.Fatal(err)
		}
		_, names := w.questionsSent()
		if want := []string{allTypes, "_ipp._tcp.local.", "_smb._tcp.local."}; !slices.Equal(names, want) {
			t.Errorf("asked for %q, want %q", names, want)
		}
		var to []string
		for _, s := range w.sent {
			src, dst, payload, ok := parseUDP(s.frame)
			switch {
			case !ok:
				t.Errorf("sent % x", s.frame)
				continue
			case dst == ssdpGroup:
				if src != addrPort("192.0.2.2:40000") || !strings.HasPrefix(string(payload), "M-SEARCH * HTTP/1.1\r\n") || !strings.HasSuffix(string(payload), "\r\n\r\n") {
					t.Errorf("searched from %v with %q", src, payload)
				}
			case dst.Port() == portNetBIOS:
				if src != addrPort("192.0.2.2:40000") || len(payload) != 50 || macAddr(s.frame) != mac(9) {
					t.Errorf("asked %v for names from %v with % x", dst, src, payload)
				}
			}
			to = append(to, dst.String())
		}
		want := []string{"224.0.0.251:5353", "[ff02::fb]:5353", "239.255.255.250:1900", "192.0.2.9:137", "224.0.0.251:5353", "[ff02::fb]:5353"}
		if !slices.Equal(to, want) {
			t.Errorf("sent to %v, want %v", to, want)
		}
	})
}

func TestAskNeedsSomebodyListening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := newTestEngine(t, w, listenConfig())
		if err := e.Ask(t.Context(), testLink); !errors.Is(err, ErrNotInConfig) {
			t.Errorf("on an interface that isn't listened on: %v", err)
		}
		e.host = func() (hostState, error) { return hostState{}, nil }
		if err := e.Apply(listenConfig(onMDNS)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := e.Ask(t.Context(), testLink); !errors.Is(err, ErrNotListening) {
			t.Errorf("on an interface that's missing: %v", err)
		}
		e.Stop()
		if err := e.Ask(t.Context(), testLink); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("after Stop: %v", err)
		}
	})
}

func TestOneAskAtATimeAndItStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onMDNS)
		first := make(chan error, 1)
		go func() { first <- e.Ask(t.Context(), testLink) }()
		synctest.Wait()
		if err := e.Ask(t.Context(), testLink); !errors.Is(err, ErrBusy) {
			t.Errorf("a second one: %v", err)
		}
		at := time.Now()
		e.Stop()
		if took := time.Since(at); took > 0 {
			t.Errorf("it took %v to stop", took)
		}
		if err := <-first; err == nil {
			t.Error("an interrupted round is reported as done")
		}
	})
}

func TestMDNSQueriesFitInTheirPackets(t *testing.T) {
	var questions []*envelopev1.MdnsQuestion
	want := 0
	for i := range 100 {
		questions = append(questions, &envelopev1.MdnsQuestion{Name: fmt.Sprintf("%s-%d._tcp.local.", strings.Repeat("x", 50), i), Type: 12})
		want++
		if i%30 == 0 {
			questions = append(questions, &envelopev1.MdnsQuestion{Name: strings.Repeat("y", 64) + ".local.", Type: 12}) // no such name can exist
		}
	}
	got := 0
	packets := mdnsQueries(questions)
	for _, p := range packets {
		m := new(dns.Msg)
		if err := m.Unpack(p); err != nil || len(p) > maxQuery {
			t.Errorf("a query of %d bytes: %v", len(p), err)
		}
		got += len(m.Question)
	}
	if got != want || len(packets) < 2 {
		t.Errorf("%d questions in %d packets, want %d", got, len(packets), want)
	}
	if got := mdnsQueries(nil); len(got) != 0 {
		t.Errorf("no questions make %d packets", len(got))
	}
}

// With any known hosts, exclusions and rate, a round of queries reaches everyone it should,
// nobody who's excluded, and stays under the rate.
func TestPropertyAsk(t *testing.T) {
	for seed := range seeds(t, 150) {
		rnd := randomFor(seed)
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			e := listenEngine(t, w, onNetBIOS, onMDNS, onSSDP)
			defer e.Stop()
			for range rnd.IntN(60) {
				a := netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))})
				e.known.answered(testLink, arpPair{a, mac(byte(1 + rnd.IntN(250)))}, time.Now())
			}
			cfg := listenConfig(onNetBIOS, onMDNS, onSSDP)
			for range rnd.IntN(4) {
				cfg.Exclude = append(cfg.Exclude, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))}), 26+rnd.IntN(7)))
			}
			rate := 1 + rnd.IntN(300)
			cfg.Interfaces[0].Rate = rate
			if err := e.Apply(cfg); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			w.mu.Lock()
			w.sent = nil
			w.mu.Unlock()
			if rnd.IntN(3) == 0 {
				time.AfterFunc(time.Duration(rnd.IntN(3000))*time.Millisecond, func() {
					at := time.Now()
					e.Stop()
					if took := time.Since(at); took > 0 {
						t.Errorf("seed %d: stopping took %v", seed, took)
					}
				})
			}
			err := e.Ask(t.Context(), testLink)
			excluded := func(a netip.Addr) bool {
				return a == ip("192.0.2.2") || slices.ContainsFunc(cfg.Exclude, func(p netip.Prefix) bool { return p.Masked().Contains(a) })
			}
			want := map[arpPair]bool{}
			for _, p := range e.known.pairs(testLink, everyIPv4) {
				if !excluded(p.ip) {
					want[p] = true
				}
			}
			for _, s := range w.sent {
				if _, dst, _, ok := parseUDP(s.frame); ok && dst.Port() == portNetBIOS {
					p := arpPair{dst.Addr(), macAddr(s.frame)}
					if !want[p] {
						t.Errorf("seed %d: asked %v, which it shouldn't, or twice", seed, p)
					}
					delete(want, p)
				}
			}
			if err == nil && len(want) > 0 {
				t.Errorf("seed %d: these weren't asked: %v", seed, want)
			}
			if err := checkRate(w.sentAt(), rate, limiterBurst(rate), 0); err != nil {
				t.Errorf("seed %d: a rate of %d: %v", seed, rate, err)
			}
		})
		if t.Failed() {
			return
		}
	}
}

func TestFrameReplayStartsNoListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Bool
		e, err := New(Options{Guard: func() error {
			started.Store(true)
			return errors.New("offline replay")
		}})
		if err != nil {
			t.Fatal(err)
		}
		l := newListener(e, &configured{cfg: &Config{}}, Interface{Name: testLink})
		synctest.Wait()
		if l.stop != nil {
			l.stop()
			l.work.Wait()
		}
		if started.Load() {
			t.Fatal("constructing the decoder started a background listener")
		}
	})
}

// Whatever arrives, reading it never panics, every event can be sent, and the filter lets
// through everything that would make one.
func FuzzCapture(f *testing.F) {
	for _, frame := range samples() {
		f.Add(uint16(1<<len(allProtocols)-1), frame)
	}
	f.Add(uint16(1<<6), ndpFrame(mac(1), "fe80::1", "ff02::1", append([]byte{ndpRA, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 1, 1, 2, 0, 0, 0, 0, 1)))
	link := testHost().links[1]
	link.addrs = append(link.addrs, cidr("2001:db8::2/64"))
	f.Fuzz(func(t *testing.T, on uint16, frame []byte) {
		if len(frame) < ethernetHeader {
			return
		}
		iface := Interface{Name: testLink, AddressSpaceID: testSpace}
		listen := protocols{}
		for i, p := range allProtocols {
			if on>>i&1 == 1 {
				listen[p] = true
				iface.Listen = append(iface.Listen, p)
			}
		}
		var events []*envelopev1.PassiveEvent
		e, err := New(Options{Guard: func() error { return nil }, Events: func(ev Event) { events = append(events, ev.Event) }})
		if err != nil {
			t.Fatal(err)
		}
		l := newListener(e, &configured{cfg: &Config{}}, iface)
		passed := passes(t, passiveFilter(listen, searchPort), frame)
		l.receive(link, searchPort, slices.Clone(frame), time.Unix(1, 0))
		if !passed && len(events) > 0 {
			t.Errorf("the filter would have dropped the frame of %v", events)
		}
		for _, ev := range events {
			if !listen[ev.Protocol] || len(ev.Source.Mac) != 6 || ev.Event == nil {
				t.Errorf("event %v", ev)
			}
			if b, err := proto.Marshal(ev); err != nil || len(b) > 128<<10 {
				t.Errorf("it can't be sent, with %d bytes: %v", len(b), err)
			}
		}
		if strings.Contains(l.health.LastMalformed, "panicked") {
			t.Error(l.health.LastMalformed)
		}
	})
}

// Turns of random hosts on random addresses: the last MAC that was reported for an address
// is always the last one that was heard.
func TestPropertyRepeatsNeverHideATurn(t *testing.T) {
	for seed := range seeds(t, 500) {
		rnd := rand.New(rand.NewPCG(seed, 2))
		r := newRepeats()
		at := time.Unix(1000, 0)
		reported := map[netip.Addr]macAddr{}
		last := map[arpPair]time.Time{}
		for range 200 {
			at = at.Add(time.Duration(rnd.IntN(20000)) * time.Millisecond)
			pair := arpPair{netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(3))}), mac(byte(1 + rnd.IntN(3)))}
			p := &captured{frame: arpClaim(pair.mac, pair.ip.String()), mac: pair.mac}
			ev, _, err := parseARPEvent(p)
			if err != nil {
				t.Fatal(err)
			}
			if !r.repeated(ev, pair.ip, pair.mac, at) {
				reported[pair.ip], last[pair] = pair.mac, at
			} else if at.Sub(last[pair]) >= repeatWindow {
				t.Fatalf("seed %d: %v wasn't reported for %v", seed, pair, at.Sub(last[pair]))
			}
			if reported[pair.ip] != pair.mac {
				t.Fatalf("seed %d: %v was heard, and the last report has %v", seed, pair, reported[pair.ip])
			}
		}
	}
}
