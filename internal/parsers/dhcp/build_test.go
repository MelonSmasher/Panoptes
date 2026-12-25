package dhcp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// These build packets, malformed ones too, without any of the parser's code.

func ip(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func mac(s string) []byte {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func join(parts ...[]byte) []byte {
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}

// opt is a DHCPv4 option.
func opt(code byte, value ...byte) []byte {
	return join([]byte{code, byte(len(value))}, value)
}

func text4(code byte, value string) []byte { return opt(code, []byte(value)...) }

var end = []byte{255}

// message4 is a DHCPv4 message. The zero value of a field is what a client leaves it as.
type message4 struct {
	op, hardware, length byte
	client, your, relay  string
	mac                  string
	server, file         []byte
	options              []byte
}

const xid = 0x1a2b3c4d

func (m message4) bytes() []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	if m.op != 0 {
		b[0] = m.op
	}
	if m.hardware != 0 {
		b[1], b[2] = m.hardware, m.length
	}
	binary.BigEndian.PutUint32(b[4:], xid)
	for at, a := range map[int]string{12: m.client, 16: m.your, 24: m.relay} {
		if a != "" {
			copy(b[at:], ip(a))
		}
	}
	if m.mac == "" {
		m.mac = "02:00:5e:00:00:0a"
	}
	copy(b[28:], mac(m.mac))
	copy(b[44:108], m.server)
	copy(b[108:236], m.file)
	copy(b[236:], []byte{99, 130, 83, 99})
	return append(b, m.options...)
}

// opt6 is a DHCPv6 option.
func opt6(code uint16, value ...[]byte) []byte {
	v := join(value...)
	b := binary.BigEndian.AppendUint16(nil, code)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func u16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }
func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func message6(kind byte, options ...[]byte) []byte {
	return join([]byte{kind, 0x5e, 0x00, 0x01}, join(options...))
}

func relay6(kind byte, link, peer string, options ...[]byte) []byte {
	return join([]byte{kind, 0}, ip(link), ip(peer), join(options...))
}

func address6(a string, preferred, valid uint32) []byte {
	return opt6(5, ip(a), u32(preferred), u32(valid))
}

func prefix6(p string, preferred, valid uint32) []byte {
	x := netip.MustParsePrefix(p)
	return opt6(26, u32(preferred), u32(valid), []byte{byte(x.Bits())}, x.Addr().AsSlice())
}

// packet is what's around a message.
type packet struct {
	fromMAC, toMAC string
	from, to       string // IP addresses
	fromPort       uint16
	toPort         uint16
	vlans          []uint16
	trailer        int // bytes of Ethernet padding
	cut            int // bytes missing from the end
}

func (p packet) frame(t testing.TB, payload []byte) []byte {
	t.Helper()
	var stack []gopacket.SerializableLayer
	eth := &layers.Ethernet{SrcMAC: mac(p.fromMAC), DstMAC: mac(p.toMAC)}
	stack = append(stack, eth)
	next := &eth.EthernetType
	for _, id := range p.vlans {
		tag := &layers.Dot1Q{VLANIdentifier: id}
		*next = layers.EthernetTypeDot1Q
		next = &tag.Type
		stack = append(stack, tag)
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(p.fromPort), DstPort: layers.UDPPort(p.toPort)}
	var err error
	if src := netip.MustParseAddr(p.from); src.Is4() {
		*next = layers.EthernetTypeIPv4
		h := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: ip(p.from), DstIP: ip(p.to)}
		err = udp.SetNetworkLayerForChecksum(h)
		stack = append(stack, h, udp)
	} else {
		*next = layers.EthernetTypeIPv6
		h := &layers.IPv6{Version: 6, HopLimit: 1, NextHeader: layers.IPProtocolUDP, SrcIP: ip(p.from), DstIP: ip(p.to)}
		err = udp.SetNetworkLayerForChecksum(h)
		stack = append(stack, h, udp)
	}
	if err != nil {
		t.Fatal(err)
	}
	stack = append(stack, gopacket.Payload(payload))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, stack...); err != nil {
		t.Fatal(err)
	}
	b := append(buf.Bytes(), make([]byte, p.trailer)...)
	return b[:len(b)-p.cut]
}

// The packets that carry most messages.
var (
	fromClient = packet{
		fromMAC: "02:00:5e:00:00:0a", toMAC: "ff:ff:ff:ff:ff:ff",
		from: "0.0.0.0", to: "255.255.255.255", fromPort: 68, toPort: 67,
	}
	fromRouter = packet{
		fromMAC: "02:00:5e:00:01:01", toMAC: "02:00:5e:00:00:0a",
		from: "192.0.2.1", to: "192.0.2.10", fromPort: 67, toPort: 68,
	}
	fromClient6 = packet{
		fromMAC: "02:00:5e:00:00:0a", toMAC: "33:33:00:01:00:02",
		from: "fe80::5eff:fe00:a", to: "ff02::1:2", fromPort: 546, toPort: 547,
	}
	fromRouter6 = packet{
		fromMAC: "02:00:5e:00:01:01", toMAC: "02:00:5e:00:00:35",
		from: "2001:db8:0:30::1", to: "2001:db8::53", fromPort: 547, toPort: 547,
	}
)

func (p packet) with(change func(*packet)) packet {
	change(&p)
	return p
}

func (p packet) source() *envelopev1.PacketSource {
	return &envelopev1.PacketSource{Mac: mac(p.fromMAC), Ip: ip(p.from)}
}

var (
	clientDUID = join([]byte{0, 3, 0, 1}, mac("02:00:5e:00:00:0a"))
	serverDUID = join([]byte{0, 3, 0, 1}, mac("02:00:5e:00:01:01"))
)
