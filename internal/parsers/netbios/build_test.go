package netbios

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

func u16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }

// padded is a name's 16 bytes.
func padded(name string, suffix byte) []byte {
	b := []byte(name)
	for len(b) < 15 {
		b = append(b, ' ')
	}
	return append(b, suffix)
}

// wire is a name's 16 bytes the way packets have them, with no scope.
func wire(raw []byte) []byte {
	b := []byte{32}
	for _, c := range raw {
		b = append(b, 'A'+c>>4, 'A'+c&0xf)
	}
	return append(b, 0)
}

// Flags and operations, with the bits that senders usually set.
const (
	flagResponse = 0x8000
	flagUsual    = 0x0110 // recursion desired, broadcast

	queryPacket    = 0<<11 | flagUsual
	registerPacket = 5<<11 | flagUsual
	releasePacket  = 6<<11 | flagUsual
	refreshPacket  = 8<<11 | flagUsual
	answerPacket   = flagResponse | 0x0400
)

func header(flags, questions, answers, authorities, additionals uint16) []byte {
	return join(u16(0x4e42), u16(flags), u16(questions), u16(answers), u16(authorities), u16(additionals))
}

func question(name []byte, kind uint16) []byte { return join(name, u16(kind), u16(1)) }

func record(name []byte, kind uint16, data ...[]byte) []byte {
	d := join(data...)
	return join(name, u16(kind), u16(1), []byte{0, 4, 0x93, 0xe0}, u16(uint16(len(d))), d)
}

// toQuestion is a pointer to the question's name, which records use.
var toQuestion = []byte{0xc0, 12}

func address(flags uint16, a string) []byte { return join(u16(flags), ip(a)) }

// claimPacket is a registration, a refresh or a release.
func claimPacket(flags uint16, name []byte, data []byte) []byte {
	return join(header(flags, 1, 0, 0, 1), question(wire(name), 0x20), record(toQuestion, 0x20, data))
}

// statusName is a name in a node status.
func statusName(name string, suffix byte, flags uint16) []byte {
	return join(padded(name, suffix), u16(flags))
}

func statusPacket(count byte, rest ...[]byte) []byte {
	return join(header(answerPacket, 0, 1, 0, 0), record(wire(append([]byte{'*'}, make([]byte, 15)...)), 0x21, []byte{count}, join(rest...)))
}

// packet is what's around a message.
type packet struct {
	fromMAC, toMAC string
	from, to       string
	fromPort       uint16
	toPort         uint16
	vlans          []uint16
	trailer        int // bytes of Ethernet padding
	cut            int // bytes missing from the end
}

func (p packet) frame(t testing.TB, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mac(p.fromMAC), DstMAC: mac(p.toMAC)}
	stack := []gopacket.SerializableLayer{eth}
	next := &eth.EthernetType
	for _, id := range p.vlans {
		tag := &layers.Dot1Q{VLANIdentifier: id}
		*next = layers.EthernetTypeDot1Q
		next = &tag.Type
		stack = append(stack, tag)
	}
	*next = layers.EthernetTypeIPv4
	h := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: ip(p.from), DstIP: ip(p.to)}
	udp := &layers.UDP{SrcPort: layers.UDPPort(p.fromPort), DstPort: layers.UDPPort(p.toPort)}
	if err := udp.SetNetworkLayerForChecksum(h); err != nil {
		t.Fatal(err)
	}
	stack = append(stack, h, udp, gopacket.Payload(payload))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, stack...); err != nil {
		t.Fatal(err)
	}
	b := append(buf.Bytes(), make([]byte, p.trailer)...)
	return b[:len(b)-p.cut]
}

var (
	broadcast = packet{
		fromMAC: "02:00:5e:00:00:0a", toMAC: "ff:ff:ff:ff:ff:ff",
		from: "192.0.2.10", to: "192.0.2.255", fromPort: 137, toPort: 137,
	}
	// toEye answers the eye, which asks from a port of its own.
	toEye = packet{
		fromMAC: "02:00:5e:00:00:0a", toMAC: "02:00:5e:00:00:02",
		from: "192.0.2.10", to: "192.0.2.2", fromPort: 137, toPort: 40137,
	}
)

func (p packet) with(change func(*packet)) packet {
	change(&p)
	return p
}

func (p packet) source() *envelopev1.PacketSource {
	return &envelopev1.PacketSource{Mac: mac(p.fromMAC), Ip: ip(p.from)}
}
