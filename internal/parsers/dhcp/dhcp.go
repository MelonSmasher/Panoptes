// Package dhcp reads the DHCPv4 and DHCPv6 messages that an eye overhears, and turns each
// one into the contract's event.
//
// Its functions are pure: no sockets, no clock, and nothing they return shares memory with
// the input, so a capture buffer can be reused right away.
//
// The input comes from strangers. Each parser returns three things:
//   - the event, with every field that could be read
//   - the problems: what in the message was malformed. A malformed option is left out of the
//     event, never guessed at, so the rest of the event is still good. They're for counting
//     and logging, there are only a few of them, and they never quote the message.
//   - an error, if there's no event at all. ErrNotReported means that nothing is wrong with
//     the packet, but the contract has no event for it.
package dhcp

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// ErrNotReported is the error for a packet that isn't malformed, but that no event exists
// for: BOOTP without DHCP, a message type that isn't in the contract, an IP fragment, or
// something that isn't DHCP.
var ErrNotReported = errors.New("nothing to report")

// ParseFrame reads an Ethernet frame that has a DHCPv4 or DHCPv6 message in it, with or
// without VLAN tags. The event has its protocol and source set. The caller, who knows where
// and when the frame was heard, sets the interface and the time.
//
// Checksums aren't checked: a frame that the eye's own host sent often has none yet.
func ParseFrame(frame []byte) (event *envelopev1.PassiveEvent, malformed []string, err error) {
	var (
		eth     layers.Ethernet
		tag     layers.Dot1Q
		ip4     layers.IPv4
		ip6     layers.IPv6
		skipper layers.IPv6ExtensionSkipper
		udp     layers.UDP
		found   []gopacket.LayerType
	)
	headers := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &tag, &ip4, &ip6, &skipper, &udp)
	headers.IgnoreUnsupported = true
	if err := headers.DecodeLayers(frame, &found); err != nil {
		return nil, nil, fmt.Errorf("the frame's headers: %w", err)
	}
	var packets []gopacket.LayerType
	for _, l := range found {
		if l == layers.LayerTypeIPv4 || l == layers.LayerTypeIPv6 {
			packets = append(packets, l)
		}
	}
	// Two IP headers are a tunnel, and then the frame's MAC address and the inner packet's
	// IP address don't belong together.
	if len(packets) != 1 || !slices.Contains(found, layers.LayerTypeUDP) {
		return nil, nil, fmt.Errorf("%w: not a whole UDP packet", ErrNotReported)
	}

	event = &envelopev1.PassiveEvent{Source: &envelopev1.PacketSource{Mac: bytes.Clone(eth.SrcMAC)}}
	var p problems
	if headers.Truncated {
		p.add("the frame was cut short")
	}
	between := func(a, b layers.UDPPort) bool {
		return udp.SrcPort == a || udp.SrcPort == b || udp.DstPort == a || udp.DstPort == b
	}
	switch isV4 := packets[0] == layers.LayerTypeIPv4; {
	case isV4 && between(67, 68):
		v4, more, err := ParseV4(udp.Payload)
		if err != nil {
			return nil, nil, err
		}
		p.addAll(more)
		event.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP
		event.Source.Ip = bytes.Clone(ip4.SrcIP)
		event.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: v4}
	case !isV4 && between(546, 547):
		v6, more, err := ParseV6(udp.Payload)
		if err != nil {
			return nil, nil, err
		}
		p.addAll(more)
		src, ok := ipv6(ip6.SrcIP)
		if !ok {
			return nil, nil, errors.New("the packet's source is an IPv4 address in an IPv6 header")
		}
		event.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6
		event.Source.Ip = src
		event.Event = &envelopev1.PassiveEvent_Dhcpv6{Dhcpv6: v6}
	default:
		return nil, nil, fmt.Errorf("%w: not DHCP's ports", ErrNotReported)
	}
	return event, p, nil
}

// Fingerprint writes a DhcpEvent's parameter request list the way fingerprint databases and
// searches do: "1,3,6,15". It's empty for a client that didn't send one.
func Fingerprint(parameterRequestList []uint32) string {
	var b strings.Builder
	for i, option := range parameterRequestList {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatUint(uint64(option), 10))
	}
	return b.String()
}

// maxProblems is how many problems are kept for one message. A hostile one can have
// thousands, and the first few say enough.
const maxProblems = 8

type problems []string

func (p *problems) add(format string, args ...any) {
	if len(*p) < maxProblems {
		*p = append(*p, fmt.Sprintf(format, args...))
	}
}

func (p *problems) addAll(more []string) {
	*p = append(*p, more[:min(len(more), maxProblems-len(*p))]...)
}

// text makes bytes from the network safe for a string field. Some senders end their text
// with zero bytes, which aren't part of it. Any other zero byte is replaced like invalid
// UTF-8 is, because PostgreSQL can't store one.
func text(b []byte) string {
	s := strings.ReplaceAll(string(bytes.TrimRight(b, "\x00")), "\x00", "\uFFFD")
	return strings.ToValidUTF8(s, "\uFFFD")
}

// domainName reads a name in DNS's own format, without compression, which DHCP doesn't
// allow. A client that only knows the first part of its name leaves out the final zero.
func domainName(wire []byte) (string, error) {
	if len(wire) > 255 {
		return "", fmt.Errorf("the name is %d bytes long, and 255 is the most", len(wire))
	}
	var labels []string
	for len(wire) > 0 {
		n := int(wire[0])
		wire = wire[1:]
		switch {
		case n == 0 && len(wire) > 0:
			return "", fmt.Errorf("%d bytes follow the end of the name", len(wire))
		case n == 0:
			return strings.Join(labels, "."), nil
		case n > 63:
			return "", fmt.Errorf("a label's length is %d, and 63 is the most", n)
		case n > len(wire):
			return "", fmt.Errorf("a label's length is %d, and %d bytes are left", n, len(wire))
		case bytes.IndexByte(wire[:n], '.') >= 0:
			return "", errors.New("a label has a dot in it")
		}
		labels = append(labels, text(wire[:n]))
		wire = wire[n:]
	}
	return strings.Join(labels, "."), nil
}

// ipv6 copies an IPv6 address. It refuses an IPv4 address in IPv6 form, which the contract
// doesn't allow, and which has no business in DHCPv6.
func ipv6(b []byte) ([]byte, bool) {
	addr, ok := netip.AddrFromSlice(b)
	if !ok || !addr.Is6() || addr.Is4In6() {
		return nil, false
	}
	return bytes.Clone(b), true
}
