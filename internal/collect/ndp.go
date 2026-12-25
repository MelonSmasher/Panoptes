package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// errNotReported means that nothing is wrong with a frame, but there's no event for it.
var errNotReported = errors.New("nothing to report")

// parseARPEvent reads an ARP packet that wasn't meant for the eye in particular.
func parseARPEvent(p *captured) (*envelopev1.PassiveEvent, []string, error) {
	a, ok := parseARP(p.frame)
	if !ok {
		return nil, nil, errors.New("not ARP for Ethernet and IPv4")
	}
	if a.op != arpRequest && a.op != arpReply {
		return nil, nil, fmt.Errorf("%w: ARP operation %d", errNotReported, a.op)
	}
	return &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP,
		Source:   &envelopev1.PacketSource{Mac: bytes.Clone(p.mac[:])},
		Event: &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{
			Operation: envelopev1.ArpOperation(a.op),
			SenderMac: bytes.Clone(a.senderMAC[:]), SenderIp: a.senderIP.AsSlice(),
			TargetMac: bytes.Clone(a.targetMAC[:]), TargetIp: a.targetIP.AsSlice(),
		}},
	}, nil, nil
}

// The options of neighbor discovery messages that are read.
const (
	ndpSourceLink = 1
	ndpTargetLink = 2
	ndpPrefix     = 3
	ndpMTU        = 5
	ndpDNS        = 25
)

// parseNDPEvent reads a neighbor discovery message (RFC 4861).
func parseNDPEvent(p *captured) (*envelopev1.PassiveEvent, []string, error) {
	v6, ok := parseIPv6(p.frame)
	if !ok || v6.next != unix.IPPROTO_ICMPV6 || len(v6.payload) < 8 {
		return nil, nil, errors.New("not a whole ICMPv6 message")
	}
	if v6.hopLimit != 255 {
		return nil, nil, fmt.Errorf("%w: it was sent from outside the link", errNotReported)
	}
	msg := v6.payload
	if msg[1] != 0 {
		return nil, nil, fmt.Errorf("message type %d has code %d", msg[0], msg[1])
	}
	var (
		event     envelopev1.NdpEvent
		malformed []string
	)
	switch msg[0] {
	case ndpRA:
		if len(msg) < 16 {
			return nil, nil, errors.New("the router advertisement is cut short")
		}
		ra := &envelopev1.NdpRouterAdvertisement{
			Managed: msg[5]&0x80 != 0, OtherConfig: msg[5]&0x40 != 0,
			RouterLifetimeSeconds: uint32(binary.BigEndian.Uint16(msg[6:])),
		}
		malformed = ndpOptions(msg[16:], func(kind byte, body []byte) error { return routerOption(ra, kind, body) })
		event.Message = &envelopev1.NdpEvent_RouterAdvertisement{RouterAdvertisement: ra}
	case ndpNS, ndpNA:
		if len(msg) < 24 {
			return nil, nil, errors.New("the message is cut short")
		}
		target := netip.AddrFrom16([16]byte(msg[8:]))
		if target.IsMulticast() || target.IsUnspecified() || target.Is4In6() {
			return nil, nil, fmt.Errorf("its target can't be the address of a host")
		}
		wanted := byte(ndpTargetLink)
		if msg[0] == ndpNS {
			wanted = ndpSourceLink
		}
		var mac []byte
		malformed = ndpOptions(msg[24:], func(kind byte, body []byte) (err error) {
			if kind == wanted && mac == nil {
				mac, err = linkAddress(body)
			}
			return err
		})
		if msg[0] == ndpNS {
			event.Message = &envelopev1.NdpEvent_NeighborSolicitation{NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{
				TargetIp: target.AsSlice(), SourceLinkMac: mac,
			}}
			break
		}
		event.Message = &envelopev1.NdpEvent_NeighborAdvertisement{NeighborAdvertisement: &envelopev1.NdpNeighborAdvertisement{
			TargetIp: target.AsSlice(), TargetLinkMac: mac,
			Router: msg[4]&0x80 != 0, Solicited: msg[4]&0x40 != 0, Override: msg[4]&0x20 != 0,
		}}
	default:
		return nil, nil, fmt.Errorf("%w: ICMPv6 type %d", errNotReported, msg[0])
	}
	return &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP,
		Source:   &envelopev1.PacketSource{Mac: bytes.Clone(p.mac[:]), Ip: v6.src.AsSlice()},
		Event:    &envelopev1.PassiveEvent_Ndp{Ndp: &event},
	}, malformed, nil
}

// ndpOptions calls read for each option, and returns what was wrong with them. A malformed
// one is left out, and so is everything after one whose length is.
func ndpOptions(b []byte, read func(kind byte, body []byte) error) []string {
	const most = 8 // problems, of which a hostile message can have many
	var malformed []string
	for len(b) > 0 {
		if len(b) < 8 || b[1] == 0 || int(b[1])*8 > len(b) {
			return append(malformed, "an option doesn't fit in the message")
		}
		size := int(b[1]) * 8
		if err := read(b[0], b[2:size]); err != nil && len(malformed) < most {
			malformed = append(malformed, fmt.Sprintf("option %d: %v", b[0], err))
		}
		b = b[size:]
	}
	return malformed
}

func linkAddress(body []byte) ([]byte, error) {
	if len(body) != 6 || !macAddr(body).host() {
		return nil, errors.New("it isn't the MAC address of a host")
	}
	return bytes.Clone(body), nil
}

func routerOption(ra *envelopev1.NdpRouterAdvertisement, kind byte, body []byte) (err error) {
	switch kind {
	case ndpSourceLink:
		if ra.SourceLinkMac == nil {
			ra.SourceLinkMac, err = linkAddress(body)
		}
	case ndpMTU:
		if len(body) != 6 {
			return errors.New("it has the wrong length")
		}
		ra.Mtu = new(binary.BigEndian.Uint32(body[2:]))
	case ndpPrefix:
		if len(body) != 30 || body[0] > 128 {
			return errors.New("it has the wrong length")
		}
		prefix := netip.PrefixFrom(netip.AddrFrom16([16]byte(body[14:])), int(body[0])).Masked()
		if prefix.Addr().Is4In6() {
			return errors.New("it's an IPv4 prefix")
		}
		ra.Prefixes = append(ra.Prefixes, &envelopev1.NdpPrefix{
			Prefix: ipPrefix(prefix), OnLink: body[1]&0x80 != 0, Autonomous: body[1]&0x40 != 0,
			ValidLifetimeSeconds:     binary.BigEndian.Uint32(body[2:]),
			PreferredLifetimeSeconds: binary.BigEndian.Uint32(body[6:]),
		})
	case ndpDNS:
		if len(body) < 22 || (len(body)-6)%16 != 0 {
			return errors.New("it has the wrong length")
		}
		for a := body[6:]; len(a) > 0; a = a[16:] {
			if netip.AddrFrom16([16]byte(a)).Is4In6() {
				return errors.New("it has an IPv4 address")
			}
			ra.DnsServerIps = append(ra.DnsServerIps, bytes.Clone(a[:16]))
		}
	}
	return err
}
