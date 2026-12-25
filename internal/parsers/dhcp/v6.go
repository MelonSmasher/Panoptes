package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"net/netip"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// DHCPv6's relay messages, which have another message inside.
const (
	relayForward = 12
	relayReply   = 13
)

const (
	opt6ClientID      = 1
	opt6ServerID      = 2
	opt6Addresses     = 3 // IA_NA
	opt6TempAddresses = 4 // IA_TA
	opt6Address       = 5
	opt6OptionRequest = 6
	opt6RelayMessage  = 9
	opt6VendorClass   = 16
	opt6DNSServers    = 23
	opt6Prefixes      = 25 // IA_PD
	opt6Prefix        = 26
	opt6FQDN          = 39
)

// ParseV6 reads a DHCPv6 message, which is the whole payload of a UDP packet to or from port
// 546 or 547. The package comment says what it returns.
func ParseV6(payload []byte) (event *envelopev1.Dhcpv6Event, malformed []string, err error) {
	var p problems
	msg, link, peer, err := unwrap(payload, &p)
	if err != nil {
		return nil, nil, err
	}
	if len(msg) < 4 {
		return nil, nil, fmt.Errorf("the message is %d bytes long, and its fixed part is 4", len(msg))
	}
	switch kind := msg[0]; {
	case kind == 0:
		return nil, nil, errors.New("the message type is 0")
	case kind > uint8(envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_INFORMATION_REQUEST):
		return nil, nil, fmt.Errorf("%w: message type %d", ErrNotReported, kind)
	}
	event = &envelopev1.Dhcpv6Event{
		Type:          envelopev1.Dhcpv6MessageType(msg[0]),
		TransactionId: binary.BigEndian.Uint32(msg) & 0xffffff,
		RelayLinkIp:   link,
		RelayPeerIp:   peer,
	}

	// Of these there can only be one. Two are two answers to the same question, and nothing
	// says which is right, so then neither is used.
	single := map[uint16][]byte{}
	repeated := map[uint16]bool{}
	for code, v := range p.options6(msg[4:], "the message") {
		switch code {
		case opt6ClientID, opt6ServerID, opt6OptionRequest, opt6DNSServers, opt6FQDN:
			if _, ok := single[code]; ok && !repeated[code] {
				repeated[code] = true
				p.add("option %d is there more than once", code)
			}
			single[code] = v
		case opt6Addresses:
			event.Addresses = append(event.Addresses, p.addresses(code, v, 12)...)
		case opt6TempAddresses:
			event.Addresses = append(event.Addresses, p.addresses(code, v, 4)...)
		case opt6Prefixes:
			event.Prefixes = append(event.Prefixes, p.prefixes(v)...)
		case opt6VendorClass:
			if c := p.vendorClass(v); c != nil {
				event.VendorClasses = append(event.VendorClasses, c)
			}
		}
	}
	get := func(code uint16) ([]byte, bool) {
		v, ok := single[code]
		return v, ok && !repeated[code]
	}
	if v, ok := get(opt6ClientID); ok {
		event.ClientDuid = p.duid(opt6ClientID, v)
	}
	if v, ok := get(opt6ServerID); ok {
		event.ServerDuid = p.duid(opt6ServerID, v)
	}
	if v, ok := get(opt6OptionRequest); ok {
		if len(v)%2 != 0 {
			p.add("option %d is %d bytes long, which isn't a list of options", opt6OptionRequest, len(v))
			v = nil
		}
		for ; len(v) > 0; v = v[2:] {
			event.OptionRequestList = append(event.OptionRequestList, uint32(binary.BigEndian.Uint16(v)))
		}
	}
	if v, ok := get(opt6DNSServers); ok {
		event.DnsServerIps = p.ips6(opt6DNSServers, v)
	}
	if v, ok := get(opt6FQDN); ok {
		// A byte of flags, and then the name.
		if len(v) == 0 {
			p.add("option %d (domain name) is empty", opt6FQDN)
		} else if name, err := domainName(v[1:]); err != nil {
			p.add("option %d (domain name): %v", opt6FQDN, err)
		} else {
			event.Fqdn = &name
		}
	}
	return event, p, nil
}

// unwrap takes a message out of the relay messages around it, however many there are. It
// returns the two addresses from the innermost one, which is from the relay nearest the
// client, or nil if there was no relay.
//
// Anything wrong here is an error rather than a problem. Without its relay's addresses, a
// relayed message would look as if the client itself had sent the packet.
func unwrap(msg []byte, p *problems) (inner, link, peer []byte, err error) {
	for len(msg) > 0 && (msg[0] == relayForward || msg[0] == relayReply) {
		if len(msg) < 34 {
			return nil, nil, nil, fmt.Errorf("a relay's message is %d bytes long, and its fixed part is 34", len(msg))
		}
		link, peer = msg[2:18], msg[18:34]
		found := 0
		var next []byte
		for code, v := range p.options6(msg[34:], "a relay's message") {
			if code == opt6RelayMessage {
				found++
				next = v
			}
		}
		if found != 1 {
			return nil, nil, nil, fmt.Errorf("a relay's message has %d whole messages inside, not 1", found)
		}
		msg = next
	}
	if link == nil {
		return msg, nil, nil, nil
	}
	link, okLink := ipv6(link)
	peer, okPeer := ipv6(peer)
	if !okLink || !okPeer {
		return nil, nil, nil, errors.New("a relay's message has an IPv4 address in IPv6 form")
	}
	return msg, link, peer, nil
}

// options6 yields the options in area, up to the first one that doesn't fit.
func (p *problems) options6(area []byte, where string) iter.Seq2[uint16, []byte] {
	return func(yield func(uint16, []byte) bool) {
		for len(area) > 0 {
			if len(area) < 4 {
				p.add("%s ends with %d stray bytes", where, len(area))
				return
			}
			code, n := binary.BigEndian.Uint16(area), int(binary.BigEndian.Uint16(area[2:]))
			area = area[4:]
			if n > len(area) {
				p.add("%s stops inside option %d: its length is %d, and %d bytes are left", where, code, n, len(area))
				return
			}
			if !yield(code, area[:n]) {
				return
			}
			area = area[n:]
		}
	}
}

// addresses reads the addresses in an IA_NA or IA_TA option, which come after fixed bytes.
func (p *problems) addresses(code uint16, v []byte, fixed int) []*envelopev1.Dhcpv6Address {
	if len(v) < fixed {
		p.add("option %d is %d bytes long, and its fixed part is %d", code, len(v), fixed)
		return nil
	}
	var all []*envelopev1.Dhcpv6Address
	for inner, a := range p.options6(v[fixed:], fmt.Sprintf("option %d", code)) {
		if inner != opt6Address {
			continue
		}
		if len(a) < 24 {
			p.add("an address option is %d bytes long, and 24 is the least", len(a))
			continue
		}
		ip, ok := ipv6(a[:16])
		if !ok {
			p.add("an address option has an IPv4 address in IPv6 form")
			continue
		}
		all = append(all, &envelopev1.Dhcpv6Address{
			Ip:                       ip,
			PreferredLifetimeSeconds: binary.BigEndian.Uint32(a[16:]),
			ValidLifetimeSeconds:     binary.BigEndian.Uint32(a[20:]),
		})
	}
	return all
}

// prefixes reads the prefixes in an IA_PD option.
func (p *problems) prefixes(v []byte) []*envelopev1.Dhcpv6Prefix {
	const fixed = 12
	if len(v) < fixed {
		p.add("option %d is %d bytes long, and its fixed part is %d", opt6Prefixes, len(v), fixed)
		return nil
	}
	var all []*envelopev1.Dhcpv6Prefix
	for inner, x := range p.options6(v[fixed:], fmt.Sprintf("option %d", opt6Prefixes)) {
		if inner != opt6Prefix {
			continue
		}
		if len(x) < 25 {
			p.add("a prefix option is %d bytes long, and 25 is the least", len(x))
			continue
		}
		// The bits after the prefix mean nothing, and the contract wants them zero.
		prefix, err := netip.AddrFrom16([16]byte(x[9:25])).Prefix(int(x[8]))
		if err != nil {
			p.add("a prefix's length is %d", x[8])
			continue
		}
		ip, ok := ipv6(prefix.Addr().AsSlice())
		if !ok {
			p.add("a prefix option has an IPv4 address in IPv6 form")
			continue
		}
		all = append(all, &envelopev1.Dhcpv6Prefix{
			Prefix:                   &envelopev1.IpPrefix{NetworkIp: ip, Length: uint32(x[8])},
			PreferredLifetimeSeconds: binary.BigEndian.Uint32(x),
			ValidLifetimeSeconds:     binary.BigEndian.Uint32(x[4:]),
		})
	}
	return all
}

// vendorClass reads a vendor class option: the vendor's number, and then texts that each
// start with their length.
func (p *problems) vendorClass(v []byte) *envelopev1.Dhcpv6VendorClass {
	if len(v) < 4 {
		p.add("option %d (vendor class) is %d bytes long, and its fixed part is 4", opt6VendorClass, len(v))
		return nil
	}
	c := &envelopev1.Dhcpv6VendorClass{EnterpriseNumber: binary.BigEndian.Uint32(v)}
	for v = v[4:]; len(v) > 0; {
		if len(v) < 2 || int(binary.BigEndian.Uint16(v)) > len(v)-2 {
			p.add("option %d (vendor class) stops inside a text", opt6VendorClass)
			return nil
		}
		n := int(binary.BigEndian.Uint16(v))
		c.Classes = append(c.Classes, text(v[2:2+n]))
		v = v[2+n:]
	}
	return c
}

// duid copies a DUID: a two-byte type, and then 1 to 128 bytes (RFC 8415, section 11.1).
func (p *problems) duid(code uint16, v []byte) []byte {
	if len(v) < 3 || len(v) > 130 {
		p.add("option %d is %d bytes long, and a DUID has 3 to 130", code, len(v))
		return nil
	}
	return bytes.Clone(v)
}

func (p *problems) ips6(code uint16, v []byte) [][]byte {
	if len(v)%16 != 0 {
		p.add("option %d is %d bytes long, which isn't a list of addresses", code, len(v))
		return nil
	}
	var ips [][]byte
	for ; len(v) > 0; v = v[16:] {
		ip, ok := ipv6(v[:16])
		if !ok {
			p.add("option %d has an IPv4 address in IPv6 form", code)
			continue
		}
		ips = append(ips, ip)
	}
	return ips
}
