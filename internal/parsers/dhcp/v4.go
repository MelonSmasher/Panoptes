package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Where things are in the fixed part of a DHCPv4 message (RFC 2131, section 2).
const (
	v4ClientIP = 12
	v4YourIP   = 16
	v4RelayIP  = 24
	v4Hardware = 28
	v4Server   = 44 // sname
	v4File     = 108
	v4Cookie   = 236
	v4Options  = 240
)

const (
	optPad                  = 0
	optRouters              = 3
	optDNSServers           = 6
	optHostname             = 12
	optDomainName           = 15
	optRequestedIP          = 50
	optLeaseTime            = 51
	optOverload             = 52
	optMessageType          = 53
	optServerID             = 54
	optParameterRequestList = 55
	optVendorClass          = 60
	optClientID             = 61
	optFQDN                 = 81
	optEnd                  = 255
)

// ParseV4 reads a DHCPv4 message, which is the whole payload of a UDP packet to or from
// port 67 or 68. The package comment says what it returns.
func ParseV4(payload []byte) (event *envelopev1.DhcpEvent, malformed []string, err error) {
	if len(payload) < v4Options {
		return nil, nil, fmt.Errorf("the message is %d bytes long, and its fixed part is %d", len(payload), v4Options)
	}
	op := payload[0]
	if op != 1 && op != 2 {
		return nil, nil, fmt.Errorf("the message is neither a request nor a reply: its op is %d", op)
	}
	if !bytes.Equal(payload[v4Cookie:v4Options], []byte{99, 130, 83, 99}) {
		return nil, nil, fmt.Errorf("%w: a BOOTP message, without DHCP's cookie", ErrNotReported)
	}

	var p problems
	o := readV4Options(payload, &p)
	kind, err := o.messageType(op)
	if err != nil {
		return nil, nil, err
	}
	event = &envelopev1.DhcpEvent{
		Type:          kind,
		TransactionId: binary.BigEndian.Uint32(payload[4:]),
		ClientIp:      fixedIP(payload[v4ClientIP:]),
		YourIp:        fixedIP(payload[v4YourIP:]),
		RelayIp:       fixedIP(payload[v4RelayIP:]),
		ServerIp:      o.ip(optServerID),
		RequestedIp:   o.ip(optRequestedIP),
		Hostname:      o.text(optHostname),
		Fqdn:          o.fqdn(),
		VendorClass:   o.text(optVendorClass),
		LeaseSeconds:  o.uint32(optLeaseTime),
		RouterIps:     o.ips(optRouters),
		DnsServerIps:  o.ips(optDNSServers),
		DomainName:    o.text(optDomainName),
	}
	// Hardware types 1 and 6 are Ethernet and the other IEEE 802 networks, whose addresses
	// are MAC addresses.
	if hardware, length := payload[1], payload[2]; hardware == 1 || hardware == 6 {
		if length == 6 {
			event.ClientMac = bytes.Clone(payload[v4Hardware:][:6])
		} else {
			p.add("the client's MAC address is %d bytes long", length)
		}
	}
	event.ClientId, _ = o.get(optClientID)
	list, _ := o.get(optParameterRequestList)
	for _, option := range list {
		event.ParameterRequestList = append(event.ParameterRequestList, uint32(option))
	}
	return event, p, nil
}

// fixedIP copies an address from the fixed part of the message, where all zeros means none.
func fixedIP(b []byte) []byte {
	if binary.BigEndian.Uint32(b) == 0 {
		return nil
	}
	return bytes.Clone(b[:4])
}

// options4 is a message's options.
type options4 struct {
	// An option can come in several pieces, which belong together in the order they came
	// (RFC 3396). These are joined.
	values map[byte][]byte
	// The options with a piece that didn't fit in the message. The rest of such a value is
	// no use without it.
	cut      map[byte]bool
	problems *problems
}

func readV4Options(payload []byte, p *problems) options4 {
	o := options4{values: map[byte][]byte{}, cut: map[byte]bool{}, problems: p}
	o.read(payload[v4Options:], "the options")
	// A sender that runs out of room can go on in two fields of the fixed part, the file
	// first.
	if where, ok := o.get(optOverload); ok {
		if len(where) != 1 || where[0] < 1 || where[0] > 3 {
			p.add("option %d (overload) isn't 1, 2 or 3", optOverload)
			return o
		}
		if where[0]&1 != 0 {
			o.read(payload[v4File:v4Cookie], "the options in the file field")
		}
		if where[0]&2 != 0 {
			o.read(payload[v4Server:v4File], "the options in the server name field")
		}
	}
	return o
}

func (o *options4) read(area []byte, where string) {
	for len(area) > 0 {
		code := area[0]
		area = area[1:]
		switch {
		case code == optPad:
			continue
		case code == optEnd:
			return
		case len(area) == 0:
			o.cut[code] = true
			o.problems.add("%s stop inside option %d", where, code)
			return
		}
		n := int(area[0])
		area = area[1:]
		if n > len(area) {
			o.cut[code] = true
			o.problems.add("%s stop inside option %d: its length is %d, and %d bytes are left", where, code, n, len(area))
			return
		}
		// An empty option has to stay different from a missing one.
		if o.values[code] == nil {
			o.values[code] = make([]byte, 0, n)
		}
		o.values[code] = append(o.values[code], area[:n]...)
		area = area[n:]
	}
	o.problems.add("%s have no end", where)
}

func (o *options4) get(code byte) ([]byte, bool) {
	if o.cut[code] {
		return nil, false
	}
	v, ok := o.values[code]
	return v, ok
}

// messageType reads option 53, which has to agree with whether the message is a request.
func (o *options4) messageType(op byte) (envelopev1.DhcpMessageType, error) {
	v, ok := o.get(optMessageType)
	switch {
	case !ok && len(*o.problems) > 0:
		return 0, fmt.Errorf("the message has no type that can be read: %s", (*o.problems)[0])
	case !ok:
		return 0, fmt.Errorf("%w: a BOOTP message, without a DHCP message type", ErrNotReported)
	case len(v) != 1:
		return 0, fmt.Errorf("option %d (message type) is %d bytes long, not 1", optMessageType, len(v))
	case v[0] == 0:
		return 0, errors.New("the message type is 0")
	}
	kind := envelopev1.DhcpMessageType(v[0])
	fromServer := false
	switch kind {
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_OFFER,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_NAK:
		fromServer = true
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DECLINE,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_RELEASE,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_INFORM:
	default:
		return 0, fmt.Errorf("%w: message type %d", ErrNotReported, v[0])
	}
	// Clients and servers both ignore such a message, so it has no effect on anyone.
	if fromServer != (op == 2) {
		return 0, fmt.Errorf("message type %d doesn't go with op %d", v[0], op)
	}
	return kind, nil
}

func (o *options4) ip(code byte) []byte {
	v, ok := o.get(code)
	if ok && len(v) != 4 {
		o.problems.add("option %d is %d bytes long, not 4", code, len(v))
		return nil
	}
	return v
}

func (o *options4) ips(code byte) [][]byte {
	v, ok := o.get(code)
	if !ok {
		return nil
	}
	if len(v) == 0 || len(v)%4 != 0 {
		o.problems.add("option %d is %d bytes long, which isn't a list of addresses", code, len(v))
		return nil
	}
	ips := make([][]byte, 0, len(v)/4)
	for ; len(v) > 0; v = v[4:] {
		ips = append(ips, v[:4:4])
	}
	return ips
}

func (o *options4) uint32(code byte) *uint32 {
	v, ok := o.get(code)
	if !ok {
		return nil
	}
	if len(v) != 4 {
		o.problems.add("option %d is %d bytes long, not 4", code, len(v))
		return nil
	}
	return proto.Uint32(binary.BigEndian.Uint32(v))
}

func (o *options4) text(code byte) *string {
	v, ok := o.get(code)
	if !ok {
		return nil
	}
	return proto.String(text(v))
}

// fqdn reads option 81 (RFC 4702): a byte of flags, two that mean nothing any more, and the
// name, in DNS's format or as plain text.
func (o *options4) fqdn() *string {
	v, ok := o.get(optFQDN)
	if !ok {
		return nil
	}
	if len(v) < 3 {
		o.problems.add("option %d (domain name) is %d bytes long, and 3 is the least", optFQDN, len(v))
		return nil
	}
	const dnsFormat = 0x04
	if v[0]&dnsFormat == 0 {
		return proto.String(strings.TrimSuffix(text(v[3:]), "."))
	}
	name, err := domainName(v[3:])
	if err != nil {
		o.problems.add("option %d (domain name): %v", optFQDN, err)
		return nil
	}
	return &name
}
