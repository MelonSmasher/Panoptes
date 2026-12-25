// Package netbios reads the packets of the NetBIOS name service that an eye overhears or
// gets in answer to its own node status queries, and turns each one into the contract's
// event. The packets are described in RFC 1002, section 4.2.
//
// Its functions are pure: no sockets, no clock, and nothing they return shares memory with
// the input, so a capture buffer can be reused right away.
//
// The input comes from strangers. Each parser returns three things:
//   - the event, with everything that could be read
//   - the problems: what in the packet was malformed. It's left out of the event, never
//     guessed at, so the rest of the event is still good. They're for counting and logging,
//     there are only a few of them, and they never quote the packet.
//   - an error, if there's no event at all. ErrNotReported means that nothing is wrong with
//     the packet, but the contract has no event for it.
package netbios

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// ErrNotReported is the error for a packet that isn't malformed, but that no event exists
// for: a refusal or an error, an acknowledgement from a name server, a node status query,
// an IP fragment, or something that isn't the NetBIOS name service.
var ErrNotReported = errors.New("nothing to report")

// The name service's port, at one end or both.
const port = 137

// What a question asks for, and what a record holds.
const (
	typeName       = 0x20 // NB
	typeNodeStatus = 0x21 // NBSTAT
)

// ParseFrame reads an Ethernet frame that has a packet of the name service in it, with or
// without VLAN tags. The event has its protocol and source set. The caller, who knows where
// and when the frame was heard, sets the interface and the time.
//
// Checksums aren't checked: a frame that the eye's own host sent often has none yet.
func ParseFrame(frame []byte) (event *envelopev1.PassiveEvent, malformed []string, err error) {
	var (
		eth   layers.Ethernet
		tag   layers.Dot1Q
		ip4   layers.IPv4
		udp   layers.UDP
		found []gopacket.LayerType
	)
	// There's no NetBIOS over IPv6.
	headers := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &tag, &ip4, &udp)
	headers.IgnoreUnsupported = true
	if err := headers.DecodeLayers(frame, &found); err != nil {
		return nil, nil, fmt.Errorf("the frame's headers: %w", err)
	}
	found = slices.DeleteFunc(found, func(l gopacket.LayerType) bool { return l == layers.LayerTypeDot1Q })
	// This also refuses a tunnel, which has a second IP header. There, the frame's MAC
	// address and the inner packet's IP address don't belong together.
	if !slices.Equal(found, []gopacket.LayerType{layers.LayerTypeEthernet, layers.LayerTypeIPv4, layers.LayerTypeUDP}) {
		return nil, nil, fmt.Errorf("%w: not a whole UDP packet over IPv4", ErrNotReported)
	}
	if udp.SrcPort != port && udp.DstPort != port {
		return nil, nil, fmt.Errorf("%w: not the name service's port", ErrNotReported)
	}
	netbios, malformed, err := Parse(udp.Payload)
	if err != nil {
		return nil, nil, err
	}
	if headers.Truncated {
		malformed = append([]string{"the frame was cut short"}, malformed...)
	}
	return &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS,
		Source:   &envelopev1.PacketSource{Mac: bytes.Clone(eth.SrcMAC), Ip: bytes.Clone(ip4.SrcIP)},
		Event:    &envelopev1.PassiveEvent_Netbios{Netbios: netbios},
	}, malformed, nil
}

// Parse reads a packet of the name service, which is the whole payload of a UDP packet to or
// from port 137. The package comment says what it returns.
func Parse(payload []byte) (event *envelopev1.NetbiosEvent, malformed []string, err error) {
	if len(payload) < 12 {
		return nil, nil, fmt.Errorf("the packet is %d bytes long, and its header is 12", len(payload))
	}
	flags := binary.BigEndian.Uint16(payload[2:])
	response, opcode, result := flags>>15 == 1, flags>>11&0xf, flags&0xf
	r := &reader{packet: payload, at: 12}

	if response {
		// Only an answer to a query is a claim. The other responses are a name server's
		// replies about names whose owners have already said the same.
		if opcode != 0 || result != 0 {
			return nil, nil, fmt.Errorf("%w: a response to operation %d, with result %d", ErrNotReported, opcode, result)
		}
		return r.answer()
	}
	var kind envelopev1.NetbiosMessageType
	switch opcode {
	case 0:
		return r.query()
	case 5, 15: // 15 is for a host with several addresses, which registers each on its own
		kind = envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION
	case 6:
		kind = envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_RELEASE
	case 8, 9: // the RFC gives both numbers, in different places
		kind = envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REFRESH
	default:
		return nil, nil, fmt.Errorf("%w: operation %d", ErrNotReported, opcode)
	}
	return r.claim(kind)
}

// reader reads a packet from front to back. It has a method for each kind of packet.
type reader struct {
	packet   []byte
	at       int
	problems []string
}

func (r *reader) problem(format string, args ...any) {
	r.problems = append(r.problems, fmt.Sprintf(format, args...))
}

// Where the header says how many questions and records there are.
const (
	questions   = 4
	answers     = 6
	additionals = 10
)

func (r *reader) count(at int) int { return int(binary.BigEndian.Uint16(r.packet[at:])) }

// query is a host looking for a name.
func (r *reader) query() (*envelopev1.NetbiosEvent, []string, error) {
	name, kind, err := r.question()
	if err != nil {
		return nil, nil, err
	}
	if kind == typeNodeStatus {
		return nil, nil, fmt.Errorf("%w: a node status query", ErrNotReported)
	}
	if kind != typeName {
		return nil, nil, fmt.Errorf("the question is for type %d", kind)
	}
	return &envelopev1.NetbiosEvent{
		Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY,
		Names: []*envelopev1.NetbiosName{name.message()},
	}, r.problems, nil
}

// claim is a host taking, keeping or giving up a name. The name is in the question, and its
// address in an additional record.
func (r *reader) claim(kind envelopev1.NetbiosMessageType) (*envelopev1.NetbiosEvent, []string, error) {
	asked, _, err := r.question()
	if err != nil {
		return nil, nil, err
	}
	if n := r.count(additionals); n != 1 {
		return nil, nil, fmt.Errorf("the packet has %d additional records, not 1", n)
	}
	name, recordType, data, err := r.record()
	if err != nil {
		return nil, nil, err
	}
	if name != asked {
		return nil, nil, errors.New("the question and the record have different names")
	}
	if recordType != typeName {
		return nil, nil, fmt.Errorf("the record is of type %d", recordType)
	}
	names, err := r.addresses(name, data)
	if err != nil {
		return nil, nil, err
	}
	return &envelopev1.NetbiosEvent{Type: kind, Names: names}, r.problems, nil
}

// answer is a host or a name server answering a query for a name or for a node's status.
func (r *reader) answer() (*envelopev1.NetbiosEvent, []string, error) {
	switch n := r.count(answers); {
	case n == 0:
		return nil, nil, fmt.Errorf("%w: a response without an answer", ErrNotReported)
	case n > 1:
		r.problem("the packet has %d answers, and only the first is read", n)
	}
	// There shouldn't be a question here, but some senders repeat it.
	if r.count(questions) > 0 {
		if _, _, err := r.question(); err != nil {
			return nil, nil, err
		}
	}
	name, recordType, data, err := r.record()
	if err != nil {
		return nil, nil, err
	}
	switch recordType {
	case typeName:
		names, err := r.addresses(name, data)
		if err != nil {
			return nil, nil, err
		}
		return &envelopev1.NetbiosEvent{
			Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY_RESPONSE,
			Names: names,
		}, r.problems, nil
	case typeNodeStatus:
		return r.nodeStatus(data)
	}
	return nil, nil, fmt.Errorf("the answer is of type %d", recordType)
}

// nodeStatus reads every name a host has, and then its statistics, which start with a MAC
// address.
func (r *reader) nodeStatus(data []byte) (*envelopev1.NetbiosEvent, []string, error) {
	const (
		entry = 18

		deregistering = 0x1000
		conflict      = 0x0800
	)
	if len(data) == 0 {
		return nil, nil, errors.New("the node status is empty")
	}
	e := &envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE}
	count := int(data[0])
	data = data[1:]
	for i := range count {
		if len(data) < entry {
			r.problem("the node status stops after %d of %d names", i, count)
			return e, r.problems, nil
		}
		// A host lists the names it's giving up or lost to another host, but it doesn't have
		// them.
		if flags := binary.BigEndian.Uint16(data[16:]); flags&(deregistering|conflict) == 0 {
			m := nameOf(data).message()
			m.Group = proto.Bool(isGroup(flags))
			e.Names = append(e.Names, m)
		}
		data = data[entry:]
	}
	if len(data) < 6 {
		r.problem("the node status has no MAC address")
		return e, r.problems, nil
	}
	e.UnitMac = bytes.Clone(data[:6])
	return e, r.problems, nil
}

// addresses reads a record's data: the addresses that name is at. A host with several can
// list them all.
func (r *reader) addresses(name rawName, data []byte) ([]*envelopev1.NetbiosName, error) {
	const entry = 6
	if extra := len(data) % entry; extra != 0 {
		r.problem("the list of addresses ends with %d stray bytes", extra)
	}
	var names []*envelopev1.NetbiosName
	for ; len(data) >= entry; data = data[entry:] {
		m := name.message()
		m.Group = proto.Bool(isGroup(binary.BigEndian.Uint16(data)))
		m.Ip = bytes.Clone(data[2:entry])
		names = append(names, m)
	}
	if names == nil {
		return nil, errors.New("the record has no address")
	}
	return names, nil
}

func isGroup(flags uint16) bool { return flags&0x8000 != 0 }

// question reads the packet's question. There can only be one.
func (r *reader) question() (name rawName, kind uint16, err error) {
	if n := r.count(questions); n != 1 {
		return name, 0, fmt.Errorf("the packet has %d questions, not 1", n)
	}
	if name, err = r.name(); err != nil {
		return name, 0, err
	}
	rest := r.packet[r.at:]
	if len(rest) < 4 {
		return name, 0, errors.New("the packet stops inside its question")
	}
	r.at += 4
	return name, binary.BigEndian.Uint16(rest), nil
}

// record reads a record. If its data is cut short, what's there is returned.
func (r *reader) record() (name rawName, kind uint16, data []byte, err error) {
	if name, err = r.name(); err != nil {
		return name, 0, nil, err
	}
	rest := r.packet[r.at:]
	if len(rest) < 10 {
		return name, 0, nil, errors.New("the packet stops inside a record")
	}
	n := int(binary.BigEndian.Uint16(rest[8:]))
	data = rest[10:]
	if n > len(data) {
		r.problem("the record's length is %d, and %d bytes are left", n, len(data))
		n = len(data)
	}
	return name, binary.BigEndian.Uint16(rest), data[:n], nil
}

// rawName is a name's 16 bytes: 15 characters, and what the name is for.
type rawName [16]byte

func nameOf(b []byte) rawName { return rawName(b[:16]) }

func (n rawName) message() *envelopev1.NetbiosName {
	// Spaces pad a name. Zero bytes pad the name "*", which asks everybody.
	return &envelopev1.NetbiosName{Name: text(bytes.TrimRight(n[:15], " \x00")), Suffix: uint32(n[15])}
}

// text makes bytes from the network safe for a string field. A zero byte is replaced like
// invalid UTF-8 is, because PostgreSQL can't store one. Names are in whatever code page the
// sender uses, and the packet doesn't say which, so other than ASCII they rarely survive.
func text(b []byte) string {
	return strings.ToValidUTF8(strings.ReplaceAll(string(b), "\x00", "\uFFFD"), "\uFFFD")
}

// name reads a name in the form that packets have it in (RFC 1001, section 14): like a DNS
// name, with the 16 bytes as a first label of 32 letters. The labels after it are the
// scope, which nobody uses and the contract has no field for.
//
// Like in DNS, a name can end with a pointer to an earlier one. Only one is followed.
func (r *reader) name() (name rawName, err error) {
	at, jumped, first := r.at, false, true
	for {
		if at >= len(r.packet) {
			return name, errors.New("the packet stops inside a name")
		}
		n := int(r.packet[at])
		at++
		switch {
		case n == 0 && first:
			return name, errors.New("a name is empty")
		case n == 0:
			if !jumped {
				r.at = at
			}
			return name, nil
		case n >= 0xc0:
			if at >= len(r.packet) {
				return name, errors.New("the packet stops inside a name")
			}
			to := (n&0x3f)<<8 | int(r.packet[at])
			if jumped || to >= at-1 {
				return name, errors.New("a name points somewhere it can't")
			}
			r.at = at + 1
			at, jumped = to, true
			continue
		case n > 63:
			return name, fmt.Errorf("a label's length is %d, and 63 is the most", n)
		case n > len(r.packet)-at:
			return name, errors.New("the packet stops inside a name")
		}
		if first {
			if name, err = decode(r.packet[at : at+n]); err != nil {
				return name, err
			}
			first = false
		}
		at += n
	}
}

// decode reads a name's first label. Each byte is two letters from A to P, one for each half.
func decode(label []byte) (name rawName, err error) {
	if len(label) != 32 {
		return name, fmt.Errorf("a name is %d letters long, not 32", len(label))
	}
	for i, c := range label {
		if c < 'A' || c > 'P' {
			return name, errors.New("a name has a letter that isn't from A to P")
		}
		name[i/2] = name[i/2]<<4 | (c - 'A')
	}
	return name, nil
}
