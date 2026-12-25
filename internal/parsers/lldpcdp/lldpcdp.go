// Package lldpcdp reads the LLDP and CDP frames that an eye hears on its host's physical
// ports, and turns each one into the contract's event.
//
// Its functions are pure: no sockets, no clock, and nothing they return shares memory with
// the input, so a capture buffer can be reused right away.
//
// The input comes from strangers. Each parser returns three things:
//   - the event, with every field that could be read
//   - the problems: what in the frame was malformed. A malformed value is left out of the
//     event, never guessed at, so the rest of the event is still good. They're for counting
//     and logging, there are only a few of them, and they never quote the frame.
//   - an error, if there's no event at all. ErrNotReported means that nothing is wrong with
//     the frame, but it's neither LLDP nor CDP.
//
// Both protocols are a list of values with a type and a length. Types that the contract has
// no field for are skipped. Of the types that a frame can only have one of, two are two
// answers to the same question, and then neither is used.
package lldpcdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// ErrNotReported is the error for a frame that isn't malformed, but is something other than
// LLDP or CDP.
var ErrNotReported = errors.New("nothing to report")

// EtherTypes. A smaller number in the same place is a length instead.
const (
	etherTypeVLAN        = 0x8100
	etherTypeProviderTag = 0x88a8
	etherTypeLLDP        = 0x88cc
	smallestEtherType    = 0x0600
)

// cdpHeader comes before a CDP packet: an LLC header that says a SNAP header follows, and
// the SNAP header, with Cisco's number and CDP's.
var cdpHeader = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}

// ParseFrame reads an Ethernet frame that has LLDP or CDP in it, with or without VLAN tags.
// The event has its protocol and source set. The caller, who knows where and when the frame
// was heard, sets the interface and the time.
func ParseFrame(frame []byte) (event *envelopev1.PassiveEvent, malformed []string, err error) {
	if len(frame) < 14 {
		return nil, nil, fmt.Errorf("the frame is %d bytes long, and its header is 14", len(frame))
	}
	event = &envelopev1.PassiveEvent{Source: &envelopev1.PacketSource{Mac: bytes.Clone(frame[6:12])}}
	kind, rest := binary.BigEndian.Uint16(frame[12:]), frame[14:]
	for kind == etherTypeVLAN || kind == etherTypeProviderTag {
		if len(rest) < 4 {
			return nil, nil, errors.New("the frame stops inside a VLAN tag")
		}
		kind, rest = binary.BigEndian.Uint16(rest[2:]), rest[4:]
	}

	if kind == etherTypeLLDP {
		lldp, malformed, err := ParseLLDP(rest)
		if err != nil {
			return nil, nil, err
		}
		event.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP
		event.Event = &envelopev1.PassiveEvent_Lldp{Lldp: lldp}
		return event, malformed, nil
	}

	length := int(kind)
	if kind >= smallestEtherType || !bytes.HasPrefix(rest, cdpHeader) || length < len(cdpHeader) {
		return nil, nil, fmt.Errorf("%w: neither LLDP nor CDP", ErrNotReported)
	}
	var p problems
	if length > len(rest) {
		p.add("the frame was cut short")
		length = len(rest)
	}
	cdp, more, err := ParseCDP(rest[len(cdpHeader):length]) // what's after it is padding
	if err != nil {
		return nil, nil, err
	}
	p.addAll(more)
	event.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
	event.Event = &envelopev1.PassiveEvent_Cdp{Cdp: cdp}
	return event, p, nil
}

// maxProblems is how many problems are kept for one frame. A hostile one can have hundreds,
// and the first few say enough.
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

// values are a frame's values of the types that it can only have one of.
type values struct {
	byType   map[uint16][]byte
	repeated map[uint16]bool
	problems *problems
}

func newValues(p *problems) values {
	return values{byType: map[uint16][]byte{}, repeated: map[uint16]bool{}, problems: p}
}

func (vs values) set(kind uint16, name string, v []byte) {
	if _, ok := vs.byType[kind]; ok && !vs.repeated[kind] {
		vs.repeated[kind] = true
		vs.problems.add("the %s is there more than once", name)
	}
	vs.byType[kind] = v
}

func (vs values) get(kind uint16) ([]byte, bool) {
	v, ok := vs.byType[kind]
	return v, ok && !vs.repeated[kind]
}

// text returns nil if there's no such value.
func (vs values) text(kind uint16) *string {
	v, ok := vs.get(kind)
	if !ok {
		return nil
	}
	s := text(v)
	return &s
}

// text makes bytes from the network safe for a string field. Some senders end their text
// with zero bytes, which aren't part of it. Any other zero byte is replaced like invalid
// UTF-8 is, because PostgreSQL can't store one.
func text(b []byte) string {
	s := strings.ReplaceAll(string(bytes.TrimRight(b, "\x00")), "\x00", "\uFFFD")
	return strings.ToValidUTF8(s, "\uFFFD")
}

// ip copies an address, if it's as long as its family's are. It refuses an IPv4 address in
// IPv6 form, which the contract doesn't allow.
func ip(b []byte, isV4 bool) ([]byte, bool) {
	addr, ok := netip.AddrFromSlice(b)
	if !ok || addr.Is4() != isV4 || addr.Is4In6() {
		return nil, false
	}
	return bytes.Clone(b), true
}

// bits lists the capabilities whose bits are set, as the contract numbers them: the lowest
// bit is 1. Bits that the contract has no name for are left out.
func bits[T ~int32](set uint32, last T) []T {
	var all []T
	for c := T(1); c <= last; c++ {
		if set>>(c-1)&1 == 1 {
			all = append(all, c)
		}
	}
	return all
}
