package snmptest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

// This file has just enough of ASN.1's basic encoding rules for SNMP. It's written from the
// standards and shares nothing with the library that the eye uses, so the two check each
// other.

// Type is the type of a value, as it's tagged on the wire.
type Type byte

// The types of values, and the three answers that stand in for a missing one.
const (
	Integer        Type = 0x02
	OctetString    Type = 0x04
	Null           Type = 0x05
	ObjectID       Type = 0x06
	IPAddress      Type = 0x40
	Counter32      Type = 0x41
	Gauge32        Type = 0x42
	TimeTicks      Type = 0x43
	Opaque         Type = 0x44
	Counter64      Type = 0x46
	NoSuchObject   Type = 0x80
	NoSuchInstance Type = 0x81
	EndOfMIBView   Type = 0x82
)

const tagSequence = 0x30

// Value is a value as it is on the wire, so that tests can also serve one that's malformed.
type Value struct {
	Type Type
	Raw  []byte
}

// Int returns an INTEGER.
func Int(n int64) Value { return Value{Integer, signed(n)} }

// Gauge returns a Gauge32.
func Gauge(n uint32) Value { return Value{Gauge32, unsigned(uint64(n))} }

// Counter returns a Counter32.
func Counter(n uint32) Value { return Value{Counter32, unsigned(uint64(n))} }

// Ticks returns a TimeTicks, in hundredths of a second.
func Ticks(n uint32) Value { return Value{TimeTicks, unsigned(uint64(n))} }

// Str returns an OCTET STRING.
func Str(s string) Value { return Value{OctetString, []byte(s)} }

// Bytes returns an OCTET STRING.
func Bytes(b ...byte) Value { return Value{OctetString, b} }

// MAC returns an OCTET STRING with the bytes of an address such as 02:00:5e:00:00:01.
func MAC(s string) Value {
	var b []byte
	for _, part := range strings.Split(s, ":") {
		n, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			panic(err)
		}
		b = append(b, byte(n))
	}
	return Value{OctetString, b}
}

// OID returns an OBJECT IDENTIFIER.
func OID(s string) Value { return Value{ObjectID, encodeOID(oid.MustParse(s))} }

// IP returns an IpAddress, which is always IPv4.
func IP(s string) Value {
	a := netip.MustParseAddr(s).As4()
	return Value{IPAddress, a[:]}
}

// signed is the shortest two's complement form of a number.
func signed(n int64) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(n)) //nolint:gosec // the bits are what counts
	for len(b) > 1 && (b[0] == 0 && b[1] < 0x80 || b[0] == 0xff && b[1] >= 0x80) {
		b = b[1:]
	}
	return b
}

// unsigned is the same for a number that's never negative. It can take a ninth byte.
func unsigned(n uint64) []byte {
	b := binary.BigEndian.AppendUint64([]byte{0}, n)
	for len(b) > 1 && b[0] == 0 && b[1] < 0x80 {
		b = b[1:]
	}
	return b
}

func encodeOID(o oid.OID) []byte {
	if len(o) < 2 {
		return []byte{0}
	}
	b := base128(nil, o[0]*40+o[1])
	for _, n := range o[2:] {
		b = base128(b, n)
	}
	return b
}

func base128(b []byte, n uint32) []byte {
	shift := 28
	for shift > 0 && n>>shift == 0 {
		shift -= 7
	}
	for ; shift > 0; shift -= 7 {
		b = append(b, byte(n>>shift&0x7f)|0x80)
	}
	return append(b, byte(n&0x7f))
}

func decodeOID(b []byte) (oid.OID, error) {
	var o oid.OID
	var n uint32
	for i, c := range b {
		n = n<<7 | uint32(c&0x7f)
		if c&0x80 != 0 {
			if i == len(b)-1 {
				return nil, errors.New("an object identifier stops too soon")
			}
			continue
		}
		if len(o) == 0 {
			first := min(n/40, 2)
			o = append(o, first, n-first*40)
		} else {
			o = append(o, n)
		}
		n = 0
	}
	return o, nil
}

// tlv returns a value with its tag and length.
func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n+4)
	out = append(out, tag)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func tlvInt(n int64) []byte { return tlv(byte(Integer), signed(n)) }

// A reader takes values off a message, one after the other. What's wrong with a message is
// remembered by the reader and by all that came from it. After that they return nothing more.
type reader struct {
	msg      []byte
	pos, end int // what's left of msg
	err      *error
}

func newReader(msg []byte) *reader { return &reader{msg: msg, end: len(msg), err: new(error)} }

func (r *reader) failed() error { return *r.err }

func (r *reader) more() bool { return *r.err == nil && r.pos < r.end }

func (r *reader) fail(format string, args ...any) *reader {
	if *r.err == nil {
		*r.err = fmt.Errorf(format, args...)
	}
	return &reader{err: r.err}
}

// next takes a value of any type.
func (r *reader) next() (tag byte, content *reader) {
	if *r.err != nil || r.end-r.pos < 2 {
		return 0, r.fail("the message stops too soon")
	}
	tag = r.msg[r.pos]
	n, start := int(r.msg[r.pos+1]), r.pos+2
	if n >= 0x80 {
		size := n & 0x7f
		if size == 0 || size > 3 || start+size > r.end {
			return 0, r.fail("the message has a length that can't be read")
		}
		n = 0
		for _, b := range r.msg[start : start+size] {
			n = n<<8 | int(b)
		}
		start += size
	}
	if start+n > r.end {
		return 0, r.fail("the message stops inside a value of type %#x", tag)
	}
	r.pos = start + n
	return tag, &reader{msg: r.msg, pos: start, end: r.pos, err: r.err}
}

// want takes a value that has to be of one type.
func (r *reader) want(tag byte) *reader {
	got, content := r.next()
	if *r.err == nil && got != tag {
		return r.fail("the message has a value of type %#x where %#x should be", got, tag)
	}
	return content
}

// bytes returns what's left.
func (r *reader) bytes() []byte { return r.msg[r.pos:r.end] }

func (r *reader) int() int64 {
	b := r.want(byte(Integer)).bytes()
	if len(b) == 0 || len(b) > 8 {
		r.fail("the message has a number of %d bytes", len(b))
		return 0
	}
	n := int64(int8(b[0])) //nolint:gosec // the first byte has the sign
	for _, c := range b[1:] {
		n = n<<8 | int64(c)
	}
	return n
}

func (r *reader) oid() oid.OID {
	o, err := decodeOID(r.want(byte(ObjectID)).bytes())
	if err != nil {
		r.fail("%v", err)
	}
	return o
}
