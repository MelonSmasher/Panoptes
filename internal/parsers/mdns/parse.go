// Package mdns reads mDNS messages (RFC 6762), and works out the services that they announce
// (DNS-SD, RFC 6763).
//
// Everything in it is a pure function or a state machine that's told the time. Nothing here
// opens a socket or reads a clock. The input comes from strangers, so every size is bounded
// and no length or count in a packet is trusted.
package mdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// MaxPayload is the longest payload that Parse reads. RFC 6762 (section 17) doesn't
	// allow a packet over 9000 bytes, even in fragments.
	MaxPayload = 9000

	// maxText bounds the names of one message after decompression. A two-byte pointer can
	// stand for a name of a thousand characters, so a packet of 1500 bytes could become a message
	// of 200 kB. Real ones, with 9000 bytes and dozens of services, stay below this.
	maxText = 64 << 10

	headerSize   = 12
	responseBit  = 1 << 15
	opcodeBits   = 0xf << 11
	rcodeBits    = 0xf
	topClassBit  = 1 << 15 // cache-flush in a record, "unicast please" in a question
	classIN      = 1
	classAny     = 255
	typeOPT      = 41
	minRecord    = 11 // a root name, type, class, TTL and data length
	minQuestion  = 5
	srvFixedSize = 6
)

// SkippedError says that some records of a message had malformed data and were left out. The
// rest of the message is good.
type SkippedError struct {
	Records int
	// First is what was wrong with the first of them.
	First error
}

func (e *SkippedError) Error() string {
	return fmt.Sprintf("mdns: %d malformed records skipped, first: %v", e.Records, e.First)
}

func (e *SkippedError) Unwrap() error { return e.First }

// Parse reads the UDP payload of an mDNS packet.
//
// If only the data of some records is malformed, it returns the message without them, and a
// *SkippedError. After any other error there's no message.
//
// It leaves out what the contract can't express: questions and records of a class other than
// Internet, and EDNS options, which only look like a record.
//
// Two of RFC 6762's checks need the packet's headers, so they're the caller's: a response must
// come from port 5353 (section 6), and from an address on the local link (section 11).
func Parse(payload []byte) (*envelopev1.MdnsMessage, error) {
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("mdns: a payload of %d bytes is over the limit", len(payload))
	}
	if len(payload) < headerSize {
		return nil, errors.New("mdns: the header is cut short")
	}
	flags := binary.BigEndian.Uint16(payload[2:])
	// Sections 18.3 and 18.11: ignore the whole message if either isn't zero.
	if flags&opcodeBits != 0 {
		return nil, errors.New("mdns: the opcode isn't a query's")
	}
	if flags&rcodeBits != 0 {
		return nil, errors.New("mdns: the response code isn't zero")
	}

	p := parser{msg: payload, off: headerSize}
	m := &envelopev1.MdnsMessage{Response: flags&responseBit != 0}
	for i := range int(binary.BigEndian.Uint16(payload[4:])) {
		q, err := p.question()
		if err != nil {
			return nil, fmt.Errorf("mdns: question %d: %w", i, err)
		}
		if q != nil {
			m.Questions = append(m.Questions, q)
		}
	}
	var skipped *SkippedError
	for i, section := range []envelopev1.MdnsSection{
		envelopev1.MdnsSection_MDNS_SECTION_ANSWER,
		envelopev1.MdnsSection_MDNS_SECTION_AUTHORITY,
		envelopev1.MdnsSection_MDNS_SECTION_ADDITIONAL,
	} {
		for j := range int(binary.BigEndian.Uint16(payload[6+2*i:])) {
			r, bad, err := p.record()
			if err != nil {
				return nil, fmt.Errorf("mdns: %v record %d: %w", section, j, err)
			}
			if bad != nil {
				if skipped == nil {
					skipped = &SkippedError{First: fmt.Errorf("%v record %d: %w", section, j, bad)}
				}
				skipped.Records++
			}
			if r != nil {
				r.Section = section
				m.Records = append(m.Records, r)
			}
		}
	}
	if skipped != nil {
		return m, skipped
	}
	return m, nil
}

var (
	errShort    = errors.New("cut short")
	errTooLarge = errors.New("the names are too long in total")
)

type parser struct {
	msg  []byte
	off  int
	text int // characters of names so far
}

// name reads the name at off, and returns the offset after it. The name is in presentation
// format, and always ASCII.
func (p *parser) name(off int) (string, int, error) {
	// It follows a limited number of pointers, so a loop is an error.
	s, end, err := dns.UnpackDomainName(p.msg, off)
	if err != nil {
		return "", 0, fmt.Errorf("name: %w", err)
	}
	if p.text += len(s); p.text > maxText {
		return "", 0, errTooLarge
	}
	return s, end, nil
}

// question reads the next question. It returns nil for one of another class.
func (p *parser) question() (*envelopev1.MdnsQuestion, error) {
	if len(p.msg)-p.off < minQuestion {
		return nil, errShort
	}
	name, off, err := p.name(p.off)
	if err != nil {
		return nil, err
	}
	if len(p.msg)-off < 4 {
		return nil, errShort
	}
	typ := binary.BigEndian.Uint16(p.msg[off:])
	class := binary.BigEndian.Uint16(p.msg[off+2:]) &^ topClassBit
	p.off = off + 4
	if class != classIN && class != classAny {
		return nil, nil
	}
	return &envelopev1.MdnsQuestion{Name: name, Type: envelopev1.DnsRecordType(typ)}, nil
}

// record reads the next record, except for its section. If only the record's own data is
// malformed, it returns why in bad, and the next record can still be read. It returns nil for
// a record that the contract has no place for.
func (p *parser) record() (r *envelopev1.MdnsRecord, bad, err error) {
	if len(p.msg)-p.off < minRecord {
		return nil, nil, errShort
	}
	name, off, err := p.name(p.off)
	if err != nil {
		return nil, nil, err
	}
	if len(p.msg)-off < 10 {
		return nil, nil, errShort
	}
	typ := binary.BigEndian.Uint16(p.msg[off:])
	class := binary.BigEndian.Uint16(p.msg[off+2:])
	ttl := binary.BigEndian.Uint32(p.msg[off+4:])
	size := int(binary.BigEndian.Uint16(p.msg[off+8:]))
	off += 10
	if len(p.msg)-off < size {
		return nil, nil, errShort
	}
	p.off = off + size
	if class&^topClassBit != classIN || typ == typeOPT {
		return nil, nil, nil
	}
	r = &envelopev1.MdnsRecord{
		Name:       name,
		Type:       envelopev1.DnsRecordType(typ),
		TtlSeconds: ttl,
		CacheFlush: class&topClassBit != 0,
	}
	switch err := p.data(r, off, size); {
	case errors.Is(err, errTooLarge):
		return nil, nil, err
	case err != nil:
		return nil, fmt.Errorf("%v: %w", r.Type, err), nil
	}
	return r, nil, nil
}

// data fills in the record's data, which is size bytes at off.
func (p *parser) data(r *envelopev1.MdnsRecord, off, size int) error {
	raw := p.msg[off : off+size]
	switch r.Type {
	case envelopev1.DnsRecordType_DNS_RECORD_TYPE_A:
		if size != 4 {
			return fmt.Errorf("an address of %d bytes", size)
		}
		r.Data = &envelopev1.MdnsRecord_Ip{Ip: append([]byte(nil), raw...)}

	case envelopev1.DnsRecordType_DNS_RECORD_TYPE_AAAA:
		a, ok := netip.AddrFromSlice(raw)
		if !ok || size != 16 {
			return fmt.Errorf("an address of %d bytes", size)
		}
		if a.Is4In6() {
			// The contract gives every address one encoding, and this isn't it.
			return errors.New("an IPv4 address in an IPv6 record")
		}
		r.Data = &envelopev1.MdnsRecord_Ip{Ip: append([]byte(nil), raw...)}

	case envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR:
		target, err := p.lastName(off, off+size)
		if err != nil {
			return err
		}
		r.Data = &envelopev1.MdnsRecord_Ptr{Ptr: target}

	case envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV:
		if size <= srvFixedSize {
			return errShort
		}
		target, err := p.lastName(off+srvFixedSize, off+size)
		if err != nil {
			return err
		}
		r.Data = &envelopev1.MdnsRecord_Srv{Srv: &envelopev1.MdnsSrv{
			Priority: uint32(binary.BigEndian.Uint16(raw)),
			Weight:   uint32(binary.BigEndian.Uint16(raw[2:])),
			Port:     uint32(binary.BigEndian.Uint16(raw[4:])),
			Target:   target,
		}}

	case envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT:
		txt, err := text(raw)
		if err != nil {
			return err
		}
		r.Data = &envelopev1.MdnsRecord_Txt{Txt: txt}
	}
	return nil
}

// lastName reads the name at off, which has to finish the record's data at end.
func (p *parser) lastName(off, end int) (string, error) {
	name, after, err := p.name(off)
	if err != nil {
		return "", err
	}
	if after != end {
		return "", errors.New("the name doesn't end where the data does")
	}
	return name, nil
}

// text reads the strings of a TXT record as DNS-SD's attributes. An empty string means
// nothing, and one that starts with "=" has no key and has to be ignored (RFC 6763, sections
// 6.1 and 6.4). Some senders leave the data empty, though there should be one empty string.
func text(raw []byte) (*envelopev1.MdnsTxt, error) {
	txt := &envelopev1.MdnsTxt{}
	for len(raw) > 0 {
		n := int(raw[0])
		if len(raw)-1 < n {
			return nil, errShort
		}
		s := raw[1 : 1+n]
		raw = raw[1+n:]
		key, value, hasValue := strings.Cut(string(s), "=")
		if key == "" {
			continue
		}
		e := &envelopev1.MdnsTxtEntry{Key: strings.ToValidUTF8(key, "\uFFFD")}
		if hasValue {
			e.Value = []byte(value) // not nil, even when it's empty
		}
		txt.Entries = append(txt.Entries, e)
	}
	return txt, nil
}

// Claims returns the records that the sender of a message says are true. In a query, there are
// none: its answers are what the sender has heard from others, and its authority section is
// what it would like to use.
func Claims(m *envelopev1.MdnsMessage) []*envelopev1.MdnsRecord {
	if !m.GetResponse() {
		return nil
	}
	var claims []*envelopev1.MdnsRecord
	for _, r := range m.GetRecords() {
		switch r.GetSection() {
		case envelopev1.MdnsSection_MDNS_SECTION_ANSWER, envelopev1.MdnsSection_MDNS_SECTION_ADDITIONAL:
			claims = append(claims, r)
		}
	}
	return claims
}
