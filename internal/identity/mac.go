package identity

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// MAC is an EUI-48 hardware address. The zero value means "no MAC".
type MAC [6]byte

// ParseMAC accepts the usual notations: colons or dashes (with or without leading
// zeros, as SNMP tools print them), Cisco's dotted form, and twelve bare hex digits.
func ParseMAC(s string) (MAC, error) {
	var m MAC
	bad := fmt.Errorf("identity: %q is not a MAC address", s)
	switch {
	case strings.ContainsAny(s, ":-"):
		sep := ":"
		if strings.Contains(s, "-") {
			sep = "-"
		}
		parts := strings.Split(s, sep)
		if len(parts) != len(m) {
			return MAC{}, bad
		}
		for i, p := range parts {
			b, err := parseOctet(p)
			if err != nil {
				return MAC{}, bad
			}
			m[i] = b
		}
		return m, nil
	case strings.Contains(s, "."):
		parts := strings.Split(s, ".")
		if len(parts) != 3 || len(parts[0]) != 4 || len(parts[1]) != 4 || len(parts[2]) != 4 {
			return MAC{}, bad
		}
		s = strings.Join(parts, "")
	}
	if len(s) != 2*len(m) {
		return MAC{}, bad
	}
	if _, err := hex.Decode(m[:], []byte(s)); err != nil {
		return MAC{}, bad
	}
	return m, nil
}

func parseOctet(s string) (byte, error) {
	if len(s) == 0 || len(s) > 2 {
		return 0, strconv.ErrSyntax
	}
	// ParseUint takes a sign or an underscore in some bases, but not in base 16 without
	// a prefix, so two characters are two digits.
	v, err := strconv.ParseUint(s, 16, 8)
	return byte(v), err
}

// MustParseMAC is ParseMAC for constants and tests. It panics on a bad address.
func MustParseMAC(s string) MAC {
	m, err := ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

// IsZero reports whether m is the zero value.
func (m MAC) IsZero() bool { return m == MAC{} }

// String returns the lower-case, colon-separated form, or "" for the zero value.
func (m MAC) String() string {
	if m.IsZero() {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// MarshalText implements encoding.TextMarshaler. "No MAC" is the empty string.
func (m MAC) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (m *MAC) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*m = MAC{}
		return nil
	}
	v, err := ParseMAC(string(b))
	if err != nil {
		return err
	}
	*m = v
	return nil
}

// Compare orders MACs by their bytes. It returns -1, 0 or 1.
func (m MAC) Compare(o MAC) int { return bytes.Compare(m[:], o[:]) }

func (m MAC) locallyAdministered() bool { return m[0]&0x02 != 0 }
func (m MAC) multicast() bool           { return m[0]&0x01 != 0 }

// MACPrefix is a block of MAC addresses that share their leading bits.
type MACPrefix struct {
	mac  MAC
	bits int
}

// ParseMACPrefix parses leading octets ("52:54:00"), or a full address with a length in
// bits ("00:00:0c:9f:f0:00/36").
func ParseMACPrefix(s string) (MACPrefix, error) {
	bad := fmt.Errorf("identity: %q is not a MAC prefix", s)
	if addr, length, ok := strings.Cut(s, "/"); ok {
		m, err := ParseMAC(addr)
		if err != nil {
			return MACPrefix{}, bad
		}
		bits, err := strconv.Atoi(length)
		if err != nil || bits < 1 || bits > 48 {
			return MACPrefix{}, bad
		}
		return MACPrefix{mac: m, bits: bits}.masked(), nil
	}
	var p MACPrefix
	parts := strings.Split(strings.ReplaceAll(s, "-", ":"), ":")
	if len(parts) > len(p.mac) {
		return MACPrefix{}, bad
	}
	for i, part := range parts {
		b, err := parseOctet(part)
		if err != nil {
			return MACPrefix{}, bad
		}
		p.mac[i] = b
	}
	p.bits = 8 * len(parts)
	return p, nil
}

func mustPrefix(s string) MACPrefix {
	p, err := ParseMACPrefix(s)
	if err != nil {
		panic(err)
	}
	return p
}

func (p MACPrefix) masked() MACPrefix {
	for i := range p.mac {
		p.mac[i] &= p.mask(i)
	}
	return p
}

// mask returns the bits of octet i that the prefix fixes.
func (p MACPrefix) mask(i int) byte {
	switch n := p.bits - 8*i; {
	case n >= 8:
		return 0xff
	case n <= 0:
		return 0
	default:
		return ^byte(0xff >> n)
	}
}

// Local reports whether all of the block is locally administered, and none of it multicast. Only of such
// addresses can it be asked who gave them out.
func (p MACPrefix) Local() bool {
	return p.bits >= 8 && p.mac.locallyAdministered() && !p.mac.multicast()
}

// Covers reports whether all of the other block is in this one.
func (p MACPrefix) Covers(o MACPrefix) bool {
	return p.bits > 0 && p.bits <= o.bits && p.Contains(o.mac)
}

// Bits is how many leading bits the addresses share.
func (p MACPrefix) Bits() int { return p.bits }

// Contains reports whether m is in the block. The zero prefix contains nothing.
func (p MACPrefix) Contains(m MAC) bool {
	if p.bits == 0 {
		return false
	}
	for i := range m {
		if m[i]&p.mask(i) != p.mac[i] {
			return false
		}
	}
	return true
}

// String returns the form ParseMACPrefix accepts.
func (p MACPrefix) String() string {
	if p.bits%8 != 0 {
		return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x/%d",
			p.mac[0], p.mac[1], p.mac[2], p.mac[3], p.mac[4], p.mac[5], p.bits)
	}
	parts := make([]string, 0, len(p.mac))
	for _, b := range p.mac[:p.bits/8] {
		parts = append(parts, fmt.Sprintf("%02x", b))
	}
	return strings.Join(parts, ":")
}
