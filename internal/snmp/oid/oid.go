// Package oid has SNMP's object identifiers: the numbers that name every value a device
// serves, and that a table's rows are indexed by.
package oid

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// OID is an object identifier, or a part of one, such as a row's index.
type OID []uint32

// Parse reads dotted numbers. A leading dot is fine.
func Parse(s string) (OID, error) {
	s = strings.TrimPrefix(s, ".")
	if s == "" {
		return OID{}, nil
	}
	parts := strings.Split(s, ".")
	o := make(OID, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q isn't an object identifier", s)
		}
		o[i] = uint32(n)
	}
	return o, nil
}

// MustParse is Parse for constants.
func MustParse(s string) OID {
	o, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return o
}

// String returns dotted numbers, with no leading dot.
func (o OID) String() string {
	var b strings.Builder
	for i, n := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(n), 10))
	}
	return b.String()
}

// Compare orders identifiers the way SNMP does: number by number, and a prefix before what
// it's a prefix of.
func Compare(a, b OID) int { return slices.CompareFunc(a, b, cmp.Compare[uint32]) }

// HasPrefix is whether o is prefix, or something under it.
func (o OID) HasPrefix(prefix OID) bool {
	return len(o) >= len(prefix) && slices.Equal(o[:len(prefix)], prefix)
}

// Append returns o with more numbers after it. It never shares memory with o.
func (o OID) Append(more ...uint32) OID {
	return append(o[:len(o):len(o)], more...)
}

// Bytes returns the numbers as bytes, as indexes hold addresses. It fails if one of them is
// larger than a byte.
func (o OID) Bytes() ([]byte, bool) {
	b := make([]byte, len(o))
	for i, n := range o {
		if n > 255 {
			return nil, false
		}
		b[i] = byte(n)
	}
	return b, true
}
