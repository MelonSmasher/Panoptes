package query

import (
	"net"
	"slices"
	"strings"
)

// macEnd is in front of a part of a hardware address that has to be at its end. Lists of devices
// write one that way to tell apart devices with the same name, and what they show can be searched for.
const macEnd = "·"

// minMACDigits is how many digits a part has at least. Fewer are in too many addresses.
const minMACDigits = 4

// MACPart splits a MAC value. A whole address is only that. Otherwise the address has to contain the
// text, beginning with a pair of digits, or to end with it. At the start of an end, and at the end of
// any other part, half a pair is possible: "0:53:01" or "00:5e:0".
func (v Value) MACPart() (text string, end, whole bool) {
	text, end = strings.CutPrefix(v.Str, macEnd)
	return text, end, len(text) == len("00:00:5e:00:53:01")
}

// isMACPart reports whether the value is only a part of a hardware address.
func isMACPart(v Value) bool {
	_, _, whole := v.MACPart()
	return !whole
}

// parseMAC accepts the usual ways to write a 48-bit address, and returns the lower-case
// form with colons.
func parseMAC(s string) (string, bool) {
	if len(s) == 12 && isHex(s) {
		return colons(strings.ToLower(s), false), true
	}
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return "", false
	}
	return mac.String(), true
}

// withZeros completes an address of which every pair is there, for the systems that leave out the zeros in front: 0:0:5e:0:53:1.
// Anything else stays as it is. In a stored query, half a pair at the end is only a part of an address.
func withZeros(s string) string {
	groups := strings.Split(s, ":")
	if len(groups) != 6 {
		return s
	}
	for i, g := range groups {
		if len(g) == 1 {
			groups[i] = "0" + g
		}
	}
	if whole, ok := parseMAC(strings.Join(groups, ":")); ok {
		return whole
	}
	return s
}

// writeMAC writes a value so that it reads back as it is. With colons, eleven digits would look like a whole address without its zero.
func writeMAC(v Value) string {
	if text, end, whole := v.MACPart(); !end && !whole && strings.Count(text, ":") == 5 {
		return strings.ReplaceAll(text, ":", "")
	}
	return v.Str
}

// parseMACOrPart also accepts a part of an address, written in any of these ways: 53:01, 53-01,
// 5e00.53 or 5e0053. Four or five digits without anything between them are the last ones, because
// that's what people read off a label, and elsewhere they'd be in too many addresses.
func parseMACOrPart(s string) (string, bool) {
	if mac, ok := parseMAC(s); ok {
		return mac, true
	}
	s, end := strings.CutPrefix(strings.ToLower(s), macEnd)
	digits := s
	switch {
	case strings.Contains(s, ":"):
		// Half a pair is how this package writes what was typed without colons.
		groups := strings.Split(s, ":")
		if end && len(groups[0]) == 1 {
			groups = groups[1:]
		} else if last := len(groups) - 1; !end && len(groups[last]) == 1 {
			groups = groups[:last]
		}
		if !pairs(groups) {
			return "", false
		}
		digits = strings.ReplaceAll(s, ":", "")
	case strings.Contains(s, "-"):
		if !pairs(strings.Split(s, "-")) {
			return "", false
		}
		digits = strings.ReplaceAll(s, "-", "")
	case strings.Contains(s, "."):
		groups := strings.Split(s, ".")
		last := len(groups) - 1
		if slices.ContainsFunc(groups[:last], func(g string) bool { return len(g) != 4 }) || len(groups[last]) != 2 && len(groups[last]) != 4 {
			return "", false
		}
		digits = strings.ReplaceAll(s, ".", "")
	default:
		end = end || len(s) < 6
	}
	if len(digits) < minMACDigits || len(digits) > 12 || !isHex(digits) {
		return "", false
	}
	text := colons(digits, end)
	if end && len(digits) < 12 {
		text = macEnd + text
	}
	return text, true
}

// MACInWord returns the part of a hardware address that a bare word can be, which has no colon in it. Besides
// that, it's still a word. Four or five digits are the end of an address, as after mac:. With hyphens, it takes three
// pairs, because two are in too many names.
func MACInWord(v Value) (Value, bool) {
	if v.Quoted || strings.Contains(v.Str, ":") || strings.Count(v.Str, "-") == 1 {
		return Value{}, false
	}
	text, ok := parseMACOrPart(v.Str)
	return Value{Str: text}, ok
}

// macPartWithColons reports whether a word without a filter is a part of an address. Only these are,
// because without a colon it's a word that a service can say.
func macPartWithColons(s string) bool {
	_, ok := parseMACOrPart(s)
	return ok && strings.Contains(s, ":")
}

func pairs(groups []string) bool {
	return !slices.ContainsFunc(groups, func(g string) bool { return len(g) != 2 })
}

func isHex(s string) bool { return strings.Trim(strings.ToLower(s), "0123456789abcdef") == "" }

// colons puts colons between pairs of digits. If there's an odd number of them, the half pair comes
// first at the end of an address, and otherwise last.
func colons(digits string, end bool) string {
	var b strings.Builder
	for i, d := range digits {
		if i > 0 && (i%2 == 0) != (end && len(digits)%2 == 1) {
			b.WriteByte(':')
		}
		b.WriteRune(d)
	}
	return b.String()
}

// macImplies reports whether every address that matches v also matches w.
func macImplies(v, w Value) bool {
	a, aEnd, aWhole := v.MACPart()
	b, bEnd, bWhole := w.MACPart()
	switch {
	case bWhole:
		return a == b
	case bEnd:
		return (aEnd || aWhole) && strings.HasSuffix(a, b)
	}
	return strings.Contains(":"+a, ":"+b)
}
