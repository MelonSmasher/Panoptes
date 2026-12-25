package query

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// randomMAC has few different digits, so that parts of it turn up in other places too.
func randomMAC(r *rand.Rand) string {
	digits := make([]byte, 12)
	for i := range digits {
		digits[i] = "01a"[r.IntN(3)]
	}
	return string(digits)
}

// hasPart says whether an address without separators has a part, going by its digits alone.
func hasPart(mac, digits string, end bool) bool {
	if end {
		return strings.HasSuffix(mac, digits)
	}
	for i := 0; i+len(digits) <= len(mac); i += 2 {
		if mac[i:i+len(digits)] == digits {
			return true
		}
	}
	return false
}

// What's typed for a part of an address, in every way to write it, is what its digits say. Written out
// in full it still is, and no two terms are said to exclude each other that don't.
func TestPropertyPartsOfMACs(t *testing.T) {
	t.Parallel()
	mac := Default().Lookup("mac")
	property(t, 3000, func(t *testing.T, r *rand.Rand) {
		type part struct {
			typed, digits string
			end           bool
			value         Value
		}
		pick := func() part {
			n := 4 + r.IntN(8)
			digits := randomMAC(r)[:n]
			end := n < 6 || r.IntN(2) == 0
			ways := []string{digits}
			if end {
				ways = []string{"·" + digits}
				if n < 6 {
					ways = append(ways, digits)
				}
			}
			if n%2 == 0 {
				for _, sep := range []string{":", "-"} {
					if typed := insert(digits, 2, sep); end {
						ways = append(ways, "·"+typed)
					} else {
						ways = append(ways, typed)
					}
				}
				if n > 4 && !end {
					ways = append(ways, insert(digits, 4, "."))
				}
			}
			p := part{typed: ways[r.IntN(len(ways))], digits: digits, end: end}
			if r.IntN(2) == 0 {
				p.typed = strings.ToUpper(p.typed)
			}
			v, err := parseValue(mac, p.typed)
			if err != nil {
				t.Errorf("%s: %v", p.typed, err)
			}
			p.value = v
			return p
		}
		matches := func(address string, v Value) bool {
			text, end, _ := v.MACPart()
			return hasPart(address, strings.ReplaceAll(text, ":", ""), end)
		}
		p, q := pick(), pick()
		again := Parse("mac:"+p.typed, Options{Phase: 3})
		if again = Parse(again.Normalized, Options{Phase: 3}); again.Err() != nil || again.Alternatives[0].Device[0].Values[0] != p.value {
			t.Errorf("%s is written out as %s, which isn't the same", p.typed, again.Text)
		}
		for range 20 {
			address := randomMAC(r)
			if i := r.IntN(12 - len(p.digits) + 1); r.IntN(2) == 0 {
				address = address[:i] + p.digits + address[i+len(p.digits):]
			}
			if got, want := matches(address, p.value), hasPart(address, p.digits, p.end); got != want {
				t.Errorf("%s in %s: %v, want %v", p.typed, address, got, want)
			}
			if implies(mac, p.value, mac, q.value) && matches(address, p.value) && !matches(address, q.value) {
				t.Errorf("%s has %s and not %s, which is said to follow from it", address, p.typed, q.typed)
			}
		}
	})
}

// insert puts something between every n digits.
func insert(digits string, n int, sep string) string {
	var b strings.Builder
	for i := 0; i < len(digits); i += n {
		b.WriteString(digits[i:min(i+n, len(digits))] + sep)
	}
	return strings.TrimSuffix(b.String(), sep)
}

func TestNoPartsOfMACs(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"", "·", "53", "·53", "530", "·00:53:0", "0:53:01", "53:", ":53:01", "53::01", "·53:1:01", "5e00.5", "53.01", "00005e0053010", "53:01-02", "··53:01", "53 01"} {
		if got, ok := parseMACOrPart(s); ok {
			t.Errorf("%q was taken for %s", s, got)
		}
	}
}
