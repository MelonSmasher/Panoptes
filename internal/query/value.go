package query

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/melonsmasher/panoptes/internal/classify"
)

// maxAgeDays keeps ages from overflowing a duration.
const maxAgeDays = 36500

// parseValue reads one value of a field. The error is a message for the user.
func parseValue(f *Field, s string) (Value, error) {
	if s == "" {
		return Value{}, fmt.Errorf("%s: has an empty value", f.Name)
	}
	switch f.Type {
	case Int:
		if f.Speed {
			return parseSpeed(f, s)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || float64(n) < f.Min || float64(n) > f.Max {
			return Value{}, fmt.Errorf("%s: takes a number from %s to %s, not %q",
				f.Name, number(f.Min), number(f.Max), brief(s))
		}
		return Value{Int: n}, nil
	case Float:
		x, err := strconv.ParseFloat(s, 64)
		if err != nil || !(x >= f.Min && x <= f.Max) { // also catches NaN
			return Value{}, fmt.Errorf("%s: takes a number from %s to %s, not %q",
				f.Name, number(f.Min), number(f.Max), brief(s))
		}
		if x == 0 {
			x = 0 // no negative zero
		}
		return Value{Float: x}, nil
	case Bool:
		switch strings.ToLower(s) {
		case "true", "yes", "1":
			return Value{Bool: true}, nil
		case "false", "no", "0":
			return Value{}, nil
		}
		return Value{}, fmt.Errorf("%s: takes true or false, not %q", f.Name, brief(s))
	case IP:
		return parseIP(f, s)
	case Net:
		return parseNet(f, s)
	case MAC:
		mac, ok := parseMACOrPart(s)
		if !ok {
			return Value{}, fmt.Errorf("%s: takes a MAC address such as 00:00:5e:00:53:01, or two or more of its pairs such as 53:01, not %q", f.Name, brief(s))
		}
		return Value{Str: mac}, nil
	case Time:
		if f.Days {
			return parseDays(f, s)
		}
		m, ok := parseMoment(s)
		if !ok {
			return Value{}, fmt.Errorf("%s: takes a date such as >2026-12-01 or an age such as <7d, not %q", f.Name, brief(s))
		}
		return Value{Time: m}, nil
	case Name:
		name := trimName(s)
		if name == "" {
			return Value{}, fmt.Errorf("%s: takes a name, not %q", f.Name, brief(s))
		}
		return Value{Str: name}, nil
	case Words, Text, Part, Everything:
		if !hasWord(s) {
			return Value{}, fmt.Errorf("%q has no letters or digits to search for", brief(s))
		}
		return Value{Str: s}, nil
	default:
		if s = strings.TrimSpace(s); s == "" {
			return Value{}, fmt.Errorf("%s: has an empty value", f.Name)
		}
		if all := f.valuesCalled(s); len(all) > 0 {
			return f.fixed(all[0]), nil // spellOut has made one of each already
		}
		if len(f.Values) > 0 {
			if len(f.Values) > maxListed {
				return Value{}, fmt.Errorf("%s: takes a value such as %s, not %q", f.Name, f.Example, brief(s))
			}
			return Value{}, fmt.Errorf("%s: is one of %s, not %q", f.Name, strings.Join(f.Values, ", "), brief(s))
		}
		return Value{Str: s}, nil
	}
}

// trimName leaves out the dots and spaces around a name.
func trimName(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r == '.' || unicode.IsSpace(r) })
}

// maxListed is how many values a message lists at most.
const maxListed = 12

// valueItself finds one of a fixed set of values by what it's stored as, in any case.
func (f *Field) valueItself(s string) (string, bool) {
	for _, v := range f.Values {
		if strings.EqualFold(v, s) {
			return v, true
		}
	}
	return s, false
}

// valuesCalled finds those of a fixed set of values that somebody means by a word. The value itself is only that, and a word can be for
// several: "mail" is what the pages call three protocols.
func (f *Field) valuesCalled(s string) []string {
	s = strings.TrimSpace(s)
	if v, ok := f.valueItself(s); ok {
		return []string{v}
	}
	if f.Spellings == nil {
		return nil
	}
	var all []string
	for _, v := range f.Values {
		if f.isCalled(v, s) || slices.ContainsFunc(f.Spellings(v), func(w string) bool { return f.isCalled(w, s) }) {
			all = append(all, v)
		}
	}
	return all
}

// spellOut writes a word that's for several values as all of them.
func (f *Field) spellOut(values []rawValue) []rawValue {
	if f.Spellings == nil {
		return values
	}
	var out []rawValue
	for _, v := range values {
		all := f.valuesCalled(v.text)
		if len(all) < 2 {
			out = append(out, v)
			continue
		}
		for _, one := range all {
			v.text = one
			out = append(out, v)
		}
	}
	return out
}

// isCalled reports whether s is a word for a value, or for several of them. Upper and lower case are the same, and so are a hyphen and
// a space: "red hat" is red-hat.
func (f *Field) isCalled(word, s string) bool {
	word, s = strings.ReplaceAll(word, "-", " "), strings.ReplaceAll(s, "-", " ")
	return strings.EqualFold(word, s) || f.Countable && (strings.EqualFold(word+"s", s) || strings.EqualFold(word+"es", s))
}

// fixed is one of a fixed set of values.
func (f *Field) fixed(s string) Value {
	if plain, ok := strings.CutSuffix(s, classify.OverTLS); ok && f.WithTLS != "" {
		return Value{Str: plain, WithTLS: true}
	}
	return Value{Str: s}
}

// closest finds the word for a value that's most like a mistyped one, or that s is the beginning of: without quotes, only the "access"
// of an access point belongs to the filter. It can also be what s begins with, as "Windows 10" does. What the pages have for a value goes
// before its other words. It returns "" if none is close.
func (f *Field) closest(s string) string {
	if f.Spellings == nil {
		return ""
	}
	s = strings.ToLower(strings.TrimSpace(s))
	begun, named, longer, best, limit := "", false, "", "", 3
	if len(s) < 6 {
		limit = 2
	}
	for _, v := range f.Values {
		for i, w := range slices.Concat(f.Spellings(v), []string{v}) {
			lower, name := strings.ToLower(w), i == 0
			if s != "" && strings.HasPrefix(lower, s+" ") && (begun == "" || name && !named || name == named && len(w) < len(begun)) {
				begun, named = w, name
			}
			if strings.HasPrefix(s, lower+" ") && len(w) > len(longer) {
				longer = w
			}
			if d := editDistance(s, lower, limit); d < limit {
				best, limit = w, d
			}
		}
	}
	return cmp.Or(begun, longer, best)
}

// parseSpeed reads a speed in Mbit/s, which can also be written as people say it: 100M or 2.5G.
func parseSpeed(f *Field, s string) (Value, error) {
	digits, unit := s, 1.0
	switch s[len(s)-1] {
	case 'M', 'm':
		digits = s[:len(s)-1]
	case 'G', 'g':
		digits, unit = s[:len(s)-1], 1000
	}
	x, err := strconv.ParseFloat(digits, 64)
	x = math.Round(x*unit*1000) / 1000 // 2.3G isn't quite 2300 otherwise
	if strings.Trim(digits, "0123456789.") != "" || err != nil || x != math.Trunc(x) || x < f.Min || x > f.Max {
		return Value{}, fmt.Errorf("%s: takes a speed in Mbit/s such as 100, or one such as 2.5G, not %q", f.Name, brief(s))
	}
	return Value{Int: int64(x)}, nil
}

// parseDays reads for how many days something has lasted. Another unit works as well, such as 2w.
func parseDays(f *Field, s string) (Value, error) {
	if strings.Trim(s, "0123456789") == "" {
		s += "d"
	}
	m, ok := parseMoment(s)
	if !ok || !m.IsAge() {
		return Value{}, fmt.Errorf("%s: takes a number of days such as >365, not %q", f.Name, brief(s))
	}
	return Value{Time: m}, nil
}

func number(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }

func parseIP(f *Field, s string) (Value, error) {
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		if _, perr := netip.ParsePrefix(s); perr == nil {
			return Value{}, fmt.Errorf("%s: takes one address; for a range, use net:%s", f.Name, s)
		}
		return Value{}, fmt.Errorf("%s: takes an IP address, not %q", f.Name, brief(s))
	case a.Zone() != "":
		return Value{}, fmt.Errorf("%s: takes an address without an interface name; leave out %q", f.Name, "%"+brief(a.Zone()))
	}
	return Value{Addr: a.Unmap()}, nil
}

func parseNet(f *Field, s string) (Value, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil || a.Zone() != "" {
			return Value{}, fmt.Errorf("%s: takes a range such as 192.0.2.0/24, not %q", f.Name, brief(s))
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	// The IPv4 part of the IPv6 space is written as IPv4.
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return Value{Prefix: p.Masked()}, nil
}

// calendarLayouts are the ways to write a calendar time. Without an offset, it's UTC.
var calendarLayouts = []struct {
	layout    string
	precision time.Duration
}{
	{"2006-01-02", day},
	{"2006-01-02T15:04", time.Minute},
	{"2006-01-02T15:04Z07:00", time.Minute},
	{"2006-01-02T15:04:05", time.Second},
	{"2006-01-02T15:04:05Z07:00", time.Second},
}

func parseMoment(s string) (Moment, bool) {
	if n := len(s) - 1; n > 0 && units[s[n]] != 0 {
		age, err := strconv.ParseInt(s[:n], 10, 64)
		if err != nil || age < 0 || age > int64(maxAgeDays*day/units[s[n]]) {
			return Moment{}, false
		}
		return Moment{Age: age, Unit: s[n]}, true
	}
	for _, l := range calendarLayouts {
		t, err := time.Parse(l.layout, strings.ToUpper(s))
		if err != nil {
			continue
		}
		t = t.UTC()
		if t.Year() < 1970 || t.Year() > 9998 {
			return Moment{}, false
		}
		// time.Parse takes a fraction whether or not the layout has one.
		if t.Nanosecond() >= int(time.Millisecond) {
			return Moment{UnixMilli: t.UnixMilli(), Precision: time.Millisecond}, true
		}
		return Moment{UnixMilli: t.UnixMilli(), Precision: l.precision}, true
	}
	return Moment{}, false
}

// legacyDate rewrites the day/month/year dates Shodan's before: and after: take.
func legacyDate(s string) string {
	if t, err := time.Parse("02/01/2006", s); err == nil {
		return t.Format("2006-01-02")
	}
	return s
}

// hasWord reports whether the text has anything the index's word analysis would keep.
func hasWord(s string) bool { return strings.ContainsFunc(s, wordRune) }

// wordRune must agree with the characters the index's analyzer keeps.
func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
