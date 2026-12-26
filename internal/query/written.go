package query

import (
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// People write the same value in several ways. These turn what they write into what the index has, so that a search for something that's
// there doesn't find nothing because of how it was written.

var cveID = regexp.MustCompile(`^(?i:cve)?[-_ ]?([0-9]{4})[-_ ]([0-9]{4,19})$`)

// readCVE also takes 2014-0160.
func readCVE(s string) (string, bool) {
	m := cveID.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", false
	}
	return "CVE-" + m[1] + "-" + m[2], true
}

var tlsVersion = regexp.MustCompile(`^(?i)(ssl|tls)?[ _-]?v?([123])(?:[._]([0-3]))?$`)

// readTLSVersion takes "TLS 1.2", tls1.2 and 1.2 for tlsv1.2.
func readTLSVersion(s string) (string, bool) {
	m := tlsVersion.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", false
	}
	major, minor := m[2], m[3]
	switch isTLS := !strings.EqualFold(m[1], "ssl"); {
	case isTLS && major == "1" && (minor == "" || minor == "0"):
		return "tlsv1", true
	case isTLS && major == "1":
		return "tlsv1." + minor, true
	case major != "1" && (minor == "" || minor == "0") && (!isTLS || m[1] == ""):
		return "sslv" + major, true
	}
	return "", false
}

var smbVersion = regexp.MustCompile(`^(?i)(?:smb)?[ _-]?v?([0-9][0-9.]*)$`)

// readSMBVersion takes SMBv1 for 1. The index has nothing after that one, and three numbers for the others.
func readSMBVersion(s string) (string, bool) {
	m := smbVersion.FindStringSubmatch(strings.TrimSpace(s))
	switch {
	case m == nil:
		return s, true
	case m[1] == "1.0":
		return "1", true
	}
	return m[1], true
}

// readHex takes DA:39:A3 for da39a3. Anything else stays as it is.
func readHex(s string) (string, bool) {
	if digits := strings.ReplaceAll(strings.TrimSpace(s), ":", ""); isHex(digits) {
		return strings.ToLower(digits), true
	}
	return s, true
}

// readCertSerial takes a serial number in hexadecimal, as browsers and openssl show it. The index has it in decimal, so digits alone are that.
func readCertSerial(s string) (string, bool) {
	digits := strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", "")), "0x")
	if strings.Trim(s, "0123456789") == "" || !isHex(digits) {
		return s, true
	}
	n, ok := new(big.Int).SetString(digits, 16)
	if !ok {
		return s, true
	}
	return n.String(), true
}

var (
	numberRange = regexp.MustCompile(`^([0-9]{1,10})-([0-9]{1,10})$`)
	netmask     = regexp.MustCompile(`^([0-9.]+)/([0-9]+\.[0-9.]+)$`)
)

// versionStart leaves out what somebody writes behind the beginning of a version: 1.18.* and "1.18." are 1.18.
func versionStart(s string) string {
	s = strings.TrimLeft(s, singleQuotes) // it's written out without quotes, and could be taken for one then
	for {
		shorter := strings.TrimSuffix(strings.TrimSuffix(s, "*"), ".")
		if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, ".*") {
			return s
		}
		s = shorter
	}
}

// numbersFrom reads a range of numbers, such as 1-1024. A hash can be negative, so it has none.
func (f *Field) numbersFrom(s string) (from, to string, ok bool) {
	m := numberRange.FindStringSubmatch(s)
	if m == nil || f.Type != Int || f.Min < 0 || f.Speed {
		return "", "", false
	}
	a, _ := strconv.ParseInt(m[1], 10, 64)
	b, _ := strconv.ParseInt(m[2], 10, 64)
	return m[1], m[2], a <= b
}

// spread writes a range as what it means: 1-1024 as two comparisons, and 192.0.2.10-20 as networks. It also completes MAC addresses.
// A range of numbers has to stand by itself, because comparisons in a list all have to hold.
func (f *Field) spread(values []rawValue) []rawValue {
	switch {
	case f.Type == Int && len(values) == 1 && values[0].op == Equal:
		from, to, ok := f.numbersFrom(values[0].text)
		if !ok {
			return values
		}
		least, most := values[0], values[0]
		least.op, least.text = GreaterEqual, from
		most.op, most.text = LessEqual, to
		return []rawValue{least, most}
	case f.Type == MAC:
		out := slices.Clone(values)
		for i := range out {
			out[i].text = withZeros(out[i].text)
		}
		return out
	case f.Type == Net:
		var out []rawValue
		for _, v := range values {
			networks := addressRange(v.text)
			if len(networks) == 0 || v.op != Equal {
				out = append(out, v)
				continue
			}
			for _, n := range networks {
				v.text = n.String()
				out = append(out, v)
			}
		}
		return out
	}
	return values
}

// addressRange reads the ways to write a range of IPv4 addresses that aren't a network: 192.0.2.10-20, 192.0.2.10-192.0.2.20,
// 192.0.2.* and 192.0.2.0/255.255.255.0. It returns the networks that it's made of, or none if s isn't one.
func addressRange(s string) []netip.Prefix {
	if m := netmask.FindStringSubmatch(s); m != nil {
		return masked(m[1], m[2])
	}
	if strings.HasSuffix(s, ".*") {
		known := strings.TrimRight(s, ".*")
		octets := strings.Count(known, ".") + 1
		if known+strings.Repeat(".*", 4-min(octets, 4)) != s {
			return nil
		}
		a, err := netip.ParseAddr(known + strings.Repeat(".0", 4-octets))
		if err != nil {
			return nil
		}
		return []netip.Prefix{netip.PrefixFrom(a, 8*octets)}
	}
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		return nil
	}
	from, err := netip.ParseAddr(first)
	if err != nil || !from.Is4() {
		return nil
	}
	if !strings.Contains(last, ".") {
		last = first[:strings.LastIndex(first, ".")+1] + last
	}
	to, err := netip.ParseAddr(last)
	if err != nil || !to.Is4() || to.Less(from) {
		return nil
	}
	return between(number4(from), number4(to))
}

func number4(a netip.Addr) uint64 {
	b := a.As4()
	return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
}

// between returns the fewest networks that have the addresses from one to another, and no others. There are 62 at most.
func between(from, to uint64) []netip.Prefix {
	var out []netip.Prefix
	for from <= to {
		bits := 32
		for bits > 0 {
			size := uint64(1) << (32 - bits + 1)
			if from%size != 0 || from+size-1 > to {
				break
			}
			bits--
		}
		a := netip.AddrFrom4([4]byte{byte(from >> 24), byte(from >> 16), byte(from >> 8), byte(from)}) //nolint:gosec // one byte each
		out = append(out, netip.PrefixFrom(a, bits))
		from += uint64(1) << (32 - bits)
	}
	return out
}

func masked(address, mask string) []netip.Prefix {
	a, err := netip.ParseAddr(address)
	m, merr := netip.ParseAddr(mask)
	if err != nil || merr != nil || !a.Is4() || !m.Is4() {
		return nil
	}
	hosts := ^number4(m) & 0xffffffff
	if hosts&(hosts+1) != 0 {
		return nil // the ones have to come first
	}
	bits := 32
	for ; hosts > 0; hosts >>= 1 {
		bits--
	}
	return []netip.Prefix{netip.PrefixFrom(a, bits).Masked()}
}
