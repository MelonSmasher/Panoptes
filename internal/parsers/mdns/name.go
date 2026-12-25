package mdns

import (
	"strings"
	"unicode"
)

// Key returns the form of a DNS name to compare and to store as a key. DNS ignores the case
// of ASCII letters, and of nothing else.
func Key(name string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, name)
}

// cutLabel splits off the first label of a name in presentation format, with its escapes
// undone. The name may not be well formed.
func cutLabel(name string) (label, rest string) {
	var b []byte
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c == '.':
			return string(b), name[i+1:]
		case c != '\\':
			b = append(b, c)
		case i+3 < len(name) && isDigits(name[i+1:i+4]):
			n := int(name[i+1]-'0')*100 + int(name[i+2]-'0')*10 + int(name[i+3]-'0')
			b = append(b, byte(n)) // #nosec G115 -- the parser only writes values of a byte
			i += 3
		case i+1 < len(name):
			b = append(b, name[i+1])
			i++
		}
	}
	return string(b), ""
}

func isDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// readable makes text from the network fit to show and to search: valid UTF-8, on one line,
// with no control characters.
func readable(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s))
}

// HostName returns a host's name as people write it: without escapes or the final dot.
func HostName(name string) string {
	var labels []string
	for name != "" {
		var label string
		label, name = cutLabel(name)
		labels = append(labels, label)
	}
	return readable(strings.Join(labels, "."))
}

// serviceName is the name of a service instance in parts (RFC 6763, section 4.1).
type serviceName struct {
	label     string // `Front Desk`, with its escapes undone
	service   string // `_ipp._tcp`, in lower case
	transport string // "tcp" or "udp"
	parent    string // `_ipp._tcp.local.`, as it was sent: what a browser asks for
}

// parseService splits an instance's name, and reports whether it is one.
func parseService(name string) (serviceName, bool) {
	label, parent := cutLabel(name)
	app, rest := cutLabel(parent)
	proto, domain := cutLabel(rest)
	app, proto = Key(app), Key(proto)
	// "_sub" is a subtype's name, not a service's: `_color._sub._ipp._tcp.local.`
	if label == "" || len(app) < 2 || app[0] != '_' || app == "_sub" || domain == "" {
		return serviceName{}, false
	}
	// Everything that isn't TCP is called _udp (section 4.1.2).
	if proto != "_tcp" && proto != "_udp" {
		return serviceName{}, false
	}
	return serviceName{
		label:     label,
		service:   readable(app + "." + proto),
		transport: proto[1:],
		parent:    parent,
	}, true
}
