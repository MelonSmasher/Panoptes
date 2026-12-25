package mdns

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Instance is one service that a device offers, such as a printer's queue, put together from
// the records that describe it. They can come in different packets, so any part can be
// missing.
type Instance struct {
	// Name is the instance's full name, as it was sent: `Front\ Desk._ipp._tcp.local.`
	Name string
	// Label is the part of the name that people chose: `Front Desk`. It's clean text.
	Label string
	// Service is the service's type, in lower case: `_ipp._tcp`.
	Service string
	// Transport is "tcp" or "udp". DNS-SD calls every transport but TCP "udp".
	Transport string
	// SRV says where the service runs, and is nil if that's not known. A port of 0 means that
	// the name is taken but nothing is offered (RFC 6763, section 8).
	SRV *envelopev1.MdnsSrv
	// TXT has the service's attributes, and is nil if they're not known.
	TXT *envelopev1.MdnsTxt
	// Addrs are the addresses of the SRV record's target, in order, without repeats. The
	// service belongs to whoever holds them, and never to whoever sent the records. A
	// link-local address has no zone.
	Addrs []netip.Addr
}

// Key is what tells the instance from others: its full name, in lower case.
func (i *Instance) Key() string { return Key(i.Name) }

// Missing returns the questions whose answers would complete the instance. Most responders
// send everything at once, but they don't have to.
func (i *Instance) Missing() []*envelopev1.MdnsQuestion {
	ask := func(name string, t envelopev1.DnsRecordType) *envelopev1.MdnsQuestion {
		return &envelopev1.MdnsQuestion{Name: name, Type: t}
	}
	var q []*envelopev1.MdnsQuestion
	if i.SRV == nil {
		q = append(q, ask(i.Name, envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV))
	}
	if i.TXT == nil {
		q = append(q, ask(i.Name, envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT))
	}
	// A target of "." says that the service isn't available (RFC 2782).
	if i.SRV != nil && len(i.Addrs) == 0 && i.SRV.GetTarget() != "." {
		q = append(q,
			ask(i.SRV.GetTarget(), envelopev1.DnsRecordType_DNS_RECORD_TYPE_A),
			ask(i.SRV.GetTarget(), envelopev1.DnsRecordType_DNS_RECORD_TYPE_AAAA))
	}
	return q
}

// Assemble puts together the service instances that a set of records describes, in the order
// of their keys. The records are claims (see Claims) in the order they were heard: if two
// records disagree about where an instance runs, the later one counts. Goodbyes are ignored;
// see Withdrawn.
func Assemble(records []*envelopev1.MdnsRecord) []*Instance {
	found := map[string]*Instance{}
	instance := func(name string) *Instance {
		key := Key(name)
		if i, ok := found[key]; ok {
			return i
		}
		s, ok := parseService(name)
		if !ok {
			return nil
		}
		i := &Instance{Name: name, Label: readable(s.label), Service: s.service, Transport: s.transport}
		found[key] = i
		return i
	}
	addrs := map[string][]netip.Addr{}
	for _, r := range records {
		if r.GetTtlSeconds() == 0 {
			continue
		}
		switch d := r.GetData().(type) {
		case *envelopev1.MdnsRecord_Ptr:
			instance(d.Ptr)
		case *envelopev1.MdnsRecord_Srv:
			if i := instance(r.GetName()); i != nil {
				i.SRV = d.Srv
			}
		case *envelopev1.MdnsRecord_Txt:
			if i := instance(r.GetName()); i != nil {
				i.TXT = d.Txt
			}
		case *envelopev1.MdnsRecord_Ip:
			if a, ok := netip.AddrFromSlice(d.Ip); ok {
				addrs[Key(r.GetName())] = append(addrs[Key(r.GetName())], a)
			}
		}
	}
	all := make([]*Instance, 0, len(found))
	for _, i := range found {
		if i.SRV != nil {
			i.Addrs = sortAddrs(addrs[Key(i.SRV.GetTarget())])
		}
		all = append(all, i)
	}
	slices.SortFunc(all, func(a, b *Instance) int { return strings.Compare(a.Key(), b.Key()) })
	return all
}

// sortAddrs returns the addresses in order, IPv4 first, without repeats.
func sortAddrs(addrs []netip.Addr) []netip.Addr {
	addrs = slices.Clone(addrs)
	slices.SortFunc(addrs, netip.Addr.Compare)
	return slices.Compact(addrs)
}

// Withdrawn returns the keys of the instances that a message says goodbye to, in order: the
// goodbye is for the PTR record that lists the instance under its service's type, or for its
// SRV record. A goodbye for a subtype or for the attributes alone doesn't end the service, and
// neither does one that the same message takes back.
func Withdrawn(m *envelopev1.MdnsMessage) []string {
	ended, kept := map[string]bool{}, map[string]bool{}
	for _, r := range Claims(m) {
		name := r.GetName()
		switch d := r.GetData().(type) {
		case *envelopev1.MdnsRecord_Ptr:
			name = d.Ptr
			if s, ok := parseService(name); !ok || Key(s.parent) != Key(r.GetName()) {
				continue
			}
		case *envelopev1.MdnsRecord_Srv:
			if _, ok := parseService(name); !ok {
				continue
			}
		default:
			continue
		}
		if r.GetTtlSeconds() == 0 {
			ended[Key(name)] = true
		} else {
			kept[Key(name)] = true
		}
	}
	var keys []string
	for k := range ended {
		if !kept[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

// MaxBanner is the most bytes that Banner returns.
const MaxBanner = 4096

// Banner describes the service in readable text, for the `data` field that free-text search
// reads. For example:
//
//	Front Desk
//	Service: _ipp._tcp
//	Host: printer-1.local
//	Port: 631
//	Duplex
//	ty=Example Printer
//
// It only changes when the service does. The attributes are sorted, because some devices send
// them in a new order each time, and the addresses are left out, because they change on their
// own and belong to the device.
func (i *Instance) Banner() string {
	lines := []string{i.Label, "Service: " + i.Service}
	if i.SRV != nil {
		lines = append(lines, "Host: "+HostName(i.SRV.GetTarget()), fmt.Sprintf("Port: %d", i.SRV.GetPort()))
	}
	return bound(append(lines, attributes(i.TXT)...), MaxBanner)
}

// attributes returns a line for each attribute, sorted by key. Keys ignore case, and if one
// repeats, only the first counts (RFC 6763, section 6.4).
func attributes(txt *envelopev1.MdnsTxt) []string {
	seen := map[string]string{}
	var keys []string
	for _, e := range txt.GetEntries() {
		key := Key(e.GetKey())
		if _, ok := seen[key]; ok {
			continue
		}
		line := readable(e.GetKey())
		if e.Value != nil {
			line += "=" + value(e.GetValue())
		}
		seen[key] = line
		keys = append(keys, key)
	}
	slices.Sort(keys)
	lines := make([]string, len(keys))
	for n, k := range keys {
		lines[n] = seen[k]
	}
	return lines
}

// value shows an attribute's value: as text if it is text, and otherwise in hexadecimal, which
// is how tools print the binary ones.
func value(v []byte) string {
	s := string(v)
	binary := !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n'
	})
	if binary {
		return "0x" + hex.EncodeToString(v)
	}
	return readable(s)
}

// bound joins the lines that fit in limit bytes. If something doesn't fit, the text ends in
// an ellipsis.
func bound(lines []string, limit int) string {
	const more = "…"
	s := strings.Join(lines, "\n")
	if len(s) <= limit {
		return s
	}
	s = s[:limit-len(more)]
	for !utf8.ValidString(s) { // at most three times: only the last character can be cut
		s = s[:len(s)-1]
	}
	return s + more
}
