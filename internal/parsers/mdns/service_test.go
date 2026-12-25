package mdns_test

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

// The records that tests build messages from. A TTL of zero is a goodbye.

func ptr(name, target string, ttl uint32) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{
		Name: name, Type: typePTR, Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER,
		TtlSeconds: ttl, Data: &envelopev1.MdnsRecord_Ptr{Ptr: target},
	}
}

func srv(name, target string, port, ttl uint32) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{
		Name: name, Type: typeSRV, Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER, CacheFlush: true,
		TtlSeconds: ttl, Data: &envelopev1.MdnsRecord_Srv{Srv: &envelopev1.MdnsSrv{Port: port, Target: target}},
	}
}

// txt makes attributes from "key=value" or "key".
func txt(name string, ttl uint32, attributes ...string) *envelopev1.MdnsRecord {
	t := &envelopev1.MdnsTxt{}
	for _, a := range attributes {
		k, v, ok := strings.Cut(a, "=")
		e := &envelopev1.MdnsTxtEntry{Key: k}
		if ok {
			e.Value = []byte(v)
		}
		t.Entries = append(t.Entries, e)
	}
	return &envelopev1.MdnsRecord{
		Name: name, Type: typeTXT, Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER, CacheFlush: true,
		TtlSeconds: ttl, Data: &envelopev1.MdnsRecord_Txt{Txt: t},
	}
}

func addr(name, address string, ttl uint32) *envelopev1.MdnsRecord {
	a := netip.MustParseAddr(address)
	r := &envelopev1.MdnsRecord{
		Name: name, Type: typeA, Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER, CacheFlush: true,
		TtlSeconds: ttl, Data: &envelopev1.MdnsRecord_Ip{Ip: a.AsSlice()},
	}
	if a.Is6() {
		r.Type = typeAAAA
	}
	return r
}

func says(records ...*envelopev1.MdnsRecord) *envelopev1.MdnsMessage {
	return &envelopev1.MdnsMessage{Response: true, Records: records}
}

const (
	ipp       = "_ipp._tcp.local."
	frontDesk = `Front\ Desk._ipp._tcp.local.`
	printer1  = "printer-1.local."
)

func questionsText(questions []*envelopev1.MdnsQuestion) string {
	s := make([]string, len(questions))
	for i, q := range questions {
		s[i] = q.GetName() + " " + typeName(q.GetType())
	}
	return strings.Join(s, ", ")
}

func hostsText(hosts []mdns.Host) string {
	s := make([]string, len(hosts))
	for i, h := range hosts {
		s[i] = fmt.Sprintf("%s %v", h.Name, h.Addrs)
	}
	return strings.Join(s, ", ")
}

// What each fixture's packet says about services and hosts, given who sent it.
func TestGoldenServices(t *testing.T) {
	t.Parallel()
	sources := map[string]string{
		"reflected.hex": "192.0.2.1", "dual_stack.hex": "fe80::200:5eff:fe00:12", "utf8_name.hex": "192.0.2.41",
	}
	var b strings.Builder
	for _, name := range packets(t) {
		m, _ := mdns.Parse(packet(t, name))
		if m == nil {
			continue
		}
		base := filepath.Base(name)
		source := sources[base]
		if source == "" {
			source = "192.0.2.30"
		}
		fmt.Fprintf(&b, "== %s from %s\n", base, source)
		if hosts := mdns.Hosts(m); len(hosts) > 0 {
			fmt.Fprintf(&b, "hosts: %s\n", hostsText(hosts))
		}
		if relayed := mdns.Relayed(netip.MustParseAddr(source), nil, m); len(relayed) > 0 {
			fmt.Fprintf(&b, "relayed: %s\n", hostsText(relayed))
		}
		if ended := mdns.Withdrawn(m); len(ended) > 0 {
			fmt.Fprintf(&b, "withdrawn: %s\n", strings.Join(ended, ", "))
		}
		for _, i := range mdns.Assemble(mdns.Claims(m)) {
			fmt.Fprintf(&b, "instance: %s\n  label %q, service %s, transport %s, addresses %v\n",
				i.Key(), i.Label, i.Service, i.Transport, i.Addrs)
			if missing := i.Missing(); len(missing) > 0 {
				fmt.Fprintf(&b, "  missing: %s\n", questionsText(missing))
			}
			for line := range strings.SplitSeq(i.Banner(), "\n") {
				fmt.Fprintf(&b, "  | %s\n", line)
			}
		}
		b.WriteString("\n")
	}
	golden(t, "services.txt", b.String())
}

func TestAssemble(t *testing.T) {
	t.Parallel()
	text := func(records ...*envelopev1.MdnsRecord) string {
		var b strings.Builder
		for _, i := range mdns.Assemble(records) {
			port := "?"
			if i.SRV != nil {
				port = fmt.Sprint(i.SRV.GetPort())
			}
			fmt.Fprintf(&b, "%s|%s|%s|%v|txt %v\n", i.Label, i.Service, port, i.Addrs, i.TXT != nil)
		}
		return b.String()
	}
	for name, tc := range map[string]struct {
		records []*envelopev1.MdnsRecord
		want    string
	}{
		"in any order, and ignoring case": {
			[]*envelopev1.MdnsRecord{
				addr("PRINTER-1.local.", "192.0.2.30", 120), txt(frontDesk, 4500, "a=1"),
				srv(`FRONT\ DESK._IPP._TCP.local.`, printer1, 631, 120), ptr(ipp, frontDesk, 4500),
				addr(printer1, "2001:db8::30", 120), addr(printer1, "192.0.2.30", 120), addr(printer1, "192.0.2.3", 120),
			},
			"Front Desk|_ipp._tcp|631|[192.0.2.3 192.0.2.30 2001:db8::30]|txt true\n",
		},
		"only a name": {
			[]*envelopev1.MdnsRecord{ptr(ipp, frontDesk, 4500), addr(printer1, "192.0.2.30", 120)},
			"Front Desk|_ipp._tcp|?|[]|txt false\n",
		},
		"the later SRV record counts": {
			[]*envelopev1.MdnsRecord{
				srv(frontDesk, "old.local.", 1, 120), srv(frontDesk, printer1, 631, 120),
				addr("old.local.", "192.0.2.9", 120), addr(printer1, "192.0.2.30", 120),
			},
			"Front Desk|_ipp._tcp|631|[192.0.2.30]|txt false\n",
		},
		"two services on one host": {
			[]*envelopev1.MdnsRecord{
				srv(`Web._http._tcp.local.`, printer1, 80, 120), srv(frontDesk, printer1, 631, 120),
				addr(printer1, "192.0.2.30", 120),
			},
			"Front Desk|_ipp._tcp|631|[192.0.2.30]|txt false\nWeb|_http._tcp|80|[192.0.2.30]|txt false\n",
		},
		"names that aren't services": {
			[]*envelopev1.MdnsRecord{
				ptr("_services._dns-sd._udp.local.", ipp, 4500), // a type, not an instance
				ptr("30.2.0.192.in-addr.arpa.", printer1, 120),
				ptr("x.local.", `_color._sub._ipp._tcp.local.`, 120),
				ptr("x.local.", `a._ipp._tcp.`, 120), // no domain
				ptr("x.local.", `a._ipp._sctp.local.`, 120),
				ptr("x.local.", `a._._tcp.local.`, 120),
				ptr("x.local.", `._ipp._tcp.local.`, 120),
				ptr("x.local.", "", 120), ptr("x.local.", ".", 120), ptr("x.local.", `\`, 120),
				srv("x.local.", printer1, 80, 120), txt("x.local.", 120),
			},
			"",
		},
		"found through a subtype": {
			[]*envelopev1.MdnsRecord{ptr("_color._sub._ipp._tcp.local.", frontDesk, 4500)},
			"Front Desk|_ipp._tcp|?|[]|txt false\n",
		},
		"goodbyes": {
			[]*envelopev1.MdnsRecord{ptr(ipp, frontDesk, 0), srv(frontDesk, printer1, 631, 0), addr(printer1, "192.0.2.30", 0)},
			"",
		},
		"an escaped dot, a decimal escape and a line break in a label": {
			[]*envelopev1.MdnsRecord{ptr(ipp, `v2\.0\ B\195\188ro\010x\255._ipp._tcp.local.`, 120)},
			"v2.0 Büro x\uFFFD|_ipp._tcp|?|[]|txt false\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tc.want, text(tc.records...)); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestMissing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		records []*envelopev1.MdnsRecord
		want    string
	}{
		"everything": {
			[]*envelopev1.MdnsRecord{ptr(ipp, frontDesk, 4500)},
			frontDesk + " SRV, " + frontDesk + " TXT",
		},
		"the address": {
			[]*envelopev1.MdnsRecord{srv(frontDesk, printer1, 631, 120), txt(frontDesk, 4500)},
			printer1 + " A, " + printer1 + " AAAA",
		},
		"nothing": {
			[]*envelopev1.MdnsRecord{srv(frontDesk, printer1, 631, 120), txt(frontDesk, 4500), addr(printer1, "2001:db8::30", 120)},
			"",
		},
		"nothing, because the service isn't available": {
			[]*envelopev1.MdnsRecord{srv(frontDesk, ".", 0, 120), txt(frontDesk, 4500)},
			"",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := questionsText(mdns.Assemble(tc.records)[0].Missing()); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWithdrawn(t *testing.T) {
	t.Parallel()
	key := mdns.Key(frontDesk)
	query := says(ptr(ipp, frontDesk, 0))
	query.Response = false
	for name, tc := range map[string]struct {
		m    *envelopev1.MdnsMessage
		want []string
	}{
		"the PTR record":               {says(ptr("_IPP._tcp.local.", frontDesk, 0)), []string{key}},
		"the SRV record":               {says(srv(frontDesk, printer1, 631, 0)), []string{key}},
		"both, and another service":    {says(ptr(ipp, frontDesk, 0), srv(frontDesk, printer1, 631, 0), ptr(ipp, "A._ipp._tcp.local.", 0)), []string{"a._ipp._tcp.local.", key}},
		"a subtype":                    {says(ptr("_color._sub._ipp._tcp.local.", frontDesk, 0)), nil},
		"the attributes":               {says(txt(frontDesk, 0)), nil},
		"the host's address":           {says(addr(printer1, "192.0.2.30", 0)), nil},
		"an SRV record that isn't one": {says(srv(printer1, printer1, 631, 0)), nil},
		"moved to another port":        {says(srv(frontDesk, printer1, 631, 0), srv(frontDesk, printer1, 632, 120)), nil},
		"no goodbye":                   {says(ptr(ipp, frontDesk, 4500)), nil},
		"a query":                      {query, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tc.want, mdns.Withdrawn(tc.m)); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func banner(t *testing.T, records ...*envelopev1.MdnsRecord) string {
	t.Helper()
	all := mdns.Assemble(records)
	if len(all) != 1 {
		t.Fatalf("%d instances", len(all))
	}
	return all[0].Banner()
}

func TestBanner(t *testing.T) {
	t.Parallel()
	got := banner(t,
		ptr(ipp, frontDesk, 4500), srv(frontDesk, printer1, 631, 120), addr(printer1, "192.0.2.30", 120),
		txt(frontDesk, 4500, "ty=Example Printer", "note=", "Duplex", "DUPLEX=ignored", "id=\x00\x01",
			"adminurl=http://printer-1.local/", "msg=two\r\nlines", "bad=\xff"))
	want := `Front Desk
Service: _ipp._tcp
Host: printer-1.local
Port: 631
adminurl=http://printer-1.local/
bad=0xff
Duplex
id=0x0001
msg=two  lines
note=
ty=Example Printer`
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// What changes on its own doesn't change the banner: the order of the attributes, the
// addresses, the priorities and the TTLs.
func TestBannerIsStable(t *testing.T) {
	t.Parallel()
	one := banner(t, srv(frontDesk, printer1, 631, 120), txt(frontDesk, 4500, "a=1", "b=2"), addr(printer1, "192.0.2.30", 120))
	moved := srv(frontDesk, printer1, 631, 60)
	moved.GetSrv().Weight = 7
	two := banner(t, moved, txt(frontDesk, 60, "b=2", "a=1"), addr(printer1, "2001:db8::30", 120))
	if one != two {
		t.Errorf("%q became %q", one, two)
	}
}

func TestBannerIsBounded(t *testing.T) {
	t.Parallel()
	var attributes []string
	for i := range 100 {
		attributes = append(attributes, fmt.Sprintf("key%03d=%s", i, strings.Repeat("é", 100)))
	}
	for pad := range 4 { // so that the cut falls everywhere in a character
		got := banner(t, txt(frontDesk, 4500, append(slices.Clone(attributes), "a="+strings.Repeat("x", pad))...))
		if len(got) > mdns.MaxBanner || len(got) < mdns.MaxBanner-4 || !strings.HasSuffix(got, "é…") && !strings.HasSuffix(got, "=…") {
			t.Errorf("%d bytes, ending in %q", len(got), got[len(got)-10:])
		}
	}
}

func TestHostName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"printer-1.local.": "printer-1.local", "Zo\\195\\171.local.": "Zoë.local", ".": "", "": "", "nas": "nas",
	} {
		if got := mdns.HostName(name); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
}
