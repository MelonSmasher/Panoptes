package mdns_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const (
	typeA    = envelopev1.DnsRecordType_DNS_RECORD_TYPE_A
	typeAAAA = envelopev1.DnsRecordType_DNS_RECORD_TYPE_AAAA
	typePTR  = envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR
	typeSRV  = envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV
	typeTXT  = envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT
)

// packets returns the names of this lane's fixtures.
func packets(tb testing.TB) []string {
	tb.Helper()
	names, err := fs.Glob(fixtures.FS(), "parsers-mdns/*.hex")
	if err != nil || len(names) == 0 {
		tb.Fatalf("no fixtures: %v", err)
	}
	return names
}

// packet reads a fixture: hexadecimal, with comments that start with #.
func packet(tb testing.TB, name string) []byte {
	tb.Helper()
	raw, err := fixtures.Read(name)
	if err != nil {
		tb.Fatal(err)
	}
	var digits strings.Builder
	for line := range strings.Lines(string(raw)) {
		line, _, _ = strings.Cut(line, "#")
		for field := range strings.FieldsSeq(line) {
			digits.WriteString(field)
		}
	}
	b, err := hex.DecodeString(digits.String())
	if err != nil {
		tb.Fatalf("%s: %v", name, err)
	}
	return b
}

// golden compares got with a file in testdata, or rewrites the file.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s (-want +got):\n%s", path, diff)
	}
}

func typeName(t envelopev1.DnsRecordType) string {
	return strings.TrimPrefix(t.String(), "DNS_RECORD_TYPE_")
}

func recordText(r *envelopev1.MdnsRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s %s %d", strings.ToLower(strings.TrimPrefix(r.GetSection().String(), "MDNS_SECTION_")),
		r.GetName(), typeName(r.GetType()), r.GetTtlSeconds())
	if r.GetCacheFlush() {
		b.WriteString(" flush")
	}
	switch d := r.GetData().(type) {
	case *envelopev1.MdnsRecord_Ip:
		a, _ := netip.AddrFromSlice(d.Ip)
		fmt.Fprintf(&b, " = %v", a)
	case *envelopev1.MdnsRecord_Ptr:
		fmt.Fprintf(&b, " = %s", d.Ptr)
	case *envelopev1.MdnsRecord_Srv:
		fmt.Fprintf(&b, " = %d %d %d %s", d.Srv.GetPriority(), d.Srv.GetWeight(), d.Srv.GetPort(), d.Srv.GetTarget())
	case *envelopev1.MdnsRecord_Txt:
		b.WriteString(" =")
		for _, e := range d.Txt.GetEntries() {
			if e.Value == nil {
				fmt.Fprintf(&b, " %q", e.GetKey())
			} else {
				fmt.Fprintf(&b, " %q=%q", e.GetKey(), e.GetValue())
			}
		}
	default:
		b.WriteString(", no data")
	}
	return b.String()
}

func messageText(m *envelopev1.MdnsMessage) string {
	if m == nil {
		return "no message\n"
	}
	var b strings.Builder
	if m.GetResponse() {
		b.WriteString("response\n")
	} else {
		b.WriteString("query\n")
	}
	for _, q := range m.GetQuestions() {
		fmt.Fprintf(&b, "question: %s %s\n", q.GetName(), typeName(q.GetType()))
	}
	for _, r := range m.GetRecords() {
		b.WriteString(recordText(r) + "\n")
	}
	return b.String()
}

func TestGoldenPackets(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for _, name := range packets(t) {
		m, err := mdns.Parse(packet(t, name))
		fmt.Fprintf(&b, "== %s\n", filepath.Base(name))
		if err != nil {
			fmt.Fprintf(&b, "error: %v\n", err)
		}
		b.WriteString(messageText(m) + "\n")
	}
	golden(t, "packets.txt", b.String())
}

// wire builds packets by hand, so that tests can break them anywhere.
type wire struct{ bytes.Buffer }

func header(flags uint16, counts ...uint16) *wire {
	w := &wire{}
	w.u16(0, flags)
	w.u16(counts...)
	return w
}

func (w *wire) u16(values ...uint16) *wire {
	for _, v := range values {
		w.Write([]byte{byte(v >> 8), byte(v)})
	}
	return w
}

func (w *wire) name(labels ...string) *wire {
	for _, l := range labels {
		w.WriteByte(byte(len(l)))
		w.WriteString(l)
	}
	w.WriteByte(0)
	return w
}

func (w *wire) record(typ, class uint16, data []byte) *wire {
	w.u16(typ, class, 0, 120, uint16(len(data)))
	w.Write(data)
	return w
}

const response = 0x8400

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 63)
	for name, payload := range map[string][]byte{
		"nothing":            nil,
		"half a header":      make([]byte, 11),
		"another opcode":     header(5<<11, 0, 0, 0, 0).Bytes(),
		"an error response":  header(response|3, 0, 0, 0, 0).Bytes(),
		"a missing question": header(0, 1, 0, 0, 0).Bytes(),
		"a missing record":   header(response, 0, 0, 0, 1).Bytes(),
		"a question with no class": header(0, 1, 0, 0, 0).
			name("a", "local").u16(1).Bytes(),
		"a name over 255 bytes": header(0, 1, 0, 0, 0).
			name(long, long, long, long, "local").u16(1, 1).Bytes(),
		"a reserved label type": append(header(0, 1, 0, 0, 0).Bytes(), 0x80, 0, 0, 1, 0, 1),
		"data longer than the packet": append(header(response, 0, 1, 0, 0).name("a", "local").
			u16(1, 1, 0, 120, 5).Bytes(), 192, 0, 2, 1),
		"more than 9000 bytes": append(header(response, 0, 0, 0, 0).Bytes(), make([]byte, 9000)...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m, err := mdns.Parse(payload)
			if err == nil || m != nil {
				t.Fatalf("got %v and error %v", m, err)
			}
			if skipped := (*mdns.SkippedError)(nil); errors.As(err, &skipped) {
				t.Fatalf("only skipped records: %v", err)
			}
		})
	}
}

// A count of 65535 costs nothing when the records aren't there, and a pointer can't make a
// small packet into a huge message.
func TestParseBoundsItsOutput(t *testing.T) {
	t.Parallel()
	if m, err := mdns.Parse(header(response, 0xffff, 0xffff, 0xffff, 0xffff).Bytes()); err == nil {
		t.Errorf("an empty packet gave %v", m)
	}

	long := strings.Repeat("\x01", 63) // four characters each in presentation format
	w := header(0, 1001, 0, 0, 0).name(long, long, long, "local")
	w.u16(12, 1)
	for range 1000 {
		w.u16(0xc00c, 12, 1)
	}
	if w.Len() > mdns.MaxPayload {
		t.Fatalf("the packet has %d bytes", w.Len())
	}
	if m, err := mdns.Parse(w.Bytes()); err == nil {
		t.Errorf("got %d questions", len(m.GetQuestions()))
	}
}

// A malformed record doesn't cost the ones around it.
func TestParseSkipsBadRecords(t *testing.T) {
	t.Parallel()
	good := []byte{192, 0, 2, 1}
	for name, bad := range map[string]struct {
		typ  uint16
		data []byte
	}{
		"a short address":         {1, good[:3]},
		"an empty address":        {1, nil},
		"a long address":          {28, make([]byte, 17)},
		"a mapped address":        {28, netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()},
		"a name with more after":  {12, (&wire{}).name("a").u16(0).Bytes()},
		"a name that runs on":     {12, []byte{0xc0}},
		"no name":                 {12, nil},
		"a service with no name":  {33, make([]byte, 6)},
		"half a service":          {33, make([]byte, 3)},
		"a string that runs over": {16, []byte{4, 'a', '=', '1'}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := header(response, 0, 2, 0, 1)
			w.name("a", "local").record(1, 1, good)
			w.name("a", "local").record(bad.typ, 1, bad.data)
			w.name("b", "local").record(1, 0x8001, good)
			m, err := mdns.Parse(w.Bytes())
			var skipped *mdns.SkippedError
			if !errors.As(err, &skipped) || skipped.Records != 1 || skipped.First == nil {
				t.Fatalf("error %v", err)
			}
			want := "response\nanswer: a.local. A 120 = 192.0.2.1\nadditional: b.local. A 120 flush = 192.0.2.1\n"
			if diff := cmp.Diff(want, messageText(m)); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestClaims(t *testing.T) {
	t.Parallel()
	for fixture, want := range map[string]int{
		"response.hex": 5, "goodbye.hex": 1,
		"query.hex": 0, // what the sender already knows
		"probe.hex": 0, // what the sender would like to use
	} {
		m, err := mdns.Parse(packet(t, "parsers-mdns/"+fixture))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(mdns.Claims(m)); got != want {
			t.Errorf("%s: %d claims, want %d", fixture, got, want)
		}
	}
	odd := &envelopev1.MdnsMessage{Response: true, Records: []*envelopev1.MdnsRecord{
		{Section: envelopev1.MdnsSection_MDNS_SECTION_AUTHORITY}, {},
	}}
	if got := mdns.Claims(odd); got != nil {
		t.Errorf("claims in the authority section: %v", got)
	}
	if got := mdns.Claims(nil); got != nil {
		t.Errorf("claims in nothing: %v", got)
	}
}

// Every name that Parse returns can go back into a query as it is.
func TestNamesPackAgain(t *testing.T) {
	t.Parallel()
	raw := (&wire{}).name("Zoë's \"2.0\" \\ (x);\x00\xff", "_airplay", "_tcp", "local").Bytes()
	w := header(0, 1, 0, 0, 0)
	w.Write(raw)
	m, err := mdns.Parse(w.u16(12, 1).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := dns.PackDomainName(m.GetQuestions()[0].GetName(), buf, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], raw) {
		t.Errorf("got  %q\nwant %q", buf[:n], raw)
	}
}
