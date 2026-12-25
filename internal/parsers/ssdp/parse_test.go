package ssdp_test

import (
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func packets(tb testing.TB) []string {
	tb.Helper()
	names, err := fs.Glob(fixtures.FS(), "parsers-ssdp/*.txt")
	if err != nil || len(names) == 0 {
		tb.Fatalf("no fixtures: %v", err)
	}
	return names
}

func packet(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := fixtures.Read(name)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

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

func eventText(e *envelopev1.SsdpEvent) string {
	var b strings.Builder
	b.WriteString(strings.TrimPrefix(e.GetType().String(), "SSDP_MESSAGE_TYPE_"))
	if e.NotifySubtype != nil {
		b.WriteString(" " + strings.TrimPrefix(e.GetNotifySubtype().String(), "SSDP_NOTIFY_SUBTYPE_"))
	}
	b.WriteString("\n")
	for _, f := range []struct {
		name  string
		value *string
	}{
		{"NT", e.NotificationType}, {"ST", e.SearchTarget}, {"USN", e.Usn}, {"SERVER", e.Server}, {"LOCATION", e.Location},
	} {
		if f.value != nil {
			fmt.Fprintf(&b, "%s %q\n", f.name, *f.value)
		}
	}
	if e.MaxAgeSeconds != nil {
		fmt.Fprintf(&b, "max-age %d\n", e.GetMaxAgeSeconds())
	}
	return b.String()
}

// What each fixture says, if it came from 192.0.2.40.
func TestGoldenPackets(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for _, name := range packets(t) {
		fmt.Fprintf(&b, "== %s\n", filepath.Base(name))
		e, err := ssdp.Parse(packet(t, name))
		if err != nil {
			fmt.Fprintf(&b, "error: %v\n\n", err)
			continue
		}
		b.WriteString(eventText(e))
		if a, ok := ssdp.Addr(e); ok {
			fmt.Fprintf(&b, "address: %v\n", a)
		}
		if a, ok := ssdp.Relayed(netip.MustParseAddr("192.0.2.40"), nil, e); ok {
			fmt.Fprintf(&b, "relayed: %v\n", a)
		}
		for line := range strings.SplitSeq(ssdp.Banner(e), "\n") {
			fmt.Fprintf(&b, "  | %s\n", line)
		}
		b.WriteString("\n")
	}
	golden(t, "packets.txt", b.String())
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	for name, payload := range map[string]string{
		"nothing":                "",
		"an empty line":          "\r\n\r\n",
		"another method":         "GET / HTTP/1.1\r\n\r\n",
		"a NOTIFY for an event":  "NOTIFY /event HTTP/1.1\r\nNTS: ssdp:alive\r\n\r\n",
		"an unknown NTS":         "NOTIFY * HTTP/1.1\r\nNTS: upnp:propchange\r\n\r\n",
		"an NTS after the end":   "NOTIFY * HTTP/1.1\r\n\r\nNTS: ssdp:alive\r\n",
		"an error":               "HTTP/1.1 500 Internal Server Error\r\n\r\n",
		"a response cut short":   "HTTP/1.1",
		"more than one packet":   "M-SEARCH * HTTP/1.1\r\nX: " + strings.Repeat("x", 9000),
		"something else on 1900": "\x00\x01\x02\x03",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if e, err := ssdp.Parse([]byte(payload)); err == nil || e != nil {
				t.Errorf("got %v and error %v", e, err)
			}
		})
	}
}

func TestMaxAge(t *testing.T) {
	t.Parallel()
	for header, want := range map[string]*uint32{
		"max-age=1800":                    proto.Uint32(1800),
		"max-age = 1800":                  proto.Uint32(1800),
		`public, MAX-AGE="60"`:            proto.Uint32(60),
		"max-age=0":                       proto.Uint32(0),
		"max-age=99999999999999999999":    proto.Uint32(1<<32 - 1),
		"max-age=4294967296":              proto.Uint32(1<<32 - 1),
		"max-age=-1":                      nil,
		"max-age":                         nil,
		"max-age=soon":                    nil,
		"s-max-age=5":                     nil,
		"no-cache":                        nil,
		"":                                nil,
		"max-age=x, max-age=7, max-age=8": proto.Uint32(7),
	} {
		e, err := ssdp.Parse([]byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: " + header + "\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, e.MaxAgeSeconds); diff != "" {
			t.Errorf("%q (-want +got):\n%s", header, diff)
		}
	}
}

// An empty header is something the device said, and a missing one isn't.
func TestEmptyHeader(t *testing.T) {
	t.Parallel()
	e, err := ssdp.Parse([]byte("HTTP/1.1 200 OK\r\nSERVER:\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Server == nil || *e.Server != "" || e.Usn != nil || e.MaxAgeSeconds != nil {
		t.Errorf("got %v", e)
	}
}

func alive(usn, location string, age uint32) *envelopev1.SsdpEvent {
	e := &envelopev1.SsdpEvent{
		Type:          envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY,
		NotifySubtype: envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE.Enum(),
		Usn:           proto.String(usn), Location: proto.String(location), MaxAgeSeconds: proto.Uint32(age),
	}
	if _, typ, ok := strings.Cut(usn, "::"); ok {
		e.NotificationType = proto.String(typ)
	}
	return e
}

func byebye(usn string) *envelopev1.SsdpEvent {
	return &envelopev1.SsdpEvent{
		Type:          envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY,
		NotifySubtype: envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE.Enum(),
		Usn:           proto.String(usn),
	}
}

func TestAddr(t *testing.T) {
	t.Parallel()
	for location, want := range map[string]string{
		"http://192.0.2.40:49152/description.xml": "192.0.2.40",
		"HTTP://192.0.2.40/":                      "192.0.2.40",
		"http://[2001:db8::40]:80/":               "2001:db8::40",
		"http://[fe80::40%25eth0]/":               "fe80::40",
		"http://[::ffff:192.0.2.40]/":             "192.0.2.40",
		"http://user:pass@192.0.2.40/":            "192.0.2.40",
		"http://player.example/":                  "",
		"http://0.0.0.0:80/":                      "",
		"http://127.0.0.1:80/":                    "",
		"http://239.255.255.250/":                 "",
		"http://255.255.255.255/":                 "",
		"http://192.0.2.040/":                     "",
		"192.0.2.40":                              "",
		"http://192.0.2.40:port/":                 "",
		"http://[::1":                             "",
		"\x00":                                    "",
		"":                                        "",
	} {
		a, ok := ssdp.Addr(alive("uuid:1", location, 1))
		if got := a.String(); ok != (want != "") || ok && got != want {
			t.Errorf("%q: got %v, %v, want %q", location, a, ok, want)
		}
	}
}

func TestRelayed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		source, location, own string
		want                  bool
	}{
		"its own address":                {source: "192.0.2.40", location: "http://192.0.2.40/"},
		"another network's":              {source: "192.0.2.1", location: "http://198.51.100.7/", want: true},
		"another one that's known":       {source: "192.0.2.40", location: "http://198.51.100.40/", own: "198.51.100.40"},
		"another link-local one":         {source: "fe80::1", location: "http://[fe80::7]/", want: true},
		"link-local, with a zone":        {source: "fe80::7%eth0", location: "http://[fe80::7]/"},
		"IPv6 about IPv4":                {source: "fe80::1", location: "http://192.0.2.40/"},
		"global, which may be temporary": {source: "2001:db8::1", location: "http://[2001:db8::2]/"},
		"a mapped source":                {source: "::ffff:192.0.2.40", location: "http://192.0.2.40/"},
		"a host with no address yet":     {source: "0.0.0.0", location: "http://192.0.2.40/"},
		"a name":                         {source: "192.0.2.1", location: "http://player.example/"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var own func(netip.Addr) bool
			if tc.own != "" {
				own = func(a netip.Addr) bool { return a.String() == tc.own }
			}
			a, ok := ssdp.Relayed(netip.MustParseAddr(tc.source), own, alive("uuid:1", tc.location, 1))
			if ok != tc.want || ok && !strings.Contains(tc.location, a.String()) {
				t.Errorf("got %v, %v", a, ok)
			}
		})
	}
	// What isn't an announcement claims nothing.
	bye := byebye("uuid:1")
	bye.Location = proto.String("http://198.51.100.7/")
	if a, ok := ssdp.Relayed(netip.MustParseAddr("192.0.2.1"), nil, bye); ok {
		t.Errorf("a byebye relays %v", a)
	}
}

// The same service gives the same banner in an announcement and in a response, on any port,
// and over IPv4 and IPv6.
func TestBannerIsStable(t *testing.T) {
	t.Parallel()
	const usn = "uuid:00000000-0000-4000-8000-000000000001::urn:schemas-upnp-org:device:MediaRenderer:1"
	one := alive(usn, "http://192.0.2.40:49152/description.xml", 1800)
	two := &envelopev1.SsdpEvent{
		Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE,
		Usn:  proto.String(usn), SearchTarget: proto.String("ssdp:all"), Location: proto.String("http://[fe80::40]:49153/description.xml"),
	}
	want := "MediaRenderer\nType: urn:schemas-upnp-org:device:MediaRenderer:1\nUSN: " + usn + "\nDescription: /description.xml"
	for _, e := range []*envelopev1.SsdpEvent{one, two} {
		if diff := cmp.Diff(want, ssdp.Banner(e)); diff != "" {
			t.Errorf("(-want +got):\n%s", diff)
		}
	}
}

func TestBannerIsBounded(t *testing.T) {
	t.Parallel()
	for pad := range 4 { // so that the cut falls everywhere in a character
		e := alive("uuid:1", "http://192.0.2.40/", 1)
		e.Server = proto.String(strings.Repeat("x", pad) + strings.Repeat("é", ssdp.MaxBanner))
		if got := ssdp.Banner(e); len(got) > ssdp.MaxBanner || len(got) < ssdp.MaxBanner-4 || !strings.HasSuffix(got, "é…") {
			t.Errorf("%d bytes, ending in %q", len(got), got[len(got)-10:])
		}
	}
	if got := ssdp.Banner(&envelopev1.SsdpEvent{}); got != "" {
		t.Errorf("nothing gives %q", got)
	}
}

func TestType(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		usn, nt, st *string
		want        string
	}{
		{proto.String("uuid:1::upnp:rootdevice"), proto.String("upnp:rootdevice"), nil, "upnp:rootdevice"},
		{proto.String("uuid:1::upnp:rootdevice"), nil, proto.String("ssdp:all"), "upnp:rootdevice"},
		{proto.String("uuid:1"), nil, proto.String("ssdp:all"), "uuid:1"},
		{proto.String("uuid:1"), proto.String("urn:a:device:B:1"), nil, "urn:a:device:B:1"},
		{proto.String("uuid:1::"), nil, nil, "uuid:1::"},
		{nil, nil, proto.String("urn:a:device:B:1"), "urn:a:device:B:1"},
		{nil, nil, nil, ""},
	} {
		if got := ssdp.Type(&envelopev1.SsdpEvent{Usn: tc.usn, NotificationType: tc.nt, SearchTarget: tc.st}); got != tc.want {
			t.Errorf("%v %v %v: got %q, want %q", tc.usn, tc.nt, tc.st, got, tc.want)
		}
	}
}
