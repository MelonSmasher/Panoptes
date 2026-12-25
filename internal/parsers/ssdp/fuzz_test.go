package ssdp_test

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

func FuzzParse(f *testing.F) {
	for _, name := range packets(f) {
		f.Add(packet(f, name), "192.0.2.1")
	}
	f.Fuzz(func(t *testing.T, payload []byte, from string) {
		before := bytes.Clone(payload)
		e, err := ssdp.Parse(payload)
		if !bytes.Equal(before, payload) {
			t.Fatal("Parse changed its input")
		}
		if (e == nil) == (err == nil) {
			t.Fatalf("got %v and error %v", e, err)
		}
		if err != nil {
			return
		}
		raw, err := proto.Marshal(e)
		if err != nil {
			t.Fatalf("the message can't be sent: %v", err)
		}
		if len(raw) > 4*ssdp.MaxPayload {
			t.Fatalf("the message has %d bytes", len(raw))
		}
		notify := e.GetType() == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY
		if e.GetType() == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_UNSPECIFIED || notify != (e.NotifySubtype != nil) {
			t.Fatalf("a bad message: %v", e)
		}
		for _, s := range []*string{e.NotificationType, e.SearchTarget, e.Usn, e.Server, e.Location} {
			if s != nil && (strings.ContainsFunc(*s, unicode.IsControl) || strings.TrimSpace(*s) != *s) {
				t.Fatalf("unclean text %q", *s)
			}
		}
		checkService(t, e, from)
	})
}

// Ingest can meet messages that didn't come from Parse, so their text can be anything.
func FuzzAnyMessage(f *testing.F) {
	f.Add("uuid:1::urn:a:device:B:1", "upnp:rootdevice", "ssdp:all", "http://192.0.2.40/x", "A/1 \n", "192.0.2.1")
	f.Add("::", "urn:::\x00:", "", "http://[fe80::1%25a]:0/%zz", "\xff", "fe80::2%a")
	f.Fuzz(func(t *testing.T, usn, nt, st, location, server, from string) {
		checkService(t, &envelopev1.SsdpEvent{
			Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE,
			Usn:  &usn, NotificationType: &nt, SearchTarget: &st, Location: &location, Server: &server,
		}, from)
		if ssdp.Key(ssdp.Key(usn)) != ssdp.Key(usn) {
			t.Fatalf("the key of %q isn't its own key", usn)
		}
	})
}

func checkService(t *testing.T, e *envelopev1.SsdpEvent, from string) {
	t.Helper()
	banner := ssdp.Banner(e)
	if len(banner) > ssdp.MaxBanner || !utf8.ValidString(banner) || strings.ContainsFunc(strings.ReplaceAll(banner, "\n", ""), unicode.IsControl) {
		t.Fatalf("a bad banner: %q", banner)
	}
	if strings.Count(banner, "\n") > 4 {
		t.Fatalf("a banner with extra lines: %q", banner)
	}
	a, ok := ssdp.Addr(e)
	if ok != a.IsValid() || ok && (a.Zone() != "" || a.Is4In6()) {
		t.Fatalf("the address %v, %v", a, ok)
	}
	source, _ := netip.ParseAddr(from)
	if r, ok := ssdp.Relayed(source, nil, e); ok && (r != a || r == source.Unmap().WithZone("")) {
		t.Fatalf("%v relays %v", source, r)
	}
}
