package notifier

import (
	"net/netip"
	"testing"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// An event about a service that nobody took care of would come without saying where it is.
func TestEveryServiceEventIsDescribed(t *testing.T) {
	t.Parallel()
	about := 0
	fields := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		ev := &eventsv1.Event{}
		m := ev.ProtoReflect()
		m.Set(f, m.NewField(f))
		if triggerOf(ev) == "" || f.Message().Fields().ByName("transport") == nil {
			if serviceOf(ev) != nil {
				t.Errorf("%s isn't about a service, or nobody can subscribe to it", f.Name())
			}
			continue
		}
		about++
		if serviceOf(ev) == nil {
			t.Errorf("%s is about a service, but serviceOf doesn't know", f.Name())
		}
	}
	if about < 7 {
		t.Errorf("there are only %d events about services", about)
	}
}

func TestVersionPart(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{
		"1.24.0": "1.24.0", "9.6p1": "9.6p1", "2027": "2027", "10.0.17763": "10.0.17763",
		"192.0.2.7": "192[.]0[.]2[.]7", "1.24.example": "1[.]24[.]example", "1.0\n": `1[.]0\n`, "1.0 @room": "1[.]0 [@]room", "6.4p": "6[.]4p",
	} {
		if got := alert.Say(versionPart(version)).Plain(); got != want {
			t.Errorf("version %q is shown as %q, want %q", version, got, want)
		}
	}
}

func TestEndpoint(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		ip        string
		port      uint32
		transport eventsv1.Transport
		want      string
	}{
		{"192.0.2.7", 80, eventsv1.Transport_TRANSPORT_TCP, "192.0.2.7:80/tcp"},
		{"::ffff:192.0.2.7", 53, eventsv1.Transport_TRANSPORT_UDP, "192.0.2.7:53/udp"},
		{"2001:db8::7", 65535, eventsv1.Transport_TRANSPORT_TCP, "[2001:db8::7]:65535/tcp"},
	} {
		if got := endpoint(netip.MustParseAddr(tt.ip).AsSlice(), tt.port, tt.transport); got != tt.want {
			t.Errorf("%s, %d is written %s, want %s", tt.ip, tt.port, got, tt.want)
		}
	}
}
