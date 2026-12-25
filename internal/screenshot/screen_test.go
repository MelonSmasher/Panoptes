package screenshot

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// vncServer shows a white screen of this size to anyone, or does what how says.
func vncServer(conn net.Conn, how string, w, h int) {
	defer func() { _ = conn.Close() }()
	read := func(n int) { _, _ = io.CopyN(io.Discard, conn, int64(n)) }
	say := func(b ...byte) { _, _ = conn.Write(b) }
	say([]byte("RFB 003.008\n")...)
	read(12)
	if how == "password" {
		say(1, 2)
		read(1)
		return
	}
	say(1, 1)
	read(1)
	say(0, 0, 0, 0)
	read(1)
	if how == "busy" {
		return
	}
	if how == "stuck" {
		read(1)
		return
	}
	b := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, uint16(w)), uint16(h)) //nolint:gosec // sizes
	say(append(b, make([]byte, 20)...)...)
	read(28)
	ask := make([]byte, 10)
	_, _ = io.ReadFull(conn, ask)
	say(append(append([]byte{0, 0, 0, 1, 0, 0, 0, 0}, ask[6:]...), 0, 0, 0, 0)...)
	say(bytes.Repeat([]byte{0xff}, 2*int(binary.BigEndian.Uint16(ask[6:]))*int(binary.BigEndian.Uint16(ask[8:])))...)
	read(1)
}

func TestLookAtScreens(t *testing.T) {
	t.Parallel()
	const seen, password, away, failed = enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD, enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY, enrichv1.ScreenOutcome_SCREEN_OUTCOME_FAILED
	ip := netip.MustParseAddr("192.0.2.7")
	for name, c := range map[string]struct {
		how     string
		w, h    int
		secret  string
		outcome enrichv1.ScreenOutcome
		viewed  bool
		size    image.Point // of the picture
	}{
		"a small screen":            {w: 640, h: 480, outcome: seen, viewed: true, size: image.Pt(640, 480)},
		"a big one":                 {w: 1920, h: 1080, outcome: seen, viewed: true, size: image.Pt(1280, 720)},
		"two next to each other":    {w: 3840, h: 1080, outcome: seen, viewed: true, size: image.Pt(1280, 540)},
		"a password":                {how: "password", outcome: password},
		"somebody is there already": {how: "busy", outcome: away, viewed: true},
		"nobody answers":            {how: "gone", outcome: failed},
		"it can't be stored":        {w: 640, h: 480, secret: "bad", outcome: failed, viewed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var stored []byte
			dials := 0
			d := dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) {
				dials++
				if c.how == "gone" {
					return nil, errors.New("nobody")
				}
				a, b := net.Pipe()
				go vncServer(b, c.how, c.w, c.h)
				return a, nil
			})
			s := &Studio{log: slog.New(slog.DiscardHandler), read: func(context.Context, *image.Gray) (string, error) { return "Desktop\n", nil }}
			camera := s.For(&enrichv1.Job{JobId: "j", Screens: []*enrichv1.Screen{{Port: 5900, Upload: &enrichv1.Upload{UploadId: "u1", Secret: c.secret, MaxBytes: 1 << 20}}}}, d,
				func(_ context.Context, secret string, file []byte) error {
					if secret == "bad" {
						return errors.New("refused")
					}
					stored = file
					return nil
				})
			service := func(port uint32, protocol string) *enrichv1.Service {
				return &enrichv1.Service{Port: port, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: protocol}
			}
			// The second isn't allowed, and the third isn't VNC.
			partial := service(5900, "vnc")
			partial.Unfinished = true
			if looks := camera.Look(t.Context(), ip, []*enrichv1.Service{partial}); len(looks) != 0 || dials != 0 {
				t.Fatal("unfinished service used its permission")
			}
			allowed := service(5900, "vnc")
			looks := camera.Look(t.Context(), ip, []*enrichv1.Service{allowed, service(5901, "vnc"), service(5900, "ssh")})
			if len(looks) != 1 || looks[0].GetPort() != 5900 || looks[0].GetOutcome() != c.outcome || looks[0].GetViewed() != c.viewed || looks[0].GetLookedAt() == nil {
				t.Fatalf("got %v", looks)
			}
			if again := camera.Look(t.Context(), ip, []*enrichv1.Service{service(5900, "vnc")}); len(again) != 0 || dials != 1 {
				t.Errorf("at another address, it looks again: %v, with %d connections", again, dials)
			}
			shot := allowed.GetScreenshot()
			if (shot != nil) != (c.outcome == seen) {
				t.Fatalf("the screenshot is %v", shot)
			}
			if shot == nil {
				return
			}
			p, err := jpeg.DecodeConfig(bytes.NewReader(stored))
			if err != nil || p.Width != c.size.X || p.Height != c.size.Y {
				t.Errorf("a picture of %d x %d, %v; want %v", p.Width, p.Height, err, c.size)
			}
			if shot.GetUploadId() != "u1" || shot.GetOcrText() != "Desktop" || int(looks[0].GetWidth()) != c.w || int(looks[0].GetHeight()) != c.h {
				t.Errorf("got %v, and %v", shot, looks[0])
			}
		})
	}
}

// Without a permission, nobody looks at a screen, however many places there are for web pages.
func TestNobodyAllowedAScreen(t *testing.T) {
	t.Parallel()
	d := dialFunc(func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
		t.Errorf("it connects to %v", to)
		return nil, errors.New("no")
	})
	s := &Studio{log: slog.New(slog.DiscardHandler)}
	camera := s.For(&enrichv1.Job{JobId: "j", Uploads: []*enrichv1.Upload{{UploadId: "u", MaxBytes: 1 << 20}}}, d, nil)
	services := []*enrichv1.Service{{Port: 5900, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "vnc", Data: strings.Repeat("x", 3)}}
	camera.Take(t.Context(), netip.MustParseAddr("192.0.2.7"), services)
	if looks := camera.Look(t.Context(), netip.MustParseAddr("192.0.2.7"), services); len(looks) != 0 || services[0].GetScreenshot() != nil {
		t.Errorf("got %v and %v", looks, services[0].GetScreenshot())
	}
}
