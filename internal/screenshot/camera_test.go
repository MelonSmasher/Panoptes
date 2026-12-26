package screenshot

import (
	"context"
	"errors"
	"fmt"
	"image"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

func web(port uint32, title string, hash int32) *enrichv1.Service {
	s := &enrichv1.Service{Port: port, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", Http: &enrichv1.Http{Status: 200, Html: "<p>", HtmlHash: &hash}}
	if title != "" {
		s.Http.Title = &title
	}
	return s
}

func TestWhatIsWorthAPicture(t *testing.T) {
	t.Parallel()
	redirect, broken, empty := web(80, "", 1), web(81, "Error", 2), web(82, "", 3)
	redirect.Http.Status, broken.Http.Status, empty.Http.Html = 301, 500, " "
	got := worthwhile([]*enrichv1.Service{
		{Port: 22, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssh"}, web(9000, "Console", 9), web(3000, "", 5), redirect, broken, empty, web(8443, "NAS", 7), web(8080, "NAS", 7),
	})
	var ports []uint32
	for _, s := range got {
		ports = append(ports, s.GetPort())
	}
	if want := []uint32{8080, 9000, 3000}; !slices.Equal(ports, want) {
		t.Errorf("it takes pictures of %v, want %v", ports, want)
	}
}

func TestCamera(t *testing.T) {
	t.Parallel()
	good := encoded(t, image.NewGray(image.Rect(0, 0, link.Width, link.Height)))
	var asked, stored []string
	var where Reach
	s := &Studio{
		log: slog.New(slog.DiscardHandler),
		shoot: func(_ context.Context, _ Dialer, r Reach, url string, _ time.Duration) ([]byte, error) {
			asked, where = append(asked, url), r
			switch {
			case strings.Contains(url, ":81/"):
				return nil, &link.NoPictureError{Problem: "no answer"}
			case strings.Contains(url, ":82/"):
				return []byte("<html>"), nil
			}
			return good, nil
		},
		read: func(context.Context, *image.Gray) (string, error) { return "Sign in\n|\n", nil },
	}
	nowhere := dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("nowhere") })
	upload := func(_ context.Context, secret string, file []byte) error {
		if secret == "bad" {
			return errors.New("refused")
		}
		if string(file[:2]) != "\xff\xd8" {
			t.Errorf("it uploads %q", file[:4])
		}
		stored = append(stored, secret)
		return nil
	}
	job := func(secrets ...string) *enrichv1.Job {
		j := &enrichv1.Job{JobId: "j"}
		for _, secret := range secrets {
			j.Uploads = append(j.Uploads, &enrichv1.Upload{UploadId: "id-" + secret, Secret: secret, MaxBytes: 1 << 20})
		}
		return j
	}
	secure := web(8443, "", 4)
	secure.Ssl, secure.Http.Redirects = &enrichv1.Ssl{}, []string{"https://NAS.example.com./x", "/login", "https://192.0.2.99/"}
	services := []*enrichv1.Service{web(81, "", 1), web(82, "", 2), web(83, "", 3), secure, web(8444, "", 5)}
	ip := netip.MustParseAddr("2001:db8::7")
	s.For(job("a", "b"), nowhere, upload).Take(t.Context(), ip, services)
	if want := []string{"http://[2001:db8::7]:81/", "http://[2001:db8::7]:82/", "http://[2001:db8::7]:83/", "https://[2001:db8::7]:8443/"}; !slices.Equal(asked, want) {
		t.Errorf("it opens %q, want %q", asked, want)
	}
	// Those that failed left their uploads to the others.
	if slices.Sort(stored); !slices.Equal(stored, []string{"a", "b"}) {
		t.Errorf("it stores %q", stored)
	}
	for i, has := range []bool{false, false, true, true, false} {
		if shot := services[i].GetScreenshot(); (shot != nil) != has || has && (shot.GetOcrText() != "Sign in" || !strings.HasPrefix(shot.GetUploadId(), "id-") || shot.GetTakenAt() == nil) {
			t.Errorf("port %d has the screenshot %v", services[i].GetPort(), shot)
		}
	}
	if a, b := services[2].GetScreenshot().GetHash(), services[3].GetScreenshot().GetHash(); a == 0 || a != b {
		t.Errorf("the same picture has the hashes %d and %d", a, b)
	}
	if where.IP != ip || !slices.Equal(where.Ports, []uint16{81, 82, 83, 8443, 8444}) || !slices.Equal(where.TLS, []uint16{8443}) || !slices.Equal(where.Names, []string{"nas.example.com"}) {
		t.Errorf("a page reaches %+v", where)
	}

	page := web(83, "", 3)
	s.For(job("bad"), nowhere, upload).Take(t.Context(), ip, []*enrichv1.Service{page})
	if page.GetScreenshot() != nil {
		t.Error("a picture that wasn't stored is in the result")
	}
	asked = nil
	s.For(job(), nowhere, upload).Take(t.Context(), ip, []*enrichv1.Service{proto.CloneOf(page)})
	stopped, stop := context.WithCancel(t.Context())
	stop()
	s.For(job("a"), nowhere, upload).Take(stopped, ip, []*enrichv1.Service{proto.CloneOf(page)})
	if len(asked) != 0 {
		t.Errorf("without an upload, or time, it opens %q", asked)
	}
}

// A device can have hundreds of pages that never load. The browser isn't only there for that one.
func TestCameraGivesUp(t *testing.T) {
	t.Parallel()
	good := encoded(t, image.NewGray(image.Rect(0, 0, link.Width, link.Height)))
	var asked int
	works := func(string) bool { return false }
	s := &Studio{log: slog.New(slog.DiscardHandler), shoot: func(_ context.Context, _ Dialer, _ Reach, url string, _ time.Duration) ([]byte, error) {
		asked++
		if works(url) {
			return good, nil
		}
		return nil, &link.NoPictureError{Problem: "no answer"}
	}}
	nowhere := dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("nowhere") })
	job := &enrichv1.Job{JobId: "j"}
	for _, id := range []string{"a", "b", "c"} {
		job.Uploads = append(job.Uploads, &enrichv1.Upload{UploadId: id, Secret: id, MaxBytes: 1 << 20})
	}
	many := func() (services []*enrichv1.Service) {
		for i := range 256 {
			services = append(services, web(uint32(8000+i), "", int32(i+1))) //nolint:gosec // small
		}
		return services
	}
	pictures := func(services []*enrichv1.Service) (ids []string) {
		for _, s := range services {
			if p := s.GetScreenshot(); p != nil {
				ids = append(ids, p.GetUploadId())
			}
		}
		return ids
	}
	ip := netip.MustParseAddr("192.0.2.7")
	stored := func(context.Context, string, []byte) error { return nil }

	c := s.For(job, nowhere, stored)
	c.Take(t.Context(), ip, many())
	c.Take(t.Context(), ip.Next(), many()) // another address of the same job
	if asked != 6 {
		t.Errorf("for 3 pictures, it opens %d pages that don't load, want 6", asked)
	}

	// The first few don't work, and those after them do.
	asked, works = 0, func(url string) bool { return !strings.Contains(url, ":8000/") && !strings.Contains(url, ":8001/") }
	services := many()
	s.For(job, nowhere, stored).Take(t.Context(), ip, services)
	if got := pictures(services); len(got) != 3 || asked != 5 {
		t.Errorf("it has the pictures %q after %d pages", got, asked)
	}

	// Another run of the same job has used one of the uploads. It's no good for anything else either.
	asked, works = 0, func(string) bool { return true }
	services = many()
	var tried []string
	s.For(job, nowhere, func(_ context.Context, secret string, _ []byte) error {
		tried = append(tried, secret)
		if secret == "a" {
			return fmt.Errorf("%w: 403", client.ErrUploadRefused)
		}
		return nil
	}).Take(t.Context(), ip, services)
	if got := pictures(services); !slices.Equal(got, []string{"b", "c"}) || !slices.Equal(tried, []string{"a", "b", "c"}) {
		t.Errorf("it has the pictures %q, and tried %q", got, tried)
	}
}

// A page that only a name gets is opened by that name, and the browser gets no further with it than with the address.
func TestCameraByName(t *testing.T) {
	t.Parallel()
	good := encoded(t, image.NewGray(image.Rect(0, 0, link.Width, link.Height)))
	var asked []string
	var where Reach
	s := &Studio{log: slog.New(slog.DiscardHandler), shoot: func(_ context.Context, _ Dialer, r Reach, url string, _ time.Duration) ([]byte, error) {
		asked, where = append(asked, url), r
		if strings.Contains(url, ":81/") {
			return nil, &link.NoPictureError{Problem: "no answer"}
		}
		return good, nil
	}}
	nowhere := dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("nowhere") })
	job := &enrichv1.Job{JobId: "j"}
	for _, id := range []string{"a", "b", "c", "d"} {
		job.Uploads = append(job.Uploads, &enrichv1.Upload{UploadId: id, Secret: id, MaxBytes: 1 << 20})
	}
	ip := netip.MustParseAddr("192.0.2.7")
	c := s.For(job, nowhere, func(context.Context, string, []byte) error { return nil })
	services := []*enrichv1.Service{web(80, "", 1), web(81, "", 2), {Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssl", Ssl: &enrichv1.Ssl{}}}
	c.Take(t.Context(), ip, services)
	named := web(443, "GitLab", 3)
	named.Ssl, named.AskedAs = &enrichv1.Ssl{}, "gitlab.example.com"
	services[2] = named
	c.Take(t.Context(), ip, services)
	if want := []string{"http://192.0.2.7:80/", "http://192.0.2.7:81/", "https://gitlab.example.com:443/"}; !slices.Equal(asked, want) {
		t.Errorf("it opens %q, want %q", asked, want)
	}
	if named.GetScreenshot() == nil || services[0].GetScreenshot() == nil || services[1].GetScreenshot() != nil {
		t.Errorf("there's %v", services)
	}
	if to, ok := where.address("gitlab.example.com", 443); !ok || to != netip.MustParseAddrPort("192.0.2.7:443") {
		t.Errorf("the name leads to %v, %t", to, ok)
	}
	for _, host := range []string{"wiki.example.com", "example.com", "192.0.2.8"} {
		if to, ok := where.address(host, 443); ok {
			t.Errorf("%s leads to %v", host, to)
		}
	}
}
