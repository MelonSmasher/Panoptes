package probe

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// onlyAs ends the handshake with whoever doesn't name the site. The tests' server has a certificate for everybody otherwise.
func onlyAs(site string, cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName != site {
			return nil, errors.New("no certificate available for " + hello.ServerName)
		}
		return nil, nil //nolint:nilnil // that's how it goes on with this one
	}}
}

// Caddy is a Go program too, and ends the handshake just like this one if nobody names a site that it has.
func TestAServerThatWantsAName(t *testing.T) {
	t.Parallel()
	const site = "gitlab.example.com"
	cert := selfMade(t, nil)
	for _, h2 := range []bool{false, true} {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "" || r.TLS.ServerName != site {
				t.Errorf("somebody asked for %q, and named %q", r.Host, r.TLS.ServerName)
			}
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			_, _ = fmt.Fprint(w, "<title>"+r.URL.Path+"</title>")
		})
		server := httptest.NewUnstartedServer(mux)
		server.EnableHTTP2 = h2
		server.TLS = onlyAs(site, cert)
		server.StartTLS()
		defer server.Close()
		to := portOf(t, server)

		if s := look(t, nil, to); !contract.WantsName(s) || s.GetAskedAs() != "" {
			t.Errorf("by its address, there's %v", s)
		}
		// Nothing here can look up a name.
		l := &loopback{t: t}
		s, err := New(l).Named(t.Context(), to, "other.example.com", true)
		if err != nil || s.GetSsl().GetCert() != nil || !contract.WantsName(s) || l.dials.Load() != 1 {
			t.Errorf("by another name: %v, %v, after %d connections", s, err, l.dials.Load())
		}
		l = &loopback{t: t}
		s, err = New(l).Named(t.Context(), to, site, true)
		if err != nil || s.GetProtocol() != "http" || s.GetHttp().GetTitle() != "/login" || s.GetSsl().GetCert().GetSubjectCn() != "nas.example" ||
			!slices.Equal(s.GetSsl().GetVersions(), []string{"tlsv1.2", "tlsv1.3"}) || s.GetUnfinished() || contract.WantsName(s) {
			t.Errorf("by its name: %v, %v", s, err)
		}
		// The page, where it leads, the icon, and three versions. HTTP/2 takes one more.
		if n := l.dials.Load(); n > 7 {
			t.Errorf("it took %d connections", n)
		}
	}
}

// A wrong name costs a connection or two, also where the server has a certificate for everybody.
func TestAWrongNameIsCheap(t *testing.T) {
	t.Parallel()
	for _, h2 := range []bool{false, true} {
		cert := selfMade(t, nil)
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.EnableHTTP2, server.TLS = h2, &tls.Config{Certificates: []tls.Certificate{cert}}
		server.StartTLS()
		defer server.Close()
		l := &loopback{t: t}
		if s, err := New(l).Named(t.Context(), portOf(t, server), "other.example.com", true); err != nil || !contract.WantsName(s) || l.dials.Load() > 2 {
			t.Errorf("got %v, %v, after %d connections", s, err, l.dials.Load())
		}
	}
}

func TestAPageForAName(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, _, _ := strings.Cut(r.Host, ":"); name != "wiki.example.com" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, "<title>Wiki</title>")
	}))
	defer server.Close()
	to := portOf(t, server)
	if s := look(t, nil, to); !contract.WantsName(s) {
		t.Errorf("by its address, there's %v", s)
	}
	for name, want := range map[string]bool{"wiki.example.com": false, "other.example.com": true} {
		if s, err := New(&loopback{t: t}).Named(t.Context(), to, name, false); err != nil || contract.WantsName(s) != want {
			t.Errorf("as %s: %v, %v", name, s, err)
		}
	}
}

func TestNoNameForAMachine(t *testing.T) {
	t.Parallel()
	l := &loopback{t: t}
	if s, err := New(l).Named(t.Context(), netip.MustParseAddrPort("127.0.0.1:502"), "plc.example.com", true); err == nil || s != nil || l.dials.Load() != 0 {
		t.Errorf("got %v, %v, after %d connections", s, err, l.dials.Load())
	}
}

// at443 is a server of the tests, as if it were on port 443.
func at443(t *testing.T, to netip.AddrPort) *house {
	return &house{&loopback{t: t}, map[uint16]netip.AddrPort{443: to, 9443: to}}
}

// Windows' web server hangs up like that if all of its sites want a name.
func TestAServerThatHangsUp(t *testing.T) {
	t.Parallel()
	to := listenOn(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 4096)) })
	for port, want := range map[uint16]bool{443: true, 9443: false} {
		h, at := at443(t, to), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), port)
		conn, err := h.TCP(t.Context(), at)
		if err != nil {
			t.Fatal(err)
		}
		if s := New(h).TCP(t.Context(), conn, at); s.GetHangsUp() != want || !contract.Wordless(s) || contract.WantsName(s) != want {
			t.Errorf("on port %d, there's %v", port, s)
		}
		h = at443(t, to)
		if s, err := New(h).Named(t.Context(), at, "a.example.com", true); err != nil || s != nil || h.dials.Load() != 1 {
			t.Errorf("by a name that it doesn't know: %v, %v, after %d connections", s, err, h.dials.Load())
		}
	}
}

// A question goes to the page's own name, and to no other address.
func TestAQuestionByName(t *testing.T) {
	t.Parallel()
	const site = "bridge.example.com"
	for name, tc := range map[string]struct {
		as, redirect, want string
	}{
		"by its name":              {site, "", "443 hue-bridge answered, Hue Bridge Signify BSB002 00005EFFFE005301 1978827000"},
		"it leads to its own name": {site, "https://" + site + "/start", "443 hue-bridge answered, Hue Bridge Signify BSB002 00005EFFFE005301 1978827000"},
		"it leads to another name": {site, "https://other.example.com/", ""},
		"by the address":           {"", "", "443 hue-bridge no_answer"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cert := selfMade(t, nil)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != site || r.TLS.ServerName != site {
					t.Errorf("somebody asked for %q, and named %q", r.Host, r.TLS.ServerName)
				}
				_, _ = fmt.Fprint(w, bridge)
			}))
			server.TLS = onlyAs(site, cert)
			server.StartTLS()
			defer server.Close()
			page := webOn(443, hue, true)
			if page.AskedAs = tc.as; tc.redirect != "" {
				page = ledTo(page, tc.redirect)
			}
			services := []*enrichv1.Service{page}
			q := Questions(at443(t, portOf(t, server)), &enrichv1.Job{Questions: []string{"hue-bridge"}})
			if q.See(services) {
				q.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), services)
			}
			if got := outcomes(services); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
