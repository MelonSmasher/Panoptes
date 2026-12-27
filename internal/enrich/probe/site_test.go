package probe

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestASite(t *testing.T) {
	t.Parallel()
	cert := selfMade(t, func(c *x509.Certificate) { c.DNSNames = []string{"*.example.com"} })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, _ := net.SplitHostPort(r.Host); r.URL.Path != "/" || r.TLS.ServerName != host {
			t.Errorf("somebody asked %s for %s, and named %q", r.Host, r.URL, r.TLS.ServerName)
		}
		switch r.TLS.ServerName {
		case "wiki.example.com":
			_, _ = fmt.Fprint(w, "<title> The\nWiki </title>")
		case "moved.example.com", "moved.example.net":
			http.Redirect(w, r, "https://wiki.example.com/start", http.StatusMovedPermanently)
		case "login.example.com":
			w.WriteHeader(http.StatusUnauthorized)
		case "down.example.com":
			w.Header().Set("Server", "Caddy")
			w.WriteHeader(http.StatusBadGateway)
		case "unknown.example.com":
			http.NotFound(w, r)
		case "missing.example.com":
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, "<title>No such page here</title>")
		case "slow.example.com":
			time.Sleep(siteWait + time.Second)
		}
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName == "refused.example.com" {
			return nil, errors.New("no such site")
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
	}, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close) // the names below ask it at the same time, and only once this function has returned
	to := portOf(t, server)
	for name, want := range map[string]*enrichv1.Site{
		"wiki.example.com":    {Answered: true, Status: 200, Title: "The Wiki"},
		"moved.example.com":   {Answered: true, Status: 301, LeadsTo: "https://wiki.example.com/start"},
		"moved.example.net":   {Answered: true, Status: 301, LeadsTo: "https://wiki.example.com/start", CertForAnother: true},
		"login.example.com":   {Answered: true, Status: 401},
		"down.example.com":    {Answered: true, Status: 502},
		"missing.example.com": {Answered: true, Status: 404, Title: "No such page here"},
		"unknown.example.com": {}, "refused.example.com": {}, "empty.example.com": {},
		"slow.example.com": {Unclear: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := &loopback{t: t} // nothing here can look up a name
			got, page, err := New(l).Site(t.Context(), to, name, true)
			if err != nil || got.GetUnclear() != want.GetUnclear() || got.GetAnswered() != want.GetAnswered() || got.GetStatus() != want.GetStatus() || got.GetTitle() != want.GetTitle() || got.GetLeadsTo() != want.GetLeadsTo() ||
				got.GetCertForAnother() != want.GetCertForAnother() || (got.GetCertNotAfter() != nil) != want.GetAnswered() || got.GetName() != name || !got.GetSecure() {
				t.Errorf("got %v, %v", got, err)
			}
			if (page != "") != want.GetAnswered() {
				t.Errorf("its page is %q", page)
			}
			if n := l.dials.Load(); n != 1 {
				t.Errorf("it took %d connections", n)
			}
		})
	}
}

// A page can have the name in it that somebody asked by, and still be the same for everybody.
func TestPagesThatOnlyDifferInTheName(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, _, _ := net.SplitHostPort(r.Host)
		if w.WriteHeader(http.StatusBadGateway); name != "c.example.com" {
			_, _ = fmt.Fprintf(w, "<p>Nothing at %s</p>", strings.ToUpper(name))
		}
		if strings.HasSuffix(name, "long.example.com") { // more than is read of it, so it's cut off elsewhere for each
			for i := range siteBody / 8 {
				_, _ = fmt.Fprintf(w, "<br>%d", i)
			}
		}
	}))
	defer server.Close()
	pages := map[string]string{}
	for _, name := range []string{"a.example.com", "b.example.com", "c.example.com", "long.example.com", "a-longer-name.long.example.com"} {
		_, page, err := New(&loopback{t: t}).Site(t.Context(), portOf(t, server), name, false)
		if err != nil {
			t.Fatal(err)
		}
		pages[name] = page
	}
	if pages["a.example.com"] != pages["b.example.com"] || pages["a.example.com"] == pages["c.example.com"] {
		t.Errorf("the pages are %v", pages)
	}
	if pages["long.example.com"] != pages["a-longer-name.long.example.com"] || pages["long.example.com"] == pages["a.example.com"] {
		t.Errorf("the long pages are %v", pages)
	}
}

func TestASiteWithoutTLS(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "<title>Plain</title>") }))
	defer server.Close()
	if s, _, err := New(&loopback{t: t}).Site(t.Context(), portOf(t, server), "a.example.com", false); err != nil || s.GetTitle() != "Plain" || s.GetSecure() || s.GetCertNotAfter() != nil {
		t.Errorf("got %v, %v", s, err)
	}
	server.Close()
	if s, _, err := New(&loopback{t: t}).Site(t.Context(), portOf(t, server), "a.example.com", false); err == nil {
		t.Errorf("one that can't be reached: %v", s)
	}
	l := &loopback{t: t}
	if s, _, err := New(l).Site(t.Context(), netip.MustParseAddrPort("127.0.0.1:502"), "plc.example.com", false); err == nil || s != nil || l.dials.Load() != 0 {
		t.Errorf("a machine gets a question: %v, %v", s, err)
	}
}

func TestWhomACertificateIsFor(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cn   string
		sans []string
		want bool
	}{
		"a.example.com": {"x", []string{"b.example.com", "A.example.com"}, true}, "wild.example.com": {"x", []string{"*.example.com"}, true}, "deep.wild.example.com": {"x", []string{"*.example.com"}, false},
		"old.example.com": {"old.example.com", nil, true}, "new.example.com": {"new.example.com", []string{"b.example.com"}, false}, "under_score.example.com": {"x", []string{"under_score.example.com"}, true},
	} {
		c := &x509.Certificate{DNSNames: tc.sans}
		c.Subject.CommonName = tc.cn
		if got := isFor(c, name); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
