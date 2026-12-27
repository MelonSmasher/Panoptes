package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

var md5Sum = md5.Sum

func portOf(t *testing.T, server *httptest.Server) netip.AddrPort {
	t.Helper()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return netip.MustParseAddrPort(u.Host)
}

func TestAWebPage(t *testing.T) {
	t.Parallel()
	icon := []byte("\x89PNG\r\n\x1a\nicon")
	var visits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		visit := visits.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("a request with %s and %v", r.Method, r.Header)
		}
		w.Header().Set("Server", "nginx/1.24.0 (Ubuntu)")
		w.Header().Set("X-Powered-By", "PHP/8.3.1")
		w.Header().Set("Set-Cookie", fmt.Sprintf("session=%d; HttpOnly", visit))
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("script-src 'nonce-%d'", visit))
		_, _ = fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 6.4"><title> Log
			in &amp; go </title><link rel="shortcut icon" href="/img/icon.png"><script src="/js/jquery-3.7.1.min.js"></script></head><body>hello`)
	})
	mux.HandleFunc("/img/icon.png", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(icon) })
	server := httptest.NewServer(mux)
	defer server.Close()
	s := look(t, nil, portOf(t, server))
	h := s.GetHttp()
	if s.GetProtocol() != "http" || s.GetProduct() != "nginx" || s.GetVersion() != "1.24.0" || s.GetOs() != "Ubuntu" || s.GetSsl() != nil ||
		!slices.Equal(s.GetCpes(), []string{"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}) {
		t.Errorf("got %v", s)
	}
	if h.GetStatus() != 200 || h.GetTitle() != "Log in & go" || h.GetTitleHash() != Hash([]byte("Log in & go")) ||
		h.GetServer() != "nginx/1.24.0 (Ubuntu)" || !strings.Contains(h.GetHtml(), "hello") || h.HtmlHash == nil {
		t.Errorf("got %v", h)
	}
	if h.GetFavicon().GetHash() != FaviconHash(icon) || h.GetFavicon().GetLocation() != "/img/icon.png" {
		t.Errorf("the icon: %v", h.GetFavicon())
	}
	var names []string
	for _, c := range h.GetComponents() {
		names = append(names, c.GetName()+" "+c.GetVersion())
	}
	if !slices.Equal(names, []string{"PHP 8.3.1", "WordPress 6.4", "jQuery 3.7.1"}) {
		t.Errorf("components: %v", names)
	}
	if !strings.HasPrefix(s.GetData(), "HTTP/1.1 200 OK\n") || strings.Contains(s.GetData(), "Date:") ||
		!strings.Contains(s.GetData(), "Set-Cookie: session=...; HttpOnly") {
		t.Errorf("the banner is %q", s.GetData())
	}
	time.Sleep(1100 * time.Millisecond) // the Date header changes
	if again := look(t, nil, portOf(t, server)); again.GetData() != s.GetData() || again.GetHttp().GetHeadersHash() != h.GetHeadersHash() {
		t.Errorf("the same server looks different the second time:\n%s\n%s", s.GetData(), again.GetData())
	}
}

func TestRedirects(t *testing.T) {
	t.Parallel()
	var to string // set before each look
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) })
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(w, "<title>%s</title>", r.Host) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop?"+r.URL.RawQuery+"x", http.StatusFound)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	port := portOf(t, server)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("it went elsewhere") }))
	defer elsewhere.Close()
	at := fmt.Sprintf(":%d", port.Port())
	names := map[string]string{"device.example": port.String(), "other.example": portOf(t, elsewhere).String()}
	for _, c := range []struct {
		to, title string // the title is the Host header, if it was followed
		hops      int
	}{
		{"/login", port.String(), 1},
		{server.URL + "/login", port.String(), 1},
		{"http://device.example" + at + "/login", "device.example" + at, 1},
		{"http://user:pass@device.example" + at + "/login", "device.example" + at, 1},
		{"/loop", "", maxRedirects},
		{"/", "", 0},
		// These are other services, or other machines.
		{elsewhere.URL + "/login", "", 0},
		{"http://other.example" + at + "/login", "", 0},
		{"http://unknown.example" + at + "/login", "", 0},
		{"http://127.0.0.2" + at + "/login", "", 0},
		{"http://192.0.2.10" + at + "/login", "", 0},
		{"https://127.0.0.1" + at + "/login", "", 0},
		{"http://a%20b" + at + "/", "", 0},
		{"javascript:alert(1)", "", 0},
		{"//", "", 0},
		{"http://[::1", "", 0},
	} {
		to = c.to
		s := look(t, &loopback{names: names}, port)
		h := s.GetHttp()
		if h.GetTitle() != c.title || len(h.GetRedirects()) != c.hops {
			t.Errorf("%s: the title is %q after %q", c.to, h.GetTitle(), h.GetRedirects())
		}
		if followed := c.title != ""; followed == (h.Location != nil) || followed != (h.GetStatus() == 200) {
			t.Errorf("%s: status %d, and the location is %q", c.to, h.GetStatus(), h.GetLocation())
		}
	}
}

func TestApplications(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ header, value, body, product, version string }{
		"Elasticsearch": {"X-Elastic-Product", "Elasticsearch", `{"version":{"number":"8.12.0"},"tagline":"You Know, for Search"}`, "Elastic", "8.12.0"},
		"OpenSearch": {"", "", `{"version":{"distribution":"opensearch","number":"2.11.1"},"tagline":"The OpenSearch Project: https://opensearch.org/"}`,
			"OpenSearch", "2.11.1"},
		"CouchDB": {"", "", `{"couchdb":"Welcome","version":"3.3.3"}`, "CouchDB", "3.3.3"},
		"Jenkins": {"X-Jenkins", "2.440", "<html>", "Jenkins", "2.440"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if c.header != "" {
					w.Header().Set(c.header, c.value)
				}
				_, _ = fmt.Fprint(w, c.body)
			}))
			defer server.Close()
			if s := look(t, nil, portOf(t, server)); s.GetProduct() != c.product || s.GetVersion() != c.version || len(s.GetCpes()) != 1 {
				t.Errorf("got %v", s)
			}
		})
	}
}

// What a page belongs to stands apart from the server that serves it, wherever the first page leads.
func TestWhatAPageBelongsTo(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) })
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		_, _ = fmt.Fprint(w, `<title>Weather</title><script>window.grafanaBootData = {"settings":{"buildInfo":{"hideVersion":false,"version":"13.4.1"}}}</script>`)
	})
	for name, start := range map[string]func(http.Handler) *httptest.Server{"plain": httptest.NewServer, "TLS": httptest.NewTLSServer} {
		server := start(mux)
		defer server.Close()
		s := look(t, nil, portOf(t, server))
		if s.GetProduct() != "nginx" || s.GetVersion() != "1.24.0" || strings.Contains(s.GetData(), "13.4.1") {
			t.Errorf("%s: the server is %v", name, s)
		}
		if a := s.GetAbout(); len(a) != 1 || a[0].GetName() != "Grafana" || a[0].GetVersion() != "13.4.1" || a[0].GetSubject() != enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION || contract.CheckService(asSent(s)) != nil {
			t.Errorf("%s: it belongs to %v", name, a)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "<title>Grafana</title>") }))
	defer server.Close()
	if a := look(t, nil, portOf(t, server)).GetAbout(); len(a) != 0 {
		t.Errorf("a page that's only called like it belongs to %v", a)
	}
}

// Finding nothing is only an answer if there was something to look at. The server forgets the application then.
func TestWhetherAnybodyLooked(t *testing.T) {
	t.Parallel()
	hangUp := func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = c.Close()
	}
	says := func(status int, text string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(status)
			_, _ = fmt.Fprint(w, text)
		}
	}
	const grafana = "<script>grafanaBootData = {}</script>"
	leads := func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) }
	for name, tt := range map[string]struct {
		start, login, icon http.HandlerFunc
		about              int
		looked             bool
	}{
		"a page that belongs to nothing":            {says(200, "<title>Hello</title>"), nil, says(404, ""), 0, true},
		"a page of an application":                  {says(200, grafana), nil, says(404, ""), 1, true},
		"the server has a problem":                  {says(502, "Bad Gateway"), nil, says(502, ""), 0, false},
		"the server wants a login":                  {says(401, "Unauthorized"), nil, says(401, ""), 0, true},
		"where it leads":                            {leads, says(200, grafana), says(404, ""), 1, true},
		"where it leads hangs up":                   {leads, hangUp, says(404, ""), 0, false},
		"where it leads has a problem":              {leads, says(503, ""), says(404, ""), 0, false},
		"the icon hangs up":                         {says(200, "<title>Login</title>"), nil, hangUp, 0, false},
		"the icon has a problem":                    {says(200, "<title>Login</title>"), nil, says(500, ""), 0, false},
		"the icon hangs up, and the page is enough": {says(200, grafana), nil, hangUp, 1, true},
		"an icon that is none":                      {says(200, "<title>Login</title>"), nil, says(200, "<html>"), 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mux := http.NewServeMux()
			mux.HandleFunc("GET /{$}", tt.start)
			mux.HandleFunc("GET /favicon.ico", tt.icon)
			if tt.login != nil {
				mux.HandleFunc("GET /login", tt.login)
			}
			server := httptest.NewServer(mux)
			defer server.Close()
			if s := look(t, nil, portOf(t, server)); len(s.GetAbout()) != tt.about || s.GetAboutLooked() != tt.looked {
				t.Errorf("it belongs to %v, and looked: %v, want %d and %v", s.GetAbout(), s.GetAboutLooked(), tt.about, tt.looked)
			}
		})
	}
}

// asSent is a service as a worker sends it: with its time, and tidy.
func asSent(s *enrichv1.Service) *enrichv1.Service {
	s = proto.CloneOf(s)
	s.ObservedAt = timestamppb.Now()
	contract.Tidy(s)
	return s
}

func TestOldEncodings(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		_, _ = fmt.Fprint(w, "<title>caf\xe9</title>")
	}))
	defer server.Close()
	if h := look(t, nil, portOf(t, server)).GetHttp(); h.GetTitle() != "café" {
		t.Errorf("the title is %q", h.GetTitle())
	}
}

func selfMade(t *testing.T, change func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1234567890123), Subject: pkix.Name{CommonName: "nas.example", Organization: []string{"Example"}},
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames: []string{"nas.example", "files.example"}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 10).To4()},
	}
	if change != nil {
		change(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestAWebPageBehindTLS(t *testing.T) {
	t.Parallel()
	cert := selfMade(t, nil)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "<title>safe</title>") }))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS11}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	s := look(t, nil, portOf(t, server))
	if s.GetProtocol() != "http" || s.GetHttp().GetTitle() != "safe" {
		t.Errorf("got %v", s)
	}
	ssl := s.GetSsl()
	if !slices.Equal(ssl.GetVersions(), []string{"tlsv1.1", "tlsv1.2", "tlsv1.3"}) || !slices.Equal(ssl.GetAlpn(), []string{"h2"}) ||
		ssl.GetChainCount() != 1 || len(ssl.GetJa3S()) != 32 || ssl.Jarm != nil {
		t.Errorf("got %v", ssl)
	}
	if c := ssl.GetCipher(); c.GetVersion() != "tlsv1.3" || !strings.HasPrefix(c.GetName(), "TLS_") || c.GetBits() < 128 {
		t.Errorf("the cipher is %v", c)
	}
	c, sum := ssl.GetCert(), sha256.Sum256(cert.Certificate[0])
	if c.GetSubjectCn() != "nas.example" || c.GetIssuerCn() != "nas.example" || c.GetSubject() != "CN=nas.example,O=Example" || !c.GetSelfSigned() ||
		c.GetSerial() != "1234567890123" || c.GetAlg() != "ecdsa-with-SHA256" || c.GetPubkeyType() != "ecdsa" || c.GetPubkeyBits() != 256 ||
		string(c.GetSha256()) != string(sum[:]) || c.GetNotAfter().AsTime().Year() != 2021 {
		t.Errorf("got %v", c)
	}
	if !slices.Equal(c.GetSubjectAltNames(), []string{"files.example", "192.0.2.10"}) || !slices.Contains(c.GetExtensions(), "subjectAltName") {
		t.Errorf("got %v and %v", c.GetSubjectAltNames(), c.GetExtensions())
	}
}

// Some devices have made a certificate for themselves when their clock was nowhere near right.
func TestACertificateWithAnImpossibleDate(t *testing.T) {
	t.Parallel()
	cert := selfMade(t, func(c *x509.Certificate) { c.NotBefore = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) })
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	s := look(t, nil, portOf(t, server))
	s.Port, s.ObservedAt = 443, timestamppb.Now()
	contract.Tidy(s)
	if err := contract.CheckService(s); err != nil {
		t.Errorf("it can't be sent: %v", err)
	}
	if c := s.GetSsl().GetCert(); c.GetSubjectCn() != "nas.example" || c.GetNotBefore() != nil || c.GetNotAfter().AsTime().Year() != 2021 {
		t.Errorf("got %v", c)
	}
}

// A console behind TLS gets no request either.
func TestAConsoleBehindTLS(t *testing.T) {
	t.Parallel()
	cert, told := selfMade(t, nil), &lines{}
	s := look(t, nil, listenOn(t, func(c net.Conn) {
		secure := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if secure.HandshakeContext(context.Background()) != nil {
			return // it's not TLS
		}
		_, _ = io.WriteString(secure, "switch-7 login: ")
		all, _ := io.ReadAll(secure)
		told.add(string(all))
	}))
	if s.GetProtocol() != "ssl" || s.GetData() != "switch-7 login: " || s.GetSsl().GetCert() == nil || told.String() != "" {
		t.Errorf("got %v, and it was told %q", s, told)
	}
}

func TestOldTLS(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "<title>old</title>") }))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{selfMade(t, nil)}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA},
	}
	server.StartTLS()
	defer server.Close()
	s := look(t, nil, portOf(t, server))
	if ssl := s.GetSsl(); !slices.Equal(ssl.GetVersions(), []string{"tlsv1"}) || ssl.GetCipher().GetBits() != 128 || s.GetHttp().GetTitle() != "old" {
		t.Errorf("got %v", s)
	}
}

func TestTLSThatSaysNo(t *testing.T) {
	t.Parallel()
	// A client certificate is needed, and this server doesn't even say so politely.
	s := look(t, nil, listenOn(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write([]byte{recordAlert, 3, 1, 0, 2, 2, 70}) // protocol_version
	}))
	if s.GetProtocol() != "ssl" || s.GetSsl() == nil || len(s.GetSsl().GetVersions()) != 0 {
		t.Errorf("got %v", s)
	}
}

func TestSelfSigned(t *testing.T) {
	t.Parallel()
	parse := func(c tls.Certificate) *x509.Certificate {
		p, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	own := parse(selfMade(t, nil))
	if !selfSigned(own) {
		t.Error("its own certificate isn't self-signed")
	}
	// The same names, and another key.
	forged := parse(selfMade(t, nil))
	forged.Signature = own.Signature
	if selfSigned(forged) {
		t.Error("a certificate that another key signed is self-signed")
	}
}
