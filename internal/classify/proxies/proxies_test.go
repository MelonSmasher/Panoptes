package proxies

import (
	"bufio"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
)

var titled = regexp.MustCompile(`(?i)<title>([^<]*)</title>`)

// recorded reads what a real program answered, in the form that a worker's result has. The first lines of a file say which
// program that was, and the name in its certificate.
func recorded(t *testing.T, name string) *enrichv1.Service {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	from, answer, _ := strings.Cut(string(raw), "\n\n")
	head, body, _ := strings.Cut(answer, "\n\n")
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(head+"\n\n")), nil)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	_ = resp.Body.Close()
	s := &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", Data: head, Http: &enrichv1.Http{Status: uint32(resp.StatusCode), Html: body}} //nolint:gosec // three digits
	if strings.HasSuffix(name, "-80") {
		s.Port = 80
	}
	if to := resp.Header.Get("Location"); to != "" {
		s.Http.Location = &to
	}
	if server := resp.Header.Get("Server"); server != "" {
		s.Http.Server = &server
	}
	if m := titled.FindStringSubmatch(body); m != nil {
		s.Http.Title = &m[1]
	}
	if _, cn, ok := strings.Cut(from, "Certificate: "); ok {
		s.Port, s.Ssl = 443, &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: cn}}
	}
	s.About = about.Default().Page(&about.Page{Title: s.GetHttp().GetTitle(), HTML: body, Header: resp.Header})
	return s
}

func TestRecorded(t *testing.T) {
	t.Parallel()
	want := map[string]Proxy{
		"varnish":             {"varnish", Surely, false, "varnish-header"},
		"kong":                {"kong", Surely, false, "kong-header"},
		"caddy":               {"caddy", Surely, false, "caddy-via"},
		"caddy-before-2.10":   {"caddy", Surely, false, "caddy-first"},
		"traefik":             {"traefik", Surely, false, "traefik-certificate"},
		"envoy":               {"envoy", Probably, false, "envoy-header"},
		"nginx":               {"nginx", Can, false, ""},
		"caddy-alone":         {"caddy", Can, false, ""},
		"traefik-dashboard":   {"traefik", Surely, true, "traefik-dashboard"},
		"haproxy-statistics":  {"haproxy", Surely, true, "haproxy-statistics"},
		"haproxy-no-server":   {"haproxy", Surely, true, "haproxy-no-server"},
		"nginx-proxy-manager": {"nginx-proxy-manager", Surely, true, "npm-default-site"},
		// These pass on just the same, and nothing shows it.
		"haproxy":             {},
		"traefik-without-tls": {},
		"apache":              {},
		// It takes both.
		"traefik-tidy-80":  {},
		"traefik-tidy-443": {},
		"caddy-80":         {"caddy", Can, false, ""},
		// Behind it, nothing took the connection, the server was marked as down, or it took too long.
		"caddy-502": {"caddy", Probably, true, "caddy-error"},
		"caddy-503": {"caddy", Probably, true, "caddy-error"},
		"caddy-504": {"caddy", Probably, true, "caddy-error"},
	}
	files, err := filepath.Glob(filepath.Join("testdata", "*.txt"))
	if err != nil || len(files) != len(want) {
		t.Errorf("there are %d recorded answers (%v), and %d are looked at", len(files), err, len(want))
	}
	for name, want := range want {
		if got := Of(recorded(t, name)); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
}

func TestSigns(t *testing.T) {
	t.Parallel()
	page := func(head string) *enrichv1.Service {
		return &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK\n" + head, Http: &enrichv1.Http{Status: 200}}
	}
	ingress := page("Content-Type: text/html")
	ingress.Ssl = &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "Kubernetes Ingress Controller Fake Certificate"}}
	sip := page("Via: 1.1 Caddy")
	sip.Protocol = "sip"
	for name, tc := range map[string]struct {
		s    *enrichv1.Service
		want Proxy
	}{
		"Kubernetes' ingress":                 {ingress, Known("ingress-certificate")},
		"several proxies in a row":            {page("Via: 1.1 cache.example (Apache/2.4.72), 2.0 Caddy"), Known("caddy-via")},
		"Caddy serving PHP":                   {page("Via: 0.0 Caddy"), Proxy{}},
		"two Varnish IDs":                     {page("X-Varnish: 123 456"), Known("varnish-header")},
		"empty Varnish":                       {page("X-Varnish:"), Proxy{}},
		"wrong Varnish":                       {page("X-Varnish: 2 no"), Proxy{}},
		"empty Kong":                          {page("X-Kong-Upstream-Latency: "), Proxy{}},
		"wrong Kong":                          {page("X-Kong-Upstream-Latency: 2 ms"), Proxy{}},
		"zero milliseconds":                   {page("X-Kong-Upstream-Latency: 0"), Known("kong-header")},
		"Squid, on the way there":             {page("Via: 1.1 cache.example (squid/6.6)"), Proxy{}},
		"a proxy that nobody knows":           {page("Via: 1.1 caddy.example"), Proxy{}},
		"two names of Apache's":               {page("Server: Apache\nServer: Caddy"), Proxy{}},
		"a page that's about Varnish":         {page("X-Powered-By: X-Varnish: no"), Proxy{}},
		"a telephone system's Via":            {sip, Proxy{}},
		"nginx that says it only by itself":   {&enrichv1.Service{Product: "nginx"}, Proxy{Key: "nginx", Level: Can}},
		"Envoy under Istio's name":            {&enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Server: ptr("istio-envoy")}}, Proxy{Key: "envoy", Level: Can}},
		"Jenkins behind an nginx of its own":  {&enrichv1.Service{Protocol: "http", Product: "Jenkins", Http: &enrichv1.Http{Server: ptr("nginx/1.31.11")}}, Proxy{Key: "nginx", Level: Can}},
		"nothing that anybody could tell yet": {&enrichv1.Service{}, Proxy{}},
	} {
		if got := Of(tc.s); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// What's kept of a service that's gone has to say the same as the service did, whatever Of goes by.
func TestSignsOfAServiceThatsGone(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("testdata", "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".txt")
		for what, edit := range map[string]func(*enrichv1.Service){
			"as it is":       func(*enrichv1.Service) {},
			"after redirect": func(s *enrichv1.Service) { s.Http.Redirects = []string{"/login"} },
			"passed on after a redirect": func(s *enrichv1.Service) {
				s.Http.Redirects, s.Http.FinalProxyHeaders = []string{"/login"}, ptr("Via: 1.1 Caddy\n")
			},
			"behind another": func(s *enrichv1.Service) { s.Data += "\nX-Varnish: 2" },
			"without a page": func(s *enrichv1.Service) { s.Http = nil },
			"with a product": func(s *enrichv1.Service) { s.Product, s.Http.Server = "nginx", nil },
			"Traefik's certificate": func(s *enrichv1.Service) {
				s.Ssl = &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "TRAEFIK DEFAULT CERT"}}
			},
		} {
			s := recorded(t, name)
			edit(s)
			want := Of(s)
			kept := Signs(s)
			if got := Of(kept); got != want {
				t.Errorf("%s, %s: %+v, want %+v", name, what, got, want)
			}
			if html := kept.GetHttp().GetHtml(); html != "" && !want.Own {
				t.Errorf("%s, %s: a page is kept that says nothing about a proxy: %.40q", name, what, html)
			}
			seen[want.Sign] = true
		}
	}
	for name := range signs {
		if !seen[name] && name != TidyTraefik && name != NamelessCaddy && name != "ingress-certificate" { // those take two ports, and the last one has no recorded answer
			t.Errorf("nothing here has the sign %s", name)
		}
	}

	s := recorded(t, "traefik")
	s.Ssl.Alpn, s.Ssl.Cert.Subject, s.Http.Html = []string{"h2"}, "O=Example", "words of somebody's"
	s.Screenshot = &enrichv1.Screenshot{UploadId: "1"}
	kept := Signs(s)
	if !slices.Equal(kept.GetSsl().GetAlpn(), []string{"h2"}) || kept.GetHttp() == nil || kept.GetData() != s.GetData() {
		t.Errorf("it doesn't show any more whether the port speaks HTTP/2: %v", kept)
	}
	if kept.GetHttp().GetHtml() != "" || kept.GetScreenshot() != nil || kept.GetSsl().GetCert().GetSubject() != "" {
		t.Errorf("more is kept than there has to be: %v", kept)
	}

	offers := &enrichv1.Ssh{KexAlgorithms: []string{"curve25519-sha256"}, Ciphers: []string{"aes128-ctr"}, Macs: []string{"hmac-sha2-256"}}
	s = &enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-OpenSSH_8.1", Ssh: proto.CloneOf(offers)}
	s.Ssh.Fingerprint = "SHA256:abc"
	if kept := Signs(s); !proto.Equal(kept, &enrichv1.Service{Protocol: "ssh", Ssh: offers}) {
		t.Errorf("of SSH, it isn't what the server offers: %v", kept)
	}
}

func TestForwardedRedirect(t *testing.T) {
	t.Parallel()
	for _, first := range []bool{true, false} {
		// Only the first response's headers survive. The page comes from the final response.
		s := recorded(t, "varnish")
		s.Http.Redirects = []string{"/admin"}
		s.Data = "HTTP/1.1 302 Found\nLocation: /admin"
		if first {
			s.Data += "\nX-Varnish: 2"
			s.Http.Title = ptr("TrueNAS")
		}
		if p := Of(s); p.Behind() || first && p.Level != Probably {
			t.Errorf("forwarded first reply %v, got %+v", first, p)
		}
	}
}

func ptr(s string) *string { return &s }

func TestPassedOn(t *testing.T) {
	t.Parallel()
	const nginx, jenkins = "cpe:2.3:a:f5:nginx:1.31.11:*:*:*:*:*:*:*", "cpe:2.3:a:jenkins:jenkins:2.541:*:*:*:*:*:*:*"
	const openresty = "cpe:2.3:a:openresty:openresty:1.21.4.1:*:*:*:*:*:*:*"
	both := []string{nginx, jenkins}
	if got := (Known("ingress-certificate")).PassedOn([]string{openresty, jenkins}); !slices.Equal(got, []string{jenkins}) {
		t.Errorf("the ingress passed on %q", got)
	}
	for _, tc := range []struct {
		p    Proxy
		want []string
	}{
		{Proxy{Key: "traefik", Level: Surely}, both}, {Proxy{Key: "ingress-nginx", Level: Surely}, []string{jenkins}},
		{Proxy{Key: "traefik", Level: Surely, Own: true}, nil}, {Proxy{Key: "envoy", Level: Probably}, nil}, {Proxy{Key: "nginx", Level: Can}, nil}, {Proxy{}, nil},
	} {
		if got := tc.p.PassedOn(both); !slices.Equal(got, tc.want) {
			t.Errorf("%+v passes on %q, want %q", tc.p, got, tc.want)
		}
	}
}

func TestElsewhere(t *testing.T) {
	t.Parallel()
	const caddy, jenkins = "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*", "cpe:2.3:a:jenkins:jenkins:2.541:*:*:*:*:*:*:*"
	for name, tc := range map[string]struct {
		header string
		cpes   []string
		about  bool
		want   bool
	}{
		"only the proxy is known":      {"Via: 1.1 Caddy", []string{caddy}, false, false},
		"its page says what it is":     {"Via: 1.1 Caddy", []string{caddy}, true, true},
		"another program, too":         {"Via: 1.1 Caddy", []string{caddy, jenkins}, false, true},
		"nobody knows the software":    {"Via: 1.1 Caddy", nil, false, true},
		"a program that isn't Varnish": {"X-Varnish: 2", []string{caddy}, false, true},
		"nothing is passed on":         {"Server: Caddy", []string{jenkins}, true, false},
	} {
		s := &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK\n" + tc.header, Cpes: tc.cpes}
		if tc.about {
			s.About = []*enrichv1.About{{Rule: "jenkins"}}
		}
		if got := Elsewhere(s); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Whoever scans an address without knowing a name gets Traefik's own 404.
func TestTraefikKnowsNoName(t *testing.T) {
	t.Parallel()
	unknown := func(edit func(*enrichv1.Service)) *enrichv1.Service {
		s := recorded(t, "traefik-tidy-443") // the same page, with the other certificate
		s.Ssl.Cert.SubjectCn = traefikDefault
		edit(s)
		return s
	}
	p, all := Inspect(unknown(func(*enrichv1.Service) {}))
	if want := (Proxy{"traefik", Surely, true, "traefik-certificate"}); p != want || !slices.Equal(all, []Proxy{want}) || p.Behind() {
		t.Errorf("got %+v and %+v", p, all)
	}
	for name, edit := range map[string]func(*enrichv1.Service){
		"another page":         func(s *enrichv1.Service) { s.Http.Html = "Not here" },
		"another status":       func(s *enrichv1.Service) { s.Http.Status = 200 },
		"a server says who":    func(s *enrichv1.Service) { s.Data += "\nServer: Example" },
		"Varnish is behind it": func(s *enrichv1.Service) { s.Data += "\nX-Varnish: 2" },
	} {
		if p := Of(unknown(edit)); !p.Behind() {
			t.Errorf("%s: %+v", name, p)
		}
	}
	// After a redirect, the certificate and the page can belong to different programs. Only the last answer's own headers prove anything.
	for final, want := range map[string]Proxy{"": {"traefik", Probably, false, "traefik-certificate"}, "X-Varnish: 2\n": Known("varnish-header")} {
		p := Of(unknown(func(s *enrichv1.Service) { s.Http.Redirects, s.Http.FinalProxyHeaders = []string{"/admin"}, &final }))
		if p != want {
			t.Errorf("after a redirect with %q: %+v, want %+v", final, p, want)
		}
	}
	if p := Of(unknown(func(s *enrichv1.Service) { s.Http.Redirects = []string{"/admin"} })); p.Level != Probably {
		t.Errorf("after a redirect that an older worker followed: %+v", p)
	}
}

func TestProxyPages(t *testing.T) {
	t.Parallel()
	for name, sample := range map[string]string{"haproxy-statistics": "Statistics Report for HAProxy users", "haproxy-no-server": "No server is available to handle this request.", "nginx-proxy-manager": "Read about Nginx Proxy Manager", "traefik-dashboard": "A different page"} {
		s := recorded(t, name)
		if name == "haproxy-statistics" || name == "traefik-dashboard" {
			s.Http.Title = &sample
		} else {
			s.Http.Html = sample
		}
		if p := Of(s); p.Level == Surely {
			t.Errorf("%s from %q", name, sample)
		}
	}
	page := recorded(t, "haproxy-statistics")
	page.Data += "\nVia: 1.1 Caddy\nX-Kong-Upstream-Latency: 3"
	p, all := Inspect(page)
	if !p.Behind() || !slices.Equal(all, []Proxy{Known("kong-header"), Known("caddy-via"), Known("haproxy-statistics")}) {
		t.Errorf("got %+v and %+v", p, all)
	}
	dashboard := recorded(t, "traefik-dashboard")
	dashboard.Ssl = recorded(t, "traefik").Ssl
	if p := Of(dashboard); !p.Own {
		t.Errorf("the proxy's own dashboard: %+v", p)
	}
}

func TestTidyTraefik(t *testing.T) {
	t.Parallel()
	redirect, unknown := recorded(t, "traefik-tidy-80"), recorded(t, "traefik-tidy-443")
	const ip = "192.0.2.10"
	if a, b := HalfOf(redirect, ip), HalfOf(unknown, ip); a != Redirects || b != KnowsNoName {
		t.Errorf("the two ports are %d and %d", a, b)
	}
	for name, edit := range map[string]func(*enrichv1.Service){
		"plaintext": func(s *enrichv1.Service) { s.Ssl = nil },
		"status":    func(s *enrichv1.Service) { s.Http.Status = 200 },
		"body":      func(s *enrichv1.Service) { s.Http.Html = "Another 404" },
		"udp":       func(s *enrichv1.Service) { s.Transport = enrichv1.Transport_TRANSPORT_UDP },
	} {
		s := recorded(t, "traefik-tidy-443")
		edit(s)
		if got := HalfOf(s, ip); got != Neither {
			t.Errorf("%s counted as %d", name, got)
		}
	}
	redirect.Http.Status, redirect.Http.Html = 302, "Found"
	for loc, want := range map[string]Half{"https://192.0.2.10:443/": Redirects, "https://proxy.example/": Redirects, "https://192.0.2.20/": Neither, "https://proxy.example:8443/": Neither, "https://": Neither} {
		redirect.Http.Location = &loc
		if got := HalfOf(redirect, ip); got != want {
			t.Errorf("%s: %d, want %d", loc, got, want)
		}
	}
	redirect.Http.Location, redirect.Transport = ptr("https://proxy.example/"), enrichv1.Transport_TRANSPORT_UDP
	if HalfOf(redirect, ip) != Neither {
		t.Error("counted a redirect over UDP")
	}
	// Go's own redirect has a link on its page, and Caddy says who it is.
	linked, caddy, other := recorded(t, "traefik-tidy-80"), recorded(t, "traefik-tidy-80"), recorded(t, "traefik-tidy-443")
	linked.Http.Html = `<a href="https://proxy.example.com/">Moved Permanently</a>.`
	caddy.Data += "\nServer: Caddy"
	other.Port = 8443
	for name, s := range map[string]*enrichv1.Service{"Go's own redirect": linked, "Caddy": caddy, "another port": other, "Traefik without TLS": recorded(t, "traefik-without-tls")} {
		if got := HalfOf(s, ip); got != Neither {
			t.Errorf("%s is half of it: %d", name, got)
		}
	}
}

// People read these, and a stored fact has the sign's name.
func TestEverySignIsExplained(t *testing.T) {
	t.Parallel()
	for name, s := range signs {
		if !strings.Contains(s.why, Name(s.key)) || s.seen == "" || !strings.HasSuffix(s.why, ".") || Known(name).Level < Probably {
			t.Errorf("%s: %+v", name, s)
		}
		if Name(s.key) == "" && s.key != "envoy" {
			t.Errorf("nobody knows what %s is called", s.key)
		}
	}
	if Name("envoy") != "" || Name("other") != "" || !slices.IsSorted(Keys()) || len(Keys()) != len(names) {
		t.Errorf("the keys are %q", Keys())
	}
}

func TestCaddysOwnError(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit func(*enrichv1.Service)
		want Proxy
	}{
		"the server behind it has the error": {func(s *enrichv1.Service) { s.Data += "\nVia: 1.1 Caddy" }, Known("caddy-via")},
		"after a redirect, too": {func(s *enrichv1.Service) {
			s.Http.Redirects, s.Http.FinalProxyHeaders = []string{"/login"}, ptr("Via: 1.1 Caddy\n")
		}, Known("caddy-via")},
		"with a page":    {func(s *enrichv1.Service) { s.Http.Html = "We'll be back soon" }, Proxy{Key: "caddy", Level: Can}},
		"another error":  {func(s *enrichv1.Service) { s.Http.Status = 500 }, Proxy{Key: "caddy", Level: Can}},
		"another server": {func(s *enrichv1.Service) { s.Http.Server = ptr("nginx") }, Proxy{Key: "nginx", Level: Can}},
	} {
		s := recorded(t, "caddy-502")
		tc.edit(s)
		if got := Of(s); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestACaddyThatWantsAName(t *testing.T) {
	t.Parallel()
	const ip = "192.0.2.10"
	redirect := recorded(t, "caddy-80")
	refuses := &enrichv1.Service{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssl", Ssl: &enrichv1.Ssl{}}
	if a, b := HalfOf(redirect, ip), HalfOf(refuses, ip); a != CaddyRedirects || b != WantsName || Whole(a, b) != NamelessCaddy || Whole(b, a) != NamelessCaddy {
		t.Errorf("the two ports are %d and %d", a, b)
	}
	for name, s := range map[string]*enrichv1.Service{
		"a page by its name": {Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", AskedAs: "a.example.com", Ssl: &enrichv1.Ssl{}, Http: &enrichv1.Http{Status: 200, Server: ptr("Caddy")}},
		"another port":       {Port: 8443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssl", Ssl: &enrichv1.Ssl{}},
		"no time for it":     {Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssl", Ssl: &enrichv1.Ssl{}, Unfinished: true},
	} {
		if got := HalfOf(s, ip); got != Neither {
			t.Errorf("%s is half of it: %d", name, got)
		}
	}
	redirect.Http.Location = ptr("https://192.0.2.20/")
	if got := HalfOf(redirect, ip); got != Neither {
		t.Errorf("a redirect to another device is half of it: %d", got)
	}
	for _, pair := range [][2]Half{{Redirects, WantsName}, {CaddyRedirects, KnowsNoName}, {WantsName, WantsName}, {Neither, WantsName}} {
		if sign := Whole(pair[0], pair[1]); sign != "" {
			t.Errorf("%v make %q", pair, sign)
		}
	}
}
