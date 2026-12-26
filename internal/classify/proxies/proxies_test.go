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
	s := &enrichv1.Service{Protocol: "http", Data: head, Http: &enrichv1.Http{Status: uint32(resp.StatusCode), Html: body}} //nolint:gosec // three digits
	if server := resp.Header.Get("Server"); server != "" {
		s.Http.Server = &server
	}
	if m := titled.FindStringSubmatch(body); m != nil {
		s.Http.Title = &m[1]
	}
	if _, cn, ok := strings.Cut(from, "Certificate: "); ok {
		s.Ssl = &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: cn}}
	}
	s.About = about.Default().Page(&about.Page{Title: s.GetHttp().GetTitle(), HTML: body, Header: resp.Header})
	return s
}

func TestRecorded(t *testing.T) {
	t.Parallel()
	want := map[string]Proxy{
		"varnish":            {"varnish", Surely, false},
		"kong":               {"kong", Surely, false},
		"caddy":              {"caddy", Surely, false},
		"caddy-before-2.10":  {"caddy", Surely, false},
		"traefik":            {"traefik", Surely, false},
		"envoy":              {"envoy", Probably, false},
		"nginx":              {"nginx", Can, false},
		"caddy-alone":        {"caddy", Can, false},
		"traefik-dashboard":  {"traefik", Surely, true},
		"haproxy-statistics": {"haproxy", Surely, true},
		"haproxy-no-server":  {"haproxy", Surely, true},
		// These pass on just the same, and nothing shows it.
		"haproxy":             {},
		"traefik-without-tls": {},
		"apache":              {},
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
		"Kubernetes' ingress":                 {ingress, Proxy{"ingress-nginx", Surely, false}},
		"several proxies in a row":            {page("Via: 1.1 cache.example (Apache/2.4.72), 2.0 Caddy"), Proxy{"caddy", Surely, false}},
		"Caddy serving PHP":                   {page("Via: 0.0 Caddy"), Proxy{}},
		"two Varnish IDs":                     {page("X-Varnish: 123 456"), Proxy{"varnish", Surely, false}},
		"empty Varnish":                       {page("X-Varnish:"), Proxy{}},
		"wrong Varnish":                       {page("X-Varnish: 2 no"), Proxy{}},
		"empty Kong":                          {page("X-Kong-Upstream-Latency: "), Proxy{}},
		"wrong Kong":                          {page("X-Kong-Upstream-Latency: 2 ms"), Proxy{}},
		"zero milliseconds":                   {page("X-Kong-Upstream-Latency: 0"), Proxy{"kong", Surely, false}},
		"Squid, on the way there":             {page("Via: 1.1 cache.example (squid/6.6)"), Proxy{}},
		"a proxy that nobody knows":           {page("Via: 1.1 caddy.example"), Proxy{}},
		"two names of Apache's":               {page("Server: Apache\nServer: Caddy"), Proxy{}},
		"a page that's about Varnish":         {page("X-Powered-By: X-Varnish: no"), Proxy{}},
		"a telephone system's Via":            {sip, Proxy{}},
		"nginx that says it only by itself":   {&enrichv1.Service{Product: "nginx"}, Proxy{"nginx", Can, false}},
		"Envoy under Istio's name":            {&enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Server: ptr("istio-envoy")}}, Proxy{"envoy", Can, false}},
		"Jenkins behind an nginx of its own":  {&enrichv1.Service{Protocol: "http", Product: "Jenkins", Http: &enrichv1.Http{Server: ptr("nginx/1.31.11")}}, Proxy{"nginx", Can, false}},
		"nothing that anybody could tell yet": {&enrichv1.Service{}, Proxy{}},
	} {
		if got := Of(tc.s); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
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
	if got := (Proxy{"ingress-nginx", Surely, false}).PassedOn([]string{openresty, jenkins}); !slices.Equal(got, []string{jenkins}) {
		t.Errorf("the ingress passed on %q", got)
	}
	for _, tc := range []struct {
		p    Proxy
		want []string
	}{
		{Proxy{"traefik", Surely, false}, both}, {Proxy{"ingress-nginx", Surely, false}, []string{jenkins}},
		{Proxy{"traefik", Surely, true}, nil}, {Proxy{"envoy", Probably, false}, nil}, {Proxy{"nginx", Can, false}, nil}, {Proxy{}, nil},
	} {
		if got := tc.p.PassedOn(both); !slices.Equal(got, tc.want) {
			t.Errorf("%+v passes on %q, want %q", tc.p, got, tc.want)
		}
	}
}
