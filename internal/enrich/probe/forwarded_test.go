package probe

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// Replay a recorded response through the worker, including the banner and the redirect.
// The first response and the final page can belong to different programs.
func TestFinalAnswerAfterRedirect(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../classify/proxies/testdata/varnish.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, recorded, ok := strings.Cut(string(raw), "\n\n")
	if !ok {
		t.Fatal("missing recorded response")
	}
	const start = "HTTP/1.1 302 Found\nLocation: /login\n"
	const local = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<title>Home</title>"
	for name, tc := range map[string]struct {
		first, last, key string
		behind           bool
	}{
		"forwarded page":      {start + "\n", recorded, "varnish", true},
		"forwarded redirect":  {start + "X-Varnish: 2\n\n", local, "varnish", false},
		"another proxy":       {start + "X-Varnish: 2\n\n", "HTTP/1.1 200 OK\nVia: 1.1 Caddy\n\n", "caddy", true},
		"two servers":         {start + "\n", "HTTP/1.1 200 OK\nServer: Caddy\nServer: Apache\n\n", "caddy", true},
		"no unrelated fields": {start + "\n", "HTTP/1.1 200 OK\nSet-Cookie: example=abc\nX-Kong-Other: no\nVia: " + strings.Repeat("x", contract.MaxText) + "\nX-Kong-Upstream-Latency: 3\n\n", "kong", true},
	} {
		web := &site{scheme: "http", to: netip.MustParseAddrPort("192.0.2.10:80"), open: func(context.Context, string) (net.Conn, error) {
			return &canned{r: strings.NewReader(tc.last)}, nil
		}}
		s, err := web.browse(t.Context(), &canned{r: strings.NewReader(tc.first)})
		if err != nil {
			t.Fatal(err)
		}
		contract.Tidy(s)
		b, err := proto.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		stored := &enrichv1.Service{}
		if err := proto.Unmarshal(b, stored); err != nil {
			t.Fatal(err)
		}
		h := stored.GetHttp()
		if h.FinalProxyHeaders == nil || len(h.GetRedirects()) != 1 || !strings.HasPrefix(stored.GetData(), "HTTP/1.1 302") {
			t.Errorf("%s: missing redirect or final headers", name)
		}
		if got := proxies.Of(stored); got.Key != tc.key || got.Behind() != tc.behind {
			t.Errorf("%s: got %+v", name, got)
		}
		if name == "no unrelated fields" && h.GetFinalProxyHeaders() != "X-Kong-Upstream-Latency: 1\n" {
			t.Errorf("stored %q", h.GetFinalProxyHeaders())
		}
		if name == "forwarded page" {
			h.FinalProxyHeaders = nil
			if proxies.Of(stored).Behind() {
				t.Error("an older worker gave no proof about the last answer")
			}
		}
	}
}

// A proxy numbers its requests and says how long each took. The same server scanned twice still has to be the same, or
// each scan has the device classified again, and nobody finds it by the hash of its banner.
func TestTheSameProxyTwice(t *testing.T) {
	t.Parallel()
	const moved = "HTTP/1.1 302 Found\nLocation: /login\n"
	answer := func(headers string) string {
		return "HTTP/1.1 200 OK\nServer: Apache\n" + headers + "\n\n<title>Home</title>"
	}
	for name, tc := range map[string]struct {
		one, two, key string
		same          bool
	}{
		"Varnish":                 {"X-Varnish: 2", "X-Varnish: 32770", "varnish", true},
		"Varnish, from its store": {"X-Varnish: 5 3", "X-Varnish: 98311 32771", "varnish", true},
		"Kong": {
			"X-Kong-Upstream-Latency: 0\nX-Kong-Proxy-Latency: 1\nVia: 1.1 kong/3.9.5\nX-Kong-Request-Id: 48657a68f6032102bea56222dae0ad35",
			"X-Kong-Upstream-Latency: 412\nX-Kong-Proxy-Latency: 12\nVia: 1.1 kong/3.9.5\nX-Kong-Request-Id: 0123456789abcdef0123456789abcdef", "kong", true,
		},
		"Envoy":                  {"x-envoy-upstream-service-time: 1", "x-envoy-upstream-service-time: 87", "envoy", true},
		"something else changed": {"X-Varnish: 2\nX-Powered-By: 1", "X-Varnish: 2\nX-Powered-By: 2", "varnish", false},
	} {
		for _, redirected := range []bool{false, true} {
			scan := func(headers string) *enrichv1.Service {
				first, last := answer(headers), ""
				if redirected {
					first, last = moved+headers+"\n\n", answer(headers)
				}
				web := &site{scheme: "http", to: netip.MustParseAddrPort("192.0.2.10:80"), open: func(context.Context, string) (net.Conn, error) {
					return &canned{r: strings.NewReader(last)}, nil
				}}
				s, err := web.browse(t.Context(), &canned{r: strings.NewReader(first)})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			one, two := scan(tc.one), scan(tc.two)
			if proto.Equal(one, two) != tc.same {
				t.Errorf("%s, redirected %t: the same is %t, want %t:\n%s\n%s", name, redirected, !tc.same, tc.same, one, two)
			}
			for _, s := range []*enrichv1.Service{one, two} {
				if p := proxies.Of(s); p.Key != tc.key || redirected == (s.GetHttp().FinalProxyHeaders == nil) || p.Behind() != (tc.key != "envoy") {
					t.Errorf("%s, redirected %t: got %+v", name, redirected, p)
				}
			}
		}
	}
}
