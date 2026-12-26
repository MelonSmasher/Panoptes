package devices

import (
	"fmt"
	"strings"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
)

// addService appends without sorting on every call; evidence() sorts e.MDNS once after the loop.
func TestAddServiceDoesNotSortEveryCall(t *testing.T) {
	t.Parallel()
	var e classify.Evidence
	var mdnsData strings.Builder
	for i := 500; i > 0; i-- {
		fmt.Fprintf(&mdnsData, "_svc-%03d._tcp\n", i)
	}
	addService(&e, &enrichv1.Service{Port: 5353, Protocol: "mdns", Data: mdnsData.String()}, classify.Origin{})
	if len(e.MDNS) != 500 || e.MDNS[0].Service != "_svc-500._tcp" {
		t.Fatalf("addService sorted inside the loop: len=%d first=%q", len(e.MDNS), e.MDNS[0].Service)
	}
	start := time.Now()
	for i := range 1000 {
		addService(&e, &enrichv1.Service{Port: uint32(1000 + i), Protocol: "http", Http: &enrichv1.Http{Title: protoString("Example")}}, classify.Origin{})
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("adding 1000 services took %s, want under 500ms", took)
	}
}

func protoString(s string) *string { return &s }

// Directional override and isolate controls are dropped before device strings are stored.
func TestPrintableDropsBidi(t *testing.T) {
	t.Parallel()
	if got := printable("Acme\u202eCorp\u2066Model\u2069\u200f1"); got != "AcmeCorpModel1" {
		t.Errorf("printable kept directional controls: %q", got)
	}
}

// What a proxy surely passes on says nothing about the device. With a web server that only could, it's "probably", as before.
func TestAnswersThroughAProxy(t *testing.T) {
	t.Parallel()
	about := []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Maker: "Example Home", Model: "EX-1"}}
	banner := func(line string) string { return "HTTP/1.1 200 OK\n" + line }
	for name, tc := range map[string]struct {
		s                *enrichv1.Service
		answers          int
		proxied, behinds bool
	}{
		"its own":              {&enrichv1.Service{Protocol: "http", Product: "lighttpd", About: about}, 1, false, false},
		"nginx":                {&enrichv1.Service{Protocol: "http", Product: "nginx", About: about}, 1, true, false},
		"Traefik by name":      {&enrichv1.Service{Protocol: "http", Product: "Traefik", About: about}, 1, true, false},
		"HAProxy by name":      {&enrichv1.Service{Protocol: "http", Product: "HAProxy", About: about}, 1, true, false},
		"Varnish by name":      {&enrichv1.Service{Protocol: "http", Product: "Varnish", About: about}, 1, true, false},
		"Envoy, as VMware has": {&enrichv1.Service{Protocol: "http", Product: "Envoy", Data: banner("x-envoy-upstream-service-time: 3"), About: about}, 1, true, false},
		"Varnish":              {&enrichv1.Service{Protocol: "http", Product: "Apache httpd", Data: banner("X-Varnish: 2"), About: about}, 0, false, true},
		"Traefik": {&enrichv1.Service{Protocol: "http", Product: "Apache httpd", About: about,
			Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "TRAEFIK DEFAULT CERT"}}}, 0, false, true},
	} {
		var e classify.Evidence
		addService(&e, tc.s, classify.Origin{})
		if len(e.Answers) != tc.answers || len(e.Answers) > 0 && e.Answers[0].Proxied != tc.proxied || e.Services[0].Behind != tc.behinds {
			t.Errorf("%s: %+v, and what's on the port is behind it: %t", name, e.Answers, e.Services[0].Behind)
		}
	}
}

func TestTidyTraefikNeedsTheSameAddress(t *testing.T) {
	t.Parallel()
	var e classify.Evidence
	seen := halves{}
	for _, c := range []clue{{Space: "lan", IP: "192.0.2.1", Transport: "tcp"}, {Space: "guest", IP: "192.0.2.2", Transport: "tcp"}} {
		addProxy(&e, seen, nil, proxies.Redirects, c, classify.Origin{})
	}
	c := clue{Space: "lan", IP: "192.0.2.2", Port: 443, Transport: "tcp"}
	addProxy(&e, seen, nil, proxies.KnowsNoName, c, classify.Origin{})
	if len(e.Proxies) != 0 {
		t.Fatalf("two different addresses gave %v", e.Proxies)
	}
	c.Port = 80
	addProxy(&e, seen, nil, proxies.Redirects, c, classify.Origin{})
	if len(e.Proxies) != 1 || e.Proxies[0].Sign != proxies.TidyTraefik {
		t.Errorf("the same address gave %v", e.Proxies)
	}
}

// A redirect to HTTPS by Caddy and a port that wants a name only say something together, at one address, whichever comes first.
func TestACaddyWithoutANameTakesTwoPorts(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		first, second proxies.Half
		ip            string // of the second port
		want          string
	}{
		"the redirect first":     {proxies.CaddyRedirects, proxies.WantsName, "192.0.2.1", proxies.NamelessCaddy},
		"the redirect last":      {proxies.WantsName, proxies.CaddyRedirects, "192.0.2.1", proxies.NamelessCaddy},
		"another address":        {proxies.CaddyRedirects, proxies.WantsName, "192.0.2.2", ""},
		"another one's redirect": {proxies.Redirects, proxies.WantsName, "192.0.2.1", ""},
	} {
		var e classify.Evidence
		seen := halves{}
		addProxy(&e, seen, nil, tc.first, clue{Space: "lan", IP: "192.0.2.1", Transport: "tcp"}, classify.Origin{})
		addProxy(&e, seen, nil, tc.second, clue{Space: "lan", IP: tc.ip, Transport: "tcp"}, classify.Origin{})
		got := ""
		if len(e.Proxies) == 1 {
			got = e.Proxies[0].Sign
		}
		if got != tc.want || len(e.Proxies) > 1 {
			t.Errorf("%s: %+v, want %q", name, e.Proxies, tc.want)
		}
	}
}
