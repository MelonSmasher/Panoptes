//go:build integration

package devices

import (
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// What a device answers for others with is stored with its other facts, and where that shows.
func TestIntegrationReverseProxy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	page := func(port uint32, head, html string) *enrichv1.Service {
		return &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: port, Protocol: "http", Data: head, Http: &enrichv1.Http{Html: html}}
	}
	w.device("proxy", 5, "")
	w.service("proxy", 5, page(80, "HTTP/1.1 200 OK\nServer: Apache\nX-Varnish: 2", ""))
	if got, want := w.facts("proxy"), "reverse_proxy varnish (port)"; got != want {
		t.Errorf("it's %s, want %s", got, want)
	}
	if n := w.count(`SELECT count(*) FROM device_facts WHERE fact = 'reverse_proxy' AND place ->> 'port' = '80' AND rule = 'varnish-header' AND NOT probably`); n != 1 {
		t.Errorf("%d facts say where that shows", n)
	}

	to, unknown := "https://proxy.example.com/", page(443, "HTTP/1.1 404 Not Found", "404 page not found\n")
	redirect := page(80, "HTTP/1.1 301 Moved Permanently", "Moved Permanently")
	redirect.Http.Status, redirect.Http.Location, unknown.Http.Status, unknown.Ssl = 301, &to, 404, &enrichv1.Ssl{}
	w.device("tidy", 6, "")
	w.service("tidy", 6, redirect)
	if got := w.facts("tidy"); got != "" {
		t.Errorf("one port alone makes it %s", got)
	}
	w.service("tidy", 6, unknown)
	if got, want := w.facts("tidy"), "reverse_proxy traefik? (port)"; got != want {
		t.Errorf("with both ports, it's %s, want %s", got, want)
	}
}
