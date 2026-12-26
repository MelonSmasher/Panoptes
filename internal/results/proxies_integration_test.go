//go:build integration

package results

import (
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// Somebody puts a proxy in front of a web server, and takes it away again. The software is the same each time, but it's compared
// with vulnerabilities again.
func TestIntegrationAProxyInFront(t *testing.T) {
	t.Parallel()
	for _, onlyOS := range []bool{true, false} {
		t.Run(map[bool]string{true: "system only", false: "software"}[onlyOS], func(t *testing.T) {
			proxyInFront(t, onlyOS)
		})
	}
}

func proxyInFront(t *testing.T, onlyOS bool) {
	t.Helper()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	const queue = `SELECT device_id, rematch, baseline FROM vuln_queue`
	for _, step := range []struct {
		what, header string
		again        bool
	}{
		{"at first", "", true}, {"the same", "", false}, {"a proxy in front", "\nX-Varnish: 2", true}, {"the same proxy", "\nX-Varnish: 7", false}, {"without it", "", true},
	} {
		w.exec(`DELETE FROM vuln_queue`)
		w.exec(`DELETE FROM vuln_news`)
		s := &enrichv1.Service{
			Protocol: "http", Product: "Apache httpd", Version: "2.4.72", Cpes: []string{"cpe:2.3:a:apache:http_server:2.4.72:*:*:*:*:*:*:*"},
			Data: "HTTP/1.1 200 OK\nServer: Apache/2.4.72" + step.header, Http: &enrichv1.Http{Status: 200},
		}
		if onlyOS {
			s.Product, s.Version, s.Cpes, s.Os = "", "", nil, "Debian"
		}
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
		if step.again {
			w.want(step.what, queue, "d1 true false")
			w.want(step.what+", the news", `SELECT device_id, what FROM vuln_news`, "d1 lan 192.0.2.10 tcp 80")
		} else {
			w.want(step.what, queue)
		}
		w.step(24 * time.Hour)
	}
}

// Somebody turns HTTP/2 on, and off again. Some vulnerabilities only matter with it.
func TestIntegrationHTTP2IsTurnedOn(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	const queue = `SELECT device_id, rematch, baseline FROM vuln_queue`
	for _, step := range []struct {
		what  string
		alpn  []string
		again bool
	}{
		{"at first", nil, true}, {"the same", nil, false}, {"something older", []string{"http/1.1"}, false}, {"it's on", []string{"h2"}, true},
		{"it still is", []string{"h2"}, false}, {"it's off", []string{"http/1.1"}, true},
	} {
		w.exec(`DELETE FROM vuln_queue`)
		w.exec(`DELETE FROM vuln_news`)
		s := &enrichv1.Service{
			Protocol: "http", Product: "nginx", Version: "1.20.0", Cpes: []string{"cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"},
			Data: "HTTP/1.1 200 OK\nServer: nginx/1.20.0", Http: &enrichv1.Http{Status: 200}, Ssl: &enrichv1.Ssl{Versions: []string{"tlsv1.3"}, Alpn: step.alpn},
		}
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: s}, nil, nil))
		if step.again {
			w.want(step.what, queue, "d1 true false")
		} else {
			w.want(step.what, queue)
		}
		w.step(24 * time.Hour)
	}
}

func TestADatabaseBehindAProxy(t *testing.T) {
	t.Parallel()
	usual := func() (bool, error) { return true, nil }
	for _, behind := range []bool{false, true} {
		s := &enrichv1.Service{Port: 9200, Protocol: "http", Product: "Elastic", Access: enrichv1.Access_ACCESS_OPEN, Data: "HTTP/1.1 200 OK"}
		if behind {
			s.Data += "\nVia: 1.1 Caddy"
		}
		list, err := notable("lan", nil, eventsv1.Transport_TRANSPORT_TCP, nil, s, false, usual)
		if err != nil || len(list) != 1 {
			t.Fatalf("there are %d events: %v", len(list), err)
		}
		ev := &eventsv1.Event{}
		list[0](ev)
		if d := ev.GetServiceDatabaseOpen(); d.GetProtocol() != "elasticsearch" || d.GetPassedOn() != behind {
			t.Errorf("behind a proxy, %t: %v", behind, d)
		}
	}
}
