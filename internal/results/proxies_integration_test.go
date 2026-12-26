//go:build integration

package results

import (
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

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
			// Whatever a complete scan finds is compared once more, for when the device is gone. That's quiet, and no news.
			w.want(step.what, queue, "d1 true true")
			w.want(step.what+", the news", `SELECT device_id, what FROM vuln_news`)
		}
		w.step(24 * time.Hour)
	}
}

// The machine behind a proxy is off, and the proxy says so itself. What the machine said before isn't about the proxy.
func TestIntegrationTheMachineBehindIsOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	const device, application = enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION
	for _, step := range []struct {
		what, header string
		status       uint32
		says         bool
		want         []enrichv1.AboutSubject
	}{
		{"the machine", "\nVia: 1.1 Caddy", 200, true, []enrichv1.AboutSubject{device, application}},
		{"its own error, passed on", "\nVia: 1.1 Caddy", 500, false, []enrichv1.AboutSubject{device, application}},
		{"the proxy's own error", "\nServer: Caddy", 502, false, []enrichv1.AboutSubject{application}},
		{"the machine again", "\nVia: 1.1 Caddy", 200, true, []enrichv1.AboutSubject{device, application}},
		// Without a proxy, an error doesn't make anybody forget it.
		{"no proxy", "", 200, true, []enrichv1.AboutSubject{device, application}},
		{"an error without a proxy", "", 502, false, []enrichv1.AboutSubject{device, application}},
	} {
		s := &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK" + step.header, Http: &enrichv1.Http{Status: step.status}}
		if step.says {
			s.About = []*enrichv1.About{
				{Subject: device, Rule: "machine", Revision: 1, Name: "Machine", SerialNumber: "EX-1", ObservedAt: timestamppb.New(w.now)},
				{Subject: application, Rule: "app", Revision: 1, Name: "App", ObservedAt: timestamppb.New(w.now)},
			}
		}
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
		var raw []byte
		if err := w.pool.QueryRow(t.Context(), `SELECT service FROM active_services`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		kept := &enrichv1.Service{}
		if err := proto.Unmarshal(raw, kept); err != nil {
			t.Fatal(err)
		}
		var got []enrichv1.AboutSubject
		for _, a := range kept.GetAbout() {
			got = append(got, a.GetSubject())
		}
		if !slices.Equal(got, step.want) {
			t.Errorf("%s: it's about %v, want %v", step.what, got, step.want)
		}
		w.step(time.Hour)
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
			w.want(step.what, queue, "d1 true true") // see above
		}
		w.step(24 * time.Hour)
	}
}

// Somebody updates what's behind the same version of SSH, or changes what it offers.
func TestIntegrationSSHOffersSomethingElse(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	const queue = `SELECT device_id, rematch, baseline FROM vuln_queue`
	for _, step := range []struct {
		what, kex, cipher string
		again             bool
	}{
		{"at first", "curve25519-sha256", "chacha20-poly1305@openssh.com", true}, {"the same", "curve25519-sha256", "chacha20-poly1305@openssh.com", false},
		{"keys in another way", "ecdh-sha2-nistp256", "chacha20-poly1305@openssh.com", false}, {"it's prevented", "kex-strict-s-v00@openssh.com", "chacha20-poly1305@openssh.com", true},
		{"no cipher that's open to it", "kex-strict-s-v00@openssh.com", "aes128-ctr", false}, {"GSSAPI is on", "gss-group14-sha256-abc", "aes128-ctr", true},
	} {
		w.exec(`DELETE FROM vuln_queue`)
		w.exec(`DELETE FROM vuln_news`)
		s := &enrichv1.Service{Protocol: "ssh", Product: "OpenSSH", Version: "8.4", Cpes: []string{"cpe:2.3:a:openbsd:openssh:8.4:*:*:*:*:*:*:*"}, Data: "SSH-2.0-OpenSSH_8.4",
			Ssh: &enrichv1.Ssh{KexAlgorithms: []string{step.kex}, Ciphers: []string{step.cipher}, Macs: []string{"hmac-sha2-256"}}}
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: s}, nil, nil))
		if step.again {
			w.want(step.what, queue, "d1 true false")
		} else {
			w.want(step.what, queue, "d1 true true") // see above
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
