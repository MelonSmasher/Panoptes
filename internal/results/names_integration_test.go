//go:build integration

package results

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// lookedUp says what reverse DNS had for an address, and when.
func (w *world) lookedUp(ip string, at time.Time, names ...string) {
	w.t.Helper()
	w.exec(`UPDATE bindings SET lookups = lookups || jsonb_build_object('reporter', 'east', 'at', $2::timestamptz, 'names', $3::text[]) WHERE org_id = 'acme' AND ip = $1::inet AND closed_at IS NULL`, ip, at, names)
}

// siteOf is a web server's answer to a name, with a certificate of its own. hash is any number.
func siteOf(name, title string, hash byte) *enrichv1.Service {
	return &enrichv1.Service{
		Protocol: "http", Product: "nginx", Version: "1.20.0", Cpes: []string{"cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"}, AskedAs: name,
		Data: "HTTP/1.1 200 OK\nServer: nginx/1.20.0\nVia: 1.1 Caddy", Http: &enrichv1.Http{Status: 200, Title: &title},
		Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: name, SubjectAltNames: []string{"*.example.com", "alt-" + name}, Sha1: slices.Repeat([]byte{hash}, 20), Sha256: slices.Repeat([]byte{hash}, 32)}},
	}
}

func turnsAway() *enrichv1.Service { return &enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{}} }

func TestIntegrationNamesOfAnAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'one', 'DHCP 1', 'lan'), ('acme', 'lab', 'DHCP 2', 'lab')`)
	for i, d := range []string{"web", "short", "leased", "plc", "new", "many"} {
		w.device(d)
		w.bind(d, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
		w.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1::macaddr, 'lan', $2)`, fmt.Sprintf("00:00:5e:00:53:%02x", i), d)
	}
	w.lookedUp("192.0.2.10", w.now.Add(-time.Hour), "Web.Example.com.")
	w.lookedUp("192.0.2.10", w.now.Add(-48*time.Hour), "was.example.com")
	w.lookedUp("192.0.2.11", w.now, "gitlab", "*.example.com", "192.0.2.11")
	w.lookedUp("192.0.2.13", w.now, "plc.example.com")
	w.lookedUp("192.0.2.14", w.now, "new.example.com")
	w.lookedUp("192.0.2.15", w.now, "a.example.com", "b.example.com", "c.example.com", "d.example.com")
	lease := func(server, ip, mac, name, state string, until time.Time) {
		w.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, name, state, until_at) VALUES ('acme', $1, $2::inet, $3::macaddr, $4, $5, $6)`, server, ip, mac, name, state, until)
	}
	lease("one", "192.0.2.10", "00:00:5e:00:53:00", "lease.example.com", "active", w.now.Add(time.Hour))
	lease("one", "192.0.2.12", "00:00:5e:00:53:02", "leased.example.com", "active", w.now.Add(24*time.Hour))
	lease("lab", "192.0.2.12", "00:00:5e:00:53:02", "lab.example.com", "active", w.now.Add(time.Hour))
	lease("one", "192.0.2.11", "00:00:5e:00:53:02", "other.example.com", "active", w.now.Add(time.Hour)) // another device's
	lease("one", "192.0.2.14", "00:00:5e:00:53:04", "over.example.com", "active", w.now.Add(-time.Hour))
	w.classified("web", "short", "leased", "plc", "many")
	w.announces("plc", "lan", "_http._tcp", "a", 502)

	names := func(device string) []string {
		t.Helper()
		j := w.ask(device, "lan")
		if err := contract.CheckJob(j); err != nil {
			t.Errorf("no worker takes the job for %s: %v", device, err)
		}
		return j.GetTargets()[0].GetNames()
	}
	for device, want := range map[string][]string{
		"web": {"web.example.com", "was.example.com", "lease.example.com"}, "short": nil, "leased": {"leased.example.com"}, "plc": nil,
		"new":  nil, // nobody has classified it
		"many": {"a.example.com", "b.example.com", "c.example.com"},
	} {
		if got := names(device); !slices.Equal(got, want) {
			t.Errorf("%s may be asked as %q, want %q", device, got, want)
		}
	}

	// What got an answer comes first from then on, and the certificate's names last.
	w.step(time.Hour)
	w.lookedUp("192.0.2.12", w.now, "shop.example.com")
	w.classified("leased")
	j := w.ask("leased", "lan")
	w.exec(`UPDATE bindings SET lookups = '[]' WHERE ip = '192.0.2.12'`)
	w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{443: siteOf("shop.example.com", "Shop", 1)}, nil, nil))
	w.step(time.Hour)
	w.classified("leased")
	if got := names("leased"); !slices.Equal(got, []string{"shop.example.com", "leased.example.com", "alt-shop.example.com"}) {
		t.Errorf("afterwards, it may be asked as %q", got)
	}
}

// A directory has the names of its computers, and DNS has said where those are. That's after reverse DNS, and before a lease.
func TestIntegrationNamesFromADirectory(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'one', 'DHCP 1', 'lan')`)
	w.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled, last_read_at) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true, $1)`, w.now)
	computer := func(name string, asked time.Time, ips ...string) {
		w.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, dn, dns_host_name, cn, disabled, first_read_at, last_read_at, dns_ips, dns_asked_at)
			VALUES ('acme', 'ad', $1, $1, $1, $1, false, $2, $2, $3::text[]::inet[], $4)`, name, w.now, ips, asked)
	}
	for i, d := range []string{"files", "all", "gone", "off", "old", "twice", "short"} {
		w.device(d)
		w.bind(d, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
		w.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1::macaddr, 'lan', $2)`, fmt.Sprintf("00:00:5e:00:53:%02x", i), d)
	}
	computer("Files.example.com", w.now, "192.0.2.10", "198.51.100.10")
	computer("all.example.com", w.now, "192.0.2.11")
	computer("gone.example.com", w.now, "192.0.2.12")
	computer("off.example.com", w.now, "192.0.2.13")
	computer("old.example.com", w.now.Add(-30*24*time.Hour), "192.0.2.14")
	computer("twice.example.com", w.now, "192.0.2.15")
	computer("short", w.now, "192.0.2.16")
	computer("elsewhere.example.com", w.now, "192.0.2.200")
	w.exec(`UPDATE directory_computers SET gone_at = $1 WHERE object_id = 'gone.example.com'`, w.now)
	w.exec(`UPDATE directory_computers SET disabled = true WHERE object_id = 'off.example.com'`)
	w.device("other")
	w.bind("other", "lab", "192.0.2.15") // the same address in another network, and nobody knows which of the two is meant
	w.lookedUp("192.0.2.11", w.now.Add(-time.Hour), "reverse.example.com")
	w.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, name, state) VALUES ('acme', 'one', '192.0.2.11', '00:00:5e:00:53:01', 'lease.example.com', 'active')`)
	devices := []string{"files", "all", "gone", "off", "old", "twice", "short"}
	w.classified(devices...)
	for _, d := range devices {
		want := map[string][]string{"files": {"files.example.com"}, "all": {"reverse.example.com", "all.example.com", "lease.example.com"}}[d]
		if got := w.ask(d, "lan").GetTargets()[0].GetNames(); !slices.Equal(got, want) {
			t.Errorf("%s may be asked as %q, want %q", d, got, want)
		}
	}
}

// A site that's found by its name was there before, so it's no news. What a name got stays while nobody can ask by it.
func TestIntegrationASiteByItsName(t *testing.T) {
	t.Parallel()
	const a, b = "a.example.com", "b.example.com"
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	// look applies what a scan has found. Without names, the device waits for the classifier, so that the job has none.
	look := func(s *enrichv1.Service, names bool) {
		t.Helper()
		w.exec(`DELETE FROM vuln_news`)
		w.exec(`DELETE FROM vuln_queue`)
		if w.classified("web"); !names {
			w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'web', false)`)
		}
		j := w.ask("web", "lan")
		if got := len(j.GetTargets()[0].GetNames()) > 0; got != names {
			t.Fatalf("the job has the names %q", j.GetTargets()[0].GetNames())
		}
		w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{443: s}, nil, nil))
		w.step(24 * time.Hour)
	}
	stored := func() (s *enrichv1.Service, kept int) {
		t.Helper()
		var raw []byte
		if err := w.pool.QueryRow(t.Context(), `SELECT service, kept_looks FROM active_services`).Scan(&raw, &kept); err != nil {
			t.Fatal(err)
		}
		s = &enrichv1.Service{}
		if err := proto.Unmarshal(raw, s); err != nil {
			t.Fatal(err)
		}
		return s, kept
	}
	is := func(when, as, title string) {
		t.Helper()
		if s, _ := stored(); s.GetAskedAs() != as || s.GetHttp().GetTitle() != title {
			t.Errorf("%s, there's %q by the name %q, want %q by %q", when, s.GetHttp().GetTitle(), s.GetAskedAs(), title, as)
		}
	}
	quiet := func(when string) {
		t.Helper()
		for _, typ := range []string{"service.cert_changed", "service.page_changed"} {
			if list := w.told("web", typ); len(list) > 0 {
				t.Errorf("%s, people hear %v", when, list)
			}
		}
		w.want(when+", the news", `SELECT what FROM vuln_news`)
		w.want(when+", the queue", `SELECT device_id, renewed FROM vuln_queue`, "web true")
	}

	w.lookedUp("192.0.2.10", w.now, a, b)
	look(turnsAway(), true)
	is("at first", "", "")
	look(siteOf(a, "A", 1), true)
	is("by its name", a, "A")
	quiet("by its name")
	w.want("what it was before", `SELECT protocol, end_reason FROM active_service_history`, "ssl changed")

	// Nobody can ask for a while.
	for range unaskedLooks {
		look(turnsAway(), false)
		is("while nobody asks", a, "A")
	}
	if _, kept := stored(); kept != unaskedLooks {
		t.Errorf("it's kept for %d looks", kept)
	}
	look(turnsAway(), false)
	is("after too long", "", "")

	look(siteOf(a, "A", 1), true)
	unfinished := turnsAway()
	unfinished.Unfinished = true
	look(unfinished, true)
	is("without time for the name", a, "A")
	look(siteOf(b, "B", 2), true)
	look(siteOf(b, "B", 2), true)
	is("another site", b, "B")
	// That the name before gets nothing any more goes into the digest.
	for _, typ := range []string{"service.cert_changed", "service.page_changed"} {
		if list := w.told("web", typ); len(list) != 1 || outbox.WhyQuiet(list[0]) != eventsv1.QuietReason_QUIET_REASON_OTHER_SITE {
			t.Errorf("for another site, people hear %v", list)
		}
	}
	w.exec(`DELETE FROM events`)
	look(turnsAway(), true)
	is("it doesn't know the name any more", "", "")

	// The same site with another certificate is news, and so is another page.
	look(siteOf(b, "B", 2), true)
	look(siteOf(b, "New", 3), true)
	look(siteOf(b, "New", 3), true)
	if c, p := w.told("web", "service.cert_changed"), w.told("web", "service.page_changed"); len(c) != 1 || len(p) != 1 {
		t.Errorf("for a new certificate and page, people hear %v and %v", c, p)
	}

	// So it is if the port has something for everybody all of a sudden: that can be another machine.
	everybody := siteOf("", "Everybody", 4)
	everybody.Ssl.Cert.SubjectCn = "other.example.com"
	look(everybody, true)
	look(everybody, true)
	if c, p := w.told("web", "service.cert_changed"), w.told("web", "service.page_changed"); len(c) != 2 || len(p) != 2 {
		t.Errorf("for something else that answers everybody, people hear %v and %v", c, p)
	}
	// It doesn't get around that by turning everybody away for once.
	look(turnsAway(), true)
	look(siteOf(b, "New", 5), true)
	look(siteOf(b, "New", 6), true)
	look(turnsAway(), true)
	look(siteOf(b, "New", 7), true)
	if c := w.told("web", "service.cert_changed"); len(c) != 5 {
		t.Errorf("for each new certificate of the same site, people hear %v", c)
	}
}

// Before workers said that a server hangs up, there was just nothing on its port. An update of Panoptes finds its site, and
// that's no news of the device. A port that has only just opened is.
func TestIntegrationASiteOfAServerThatHungUp(t *testing.T) {
	t.Parallel()
	const name = "a.example.com"
	for what, tc := range map[string]struct {
		before *enrichv1.Service
		port   uint16
		early  bool // the first part comes before anybody has asked by name
		quiet  bool
	}{
		"nothing was known":          {&enrichv1.Service{}, 443, false, true},
		"it hangs up":                {&enrichv1.Service{HangsUp: true}, 443, false, true},
		"nothing, and an early part": {&enrichv1.Service{}, 443, true, true},
		"a refusal, and one":         {turnsAway(), 443, true, true},
		"a silent port elsewhere":    {&enrichv1.Service{}, 9443, false, false},
		"a new port":                 {nil, 443, true, false},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.device("web")
			w.bind("web", "lan", "192.0.2.10")
			w.lookedUp("192.0.2.10", w.now, name)
			w.classified("web")
			first := map[uint16]*enrichv1.Service{22: ssh("9.6")}
			if tc.before != nil {
				first[tc.port] = tc.before
			}
			w.apply(w.found(w.ask("web", "lan"), 0, complete, first, nil, nil))
			w.step(24 * time.Hour)
			w.classified("web")
			w.exec(`DELETE FROM vuln_news`)
			w.exec(`DELETE FROM vuln_queue`)
			j := w.ask("web", "lan")
			if tc.early {
				early := turnsAway()
				early.Unfinished = true
				w.apply(w.found(j, 0, more, map[uint16]*enrichv1.Service{tc.port: early}, nil, nil))
			}
			w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{tc.port: siteOf(name, "A", 1), 22: ssh("9.6")}, nil, nil))
			place := fmt.Sprintf("lan 192.0.2.10 tcp %d", tc.port)
			if tc.quiet {
				w.want("the news", `SELECT what FROM vuln_news`)
				w.want("the queue", `SELECT device_id, renewed FROM vuln_queue`, "web true")
			} else {
				w.want("the news", `SELECT what FROM vuln_news`, place)
			}
		})
	}
}
