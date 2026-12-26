//go:build integration

package vulns

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// byName says what a device has by name: the software with its ports, and the CVEs in their order. The exploited
// ones have a "!".
func (w *world) byName(device string) []string {
	w.t.Helper()
	list, err := NamedFor(w.ctx, w.pool, "acme", device, w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, s := range list {
		var ids []string
		for _, c := range s.CVEs {
			id := strings.TrimPrefix(c.ID, "CVE-2024-")
			if c.Exploited != nil {
				id += "!"
			}
			ids = append(ids, id)
		}
		out = append(out, fmt.Sprintf("%s %q on %v: %d, %d exploited: %s", s.Product, s.Version, s.Ports, s.Total, s.Exploited, strings.Join(ids, " ")))
	}
	return out
}

// named makes a CVE that only names a product, and says something about its versions that nobody can compare.
func (w *world) named(id, product, severity string) feed.CVE {
	c := w.record(id, "", "", severity)
	c.Status, c.Named = "Received", []vendor.Named{{Vendor: "example", Product: product, Says: "before build 7"}}
	return c
}

// What nobody can compare is on the device's page, and nowhere else.
func TestIntegrationByName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.device("d2")
	w.bind("d2", "192.0.2.2")
	w.serve("192.0.2.1", 443, w.long(), "", "server:1.4")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.serve("192.0.2.1", 8080, w.long(), "", "server:*")
	w.serve("192.0.2.2", 22, w.long(), "", "tool:3.0")
	w.want("before there's any data", w.byName("d1"))

	old := w.record("CVE-2024-0009", "server", "1.0", "critical")
	old.Published = w.now.Add(-newFor - time.Hour)
	w.load(w.named("CVE-2024-0001", "server", "medium"), w.named("CVE-2024-0002", "server", "high"), w.named("CVE-2024-0003", "library", "critical"),
		w.record("CVE-2024-0004", "server", "1.0", "critical"), old)
	w.drain()
	known := `server "1.4" on [80 443]: 2, 0 exploited: 0002 0001`
	w.want("a device with both", w.byName("d1"), known, `server "" on [8080]: 3, 0 exploited: 0004 0002 0001`)
	w.want("one with something else", w.byName("d2"))
	w.want("somebody else's device", w.byName("d3"))
	w.want("the matches", w.lines(matches))
	list, err := NamedFor(w.ctx, w.pool, "acme", "d1", w.now)
	if err != nil {
		t.Fatal(err)
	}
	if c := list[0].CVEs[0]; c.Says != "before build 7" || c.Severity != "high" || c.CVSS == nil || *c.CVSS != 7.5 || c.Description != "Example" || !c.Published.Equal(w.now) {
		t.Errorf("the worst one is %+v", c)
	}

	// Attackers use one. That's the first one from then on. It's the first list of these, so it goes into a digest.
	w.kev("CVE-2024-0001")
	w.want("the events about one that's exploited", w.drain(), "d1 vuln.named new_data CVE-2024-0001")
	known = `server "1.4" on [80 443]: 2, 1 exploited: 0001! 0002`
	w.want("with one that's exploited", w.byName("d1"), known, `server "" on [8080]: 3, 1 exploited: 0001! 0004 0002`)

	// On one port, on the other one too, and then everywhere.
	suppress := func(cve string, port int) {
		t.Helper()
		if _, err := w.suppress(Suppression{DeviceID: "d1", CVE: cve, Port: port}); err != nil {
			t.Fatal(err)
		}
	}
	suppress("CVE-2024-0002", 443)
	w.want("suppressed on one port", w.byName("d1")[:1], known)
	if list, err = NamedFor(w.ctx, w.pool, "acme", "d1", w.now); err != nil || !slices.Equal(list[0].CVEs[0].OpenPorts, []int{80, 443}) || !slices.Equal(list[0].CVEs[1].OpenPorts, []int{80}) {
		t.Errorf("the open ports of %+v, %v", list[0].CVEs, err)
	}
	suppress("CVE-2024-0002", 80)
	known = `server "1.4" on [80 443]: 1, 1 exploited: 0001!`
	w.want("suppressed on both", w.byName("d1"), known, `server "" on [8080]: 3, 1 exploited: 0001! 0004 0002`)
	suppress("CVE-2024-0002", 0)
	w.want("suppressed everywhere", w.byName("d1"), known, `server "" on [8080]: 2, 1 exploited: 0001! 0004`)
	w.drain()

	// The vendor says it clearly by now, the NVD has looked into it, or it was none.
	w.step(time.Hour)
	w.load(vendorSays(w.record("CVE-2024-0001", "", "", "medium"), "server", "1.5", false), w.named("CVE-2024-0005", "server", "low"), w.named("CVE-2024-0006", "server", "low"))
	w.drain()
	w.want("the match that came of it", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 likely", "192.0.2.1:443 CVE-2024-0001 likely")
	w.want("without that one", w.byName("d1")[:1], `server "1.4" on [80 443]: 2, 0 exploited: 0006 0005`)
	w.step(time.Hour)
	rejected := w.record("CVE-2024-0005", "", "", "low")
	rejected.Status = feed.Rejected
	w.load(rejected, w.record("CVE-2024-0006", "server", "1.0", "low"))
	w.want("the names that are left", w.lines(`SELECT cve_id, says FROM vuln_cve_named WHERE product = 'server'`), "CVE-2024-0002 before build 7")
	w.drain()

	// It doesn't stay forever, unless attackers use it.
	w.load(w.named("CVE-2024-0007", "tool", "low"), w.named("CVE-2024-0008", "tool", "low"))
	w.kev("CVE-2024-0008")
	w.drain()
	w.step(namedFor - time.Hour)
	w.want("almost half a year later", w.byName("d2"), `tool "3.0" on [22]: 2, 1 exploited: 0008! 0007`)
	w.want("what's old for software without a version", w.byName("d1"))
	w.step(2 * time.Hour)
	w.want("after half a year", w.byName("d2"), `tool "3.0" on [22]: 1, 1 exploited: 0008!`)
}

// If attackers use one that nobody can tell, people hear of it once. That's all, also when it turns out to be true.
func TestIntegrationExploitedByName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999") // the first list is a quiet baseline, the next one is news
	for i, software := range []string{"server:1.4", "server:*", "tool:3.0", "server:1.4"} {
		id, ip := fmt.Sprintf("d%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)
		w.device(id)
		w.bind(id, ip)
		w.serve(ip, 443, w.long(), "", software)
	}
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.load(w.named("CVE-2024-0001", "server", "high"), w.named("CVE-2024-0002", "server", "critical"), w.record("CVE-2024-0003", "server", "2.0", "high"))
	w.drain()
	if _, err := w.suppress(Suppression{DeviceID: "d4", CVE: "CVE-2024-0001"}); err != nil {
		t.Fatal(err)
	}
	w.want("nobody uses any", w.drain())

	// d2 doesn't say its version, and d3 has something else.
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001")
	w.want("attackers use one", w.drain(), "d1 vuln.named false CVE-2024-0001")
	again := func(devices ...string) {
		t.Helper()
		w.step(time.Hour)
		for _, d := range devices {
			w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', $1, true, false)`, d)
		}
	}
	again("d1", "d2", "d3", "d4")
	w.want("once more", w.drain())
	w.kev("CVE-2024-9999")
	w.drain()
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001")
	w.want("it was taken off the list, and is back", w.drain())

	// The versions come, and this one is among them. Nobody hears of the same thing again, however likely it is to be exploited.
	w.epss(map[string]float32{"CVE-2024-0001": 0.9})
	w.want("the score of what's no match", w.drain())
	w.step(time.Hour)
	w.load(vendorSays(w.record("CVE-2024-0001", "", "", "high"), "server", "1.5", false))
	w.want("it turns out to be true", w.drain())
	w.want("the matches", w.lines(`SELECT DISTINCT host(ip), confidence FROM vuln_matches WHERE cve_id = 'CVE-2024-0001' ORDER BY 1`), "192.0.2.1 likely", "192.0.2.4 likely")
	again("d1")
	w.want("and once more", w.drain())
	w.step(24 * time.Hour)
	w.epss(map[string]float32{"CVE-2024-0001": 0.1})
	w.drain()
	w.step(24 * time.Hour)
	w.epss(map[string]float32{"CVE-2024-0001": 0.9})
	w.want("a score that crosses the line later is news of its own", w.drain(), "d1 vuln.epss false CVE-2024-0001")

	// One that's exploited already names the software from now on.
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001", "CVE-2024-0005")
	w.drain()
	w.load(w.named("CVE-2024-0005", "tool", "high"))
	w.want("a new name for one that's exploited", w.drain(), "d3 vuln.named false CVE-2024-0005")

	// Somebody connects a device with it.
	w.step(time.Hour)
	w.device("d5")
	w.arrives("d5", true)
	w.bind("d5", "192.0.2.5")
	w.serve("192.0.2.5", 22, w.now, "", "tool:3.0")
	w.want("a new device", w.drain(), "d5 vuln.named false CVE-2024-0005")
	w.device("d6")
	w.bind("d6", "192.0.2.6")
	w.serve("192.0.2.6", 22, w.now, "", "tool:3.0")
	w.want("one that was there all along", w.drain(), "d6 vuln.named true CVE-2024-0005")
}

// The version before already had the names, and told nobody. What was there on the day of the upgrade goes into a digest,
// whatever looks at the device first. What comes after that is an alert.
func TestIntegrationExploitedByNameBeforeTheUpgrade(t *testing.T) {
	t.Parallel()
	const before = 12 // match.Rules of the version that had the names first
	w := newWorld(t)
	w.kev("CVE-2024-9999")
	for i := range 2 {
		id, ip := fmt.Sprintf("d%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)
		w.device(id)
		w.bind(id, ip)
		w.serve(ip, 443, w.long(), "", "server:1.4")
	}
	w.load(w.named("CVE-2024-0001", "server", "high"))
	w.drain()
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001")
	// The version before was through with that, and nobody has heard of it.
	w.exec(`DELETE FROM vuln_queue`)
	w.exec(`DELETE FROM vuln_news`)
	w.exec(`UPDATE vuln_rules SET rules = $1`, before)
	w.want("what people have been told", w.lines(`SELECT cve_id FROM vuln_device_cves`))

	look := func() {
		t.Helper()
		w.step(24 * time.Hour)
		w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, false)`)
	}
	look()
	w.want("an ordinary look after the upgrade", w.drain(), "d1 vuln.named new_rules CVE-2024-0001", "d2 vuln.named new_rules CVE-2024-0001")
	look()
	w.want("the next one", w.drain())

	w.load(w.named("CVE-2024-0002", "server", "high"))
	w.want("another name", w.drain())
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001", "CVE-2024-0002")
	w.want("attackers use that one, too", w.drain(), "d1 vuln.named false CVE-2024-0002", "d2 vuln.named false CVE-2024-0002")
	look()
	w.want("and the look after that", w.drain())
}

// Once a device is away, what it was last known to run counts, on its page and for the alert. While it's there, that's only
// kept ready.
func TestIntegrationByNameWhileItsAway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999", "CVE-2024-0003")
	keep := func(device, ip string) {
		t.Helper()
		w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
			VALUES ('acme', $1, 'lan', 4, $2, false, ARRAY[$3::text::inet], true)`, device, w.now, ip)
		w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
			SELECT 'acme', $1, address_space_id, 4, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen
			FROM active_services WHERE ip = $2::text::inet`, device, ip)
	}
	w.load(w.named("CVE-2024-0001", "server", "high"), w.named("CVE-2024-0002", "server", "high"), w.named("CVE-2024-0003", "tool", "high"))
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "", "server:1.4")
	keep("d1", "192.0.2.1")
	w.want("nobody uses any", w.drain())
	w.device("d2")
	w.bind("d2", "192.0.2.2")
	w.serve("192.0.2.2", 22, w.now, "", "tool:3.0")
	keep("d2", "192.0.2.2")
	w.want("a first scan is one, although it's been kept", w.drain(), "d2 vuln.named true CVE-2024-0003")
	w.want("while it's there", w.byName("d1"), `server "1.4" on [443]: 2, 0 exploited: 0002 0001`)

	w.step(time.Hour)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1`, w.now)
	w.exec(`UPDATE devices SET status = 'stale'`)
	w.want("that's no news", w.drain())
	w.want("the services that it has now", w.lines(`SELECT count(*) FROM live_service_holders`), "0")
	w.want("while it's away", w.byName("d1"), `server "1.4" on [443]: 2, 0 exploited: 0002 0001`)
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0003", "CVE-2024-0001")
	w.want("attackers use one meanwhile", w.drain(), "d1 vuln.named false CVE-2024-0001")
	w.want("with one that's exploited", w.byName("d1"), `server "1.4" on [443]: 2, 1 exploited: 0001! 0002`)
}

// The alert names the program that has it, and not the application behind it on the same port.
func TestIntegrationExploitedByNameOfTwo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999")
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "", "")
	w.exec(`UPDATE active_services SET product = 'Application', version = '2.440.1',
		cpes = '{cpe:2.3:a:example:server:1.24.0p1:*:*:*:*:*:*:*,cpe:2.3:a:example:application:2.440.1:*:*:*:*:*:*:*}'`)
	w.load(w.named("CVE-2024-0001", "server", "high"))
	w.drain()
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001")
	for range 10 {
		if _, err := w.e.Step(w.ctx, 3); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := w.pool.Query(w.ctx, `SELECT payload FROM outbox WHERE subject LIKE 'evt.%'`)
	list, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil || len(list) != 1 {
		t.Fatalf("there are %d events, want one: %v", len(list), err)
	}
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(list[0], ev); err != nil {
		t.Fatal(err)
	}
	if v := ev.GetVulnNamed().GetVulnerabilities(); len(v) != 1 || v[0].GetVendorSays() != "before build 7" || !v[0].GetKev() || len(v[0].GetServices()) != 1 ||
		v[0].GetServices()[0].GetProduct() != "server" || v[0].GetServices()[0].GetVersion() != "1.24.0p1" {
		t.Errorf("the alert is about %v", ev)
	}
}

// What a proxy passes on may run on another machine, so nobody hears of it.
func TestIntegrationExploitedByNameBehindAProxy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999")
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "", "server:1.4")
	w.behind("TRAEFIK DEFAULT CERT")
	w.load(w.named("CVE-2024-0001", "server", "high"))
	w.drain()
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001")
	w.want("behind a proxy", w.drain())
	w.behind("intranet.example.com")
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, false)`)
	w.want("without it", w.drain(), "d1 vuln.named false CVE-2024-0001")
}

// A web server in front of an application has a name of its own, and so has the application. The service itself is only
// called after the application.
func TestIntegrationByNameOfTwo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "", "")
	w.serve("192.0.2.1", 8080, w.long(), "", "")
	w.load(w.named("CVE-2024-0001", "server", "high"), w.named("CVE-2024-0002", "application", "high"), w.record("CVE-2024-0003", "server", "1.0", "high"))
	is := func(version string) {
		w.exec(`UPDATE active_services SET product = 'Application', version = '2.440.1', cpes = ARRAY['cpe:2.3:a:example:server:' || $1 || ':*:*:*:*:*:*:*', 'cpe:2.3:a:example:application:2.440.1:*:*:*:*:*:*:*'] WHERE port = 443`, version)
	}
	w.exec(`UPDATE active_services SET product = 'Web Server', version = '1.24.0p1', cpes = '{cpe:2.3:a:example:server:1.24.0p1:*:*:*:*:*:*:*}' WHERE port = 8080`)
	is("1.24.0p1")
	w.want("both say their version", w.byName("d1"), `application "2.440.1" on [443]: 1, 0 exploited: 0002`, `server "1.24.0p1" on [443 8080]: 1, 0 exploited: 0001`)
	w.exec(`DELETE FROM active_services WHERE port = 8080`)
	is("*")
	w.want("only the application does", w.byName("d1"), `application "2.440.1" on [443]: 1, 0 exploited: 0002`, `server "" on [443]: 2, 0 exploited: 0003 0001`)
}

// What a proxy passes on may run on another machine. People would look on the wrong one.
func TestIntegrationByNameBehindAProxy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "", "server:1.4")
	w.serve("192.0.2.1", 80, w.long(), "", "server:*")
	w.load(w.named("CVE-2024-0001", "server", "high"))
	both := []string{`server "1.4" on [443]: 1, 0 exploited: 0001`, `server "" on [80]: 1, 0 exploited: 0001`}
	w.want("without a proxy", w.byName("d1"), both...)
	w.behind("TRAEFIK DEFAULT CERT")
	w.want("behind one", w.byName("d1"))
	w.behind("intranet.example.com")
	w.want("without it again", w.byName("d1"), both...)
}

// One line for each piece of software, however many there are. The names that the NVD had before count, too.
func TestIntegrationManyByName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "")
	w.exec(`UPDATE active_services SET product = 'nginx', cpes = '{cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*,cpe:2.3:a:example:other_thing:2.0:*:*:*:*:*:*:*,cpe:2.3:o:example:system:1:*:*:*:*:*:*:*,nonsense}'`)
	var list []feed.CVE
	for i := range maxByName + 5 {
		c := w.record(fmt.Sprintf("CVE-2024-%04d", i+1), "", "", "medium")
		vendor := []string{"f5", "nginx", "igor_sysoev"}[i%3]
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{
			{Vulnerable: true, Criteria: "cpe:2.3:a:" + vendor + ":nginx:*:*:*:*:*:*:*:*", EndExcluding: "1.2"},
			{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", EndExcluding: "1.3"},
		}}}}}
		list = append(list, c)
	}
	list = append(list, w.named("CVE-2024-9001", "other_thing", "low"))
	w.load(list...)
	got, err := NamedFor(w.ctx, w.pool, "acme", "d1", w.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Product != "other thing" || got[0].Version != "2.0" || got[0].Total != 1 ||
		got[1].Product != "nginx" || got[1].Version != "" || got[1].Total != maxByName+5 || len(got[1].CVEs) != maxByName {
		t.Errorf("got %d pieces of software: %.600v", len(got), got)
	}
}
