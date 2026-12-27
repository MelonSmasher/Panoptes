//go:build integration

package vulns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// world is a database with the organization acme, its address space lan, and the user u1. Its clock
// only moves when a test moves it.
type world struct {
	t    testing.TB
	ctx  context.Context
	pool *pgxpool.Pool
	e    *Engine
	c    *catalog.Catalog
	now  time.Time
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return worldOn(t, dbtest.New(t))
}

func worldOn(t testing.TB, d *dbtest.DB) *world {
	t.Helper()
	w := &world{t: t, ctx: t.Context(), pool: d.Vulndata(t), now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return w.now }
	itself := func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil } // the database knows nothing of this time
	w.e = NewEngine(w.pool, Config{Now: clock, trusted: itself}, slog.New(slog.DiscardHandler))
	w.c = catalog.New(w.pool, catalog.Config{Now: clock, Bulk: 3, Least: map[string]int{}})
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	w.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.pool.Exec(w.ctx, sql, args...); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
}

func (w *world) lines(sql string, args ...any) []string {
	w.t.Helper()
	rows, _ := w.pool.Query(w.ctx, sql, args...)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		values, err := row.Values()
		return strings.TrimSuffix(strings.TrimPrefix(fmt.Sprint(values), "["), "]"), err
	})
	if err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
	return list
}

func (w *world) want(what string, got []string, want ...string) {
	w.t.Helper()
	if !slices.Equal(got, want) {
		w.t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

func (w *world) step(d time.Duration) { w.now = w.now.Add(d) }

func (w *world) device(id string) {
	w.t.Helper()
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now)
}

// bind gives a device an address, under a new generation. Whoever had it loses it.
func (w *world) bind(device, ip string) {
	w.t.Helper()
	w.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2, contested = false WHERE ip = $1::text::inet AND closed_at IS NULL`, ip, w.now)
	var generation int64
	if err := w.pool.QueryRow(w.ctx, `
		INSERT INTO addresses AS a (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', $1::text::inet, 1)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET generation = a.generation + 1 RETURNING generation`, ip).Scan(&generation); err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', $1, 'lan', $2::text::inet, $3, $4, $5, $5, '30 minutes')`, fmt.Sprintf("%s-%d", ip, generation), ip, device, generation, w.now)
}

// serve puts software on a port of an address, the way results does. looked is when the first look
// at the address was over.
func (w *world) serve(ip string, port int, looked time.Time, os string, software ...string) {
	w.t.Helper()
	cpes := []string{}
	for _, s := range software {
		cpes = append(cpes, "cpe:2.3:a:example:"+s+":*:*:*:*:*:*:*")
	}
	product, version, _ := strings.Cut(strings.Join(software[:min(1, len(software))], ""), ":")
	w.exec(`INSERT INTO enriched_addresses (org_id, address_space_id, ip, generation, job_issued_at, first_looked_at, looked_at) VALUES ('acme', 'lan', $1::text::inet, 1, $2, $2, $2)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET first_looked_at = EXCLUDED.first_looked_at`, ip, looked)
	w.exec(`DELETE FROM active_services s WHERE s.ip = $1::text::inet AND s.generation <> (SELECT generation FROM addresses WHERE ip = s.ip)`, ip)
	w.exec(`
		INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, os, cpes, data, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', $2, b.generation, b.device_id, $3, $4, $5, $6, 'HTTP/1.1 200 OK' || E'\nServer: ' || $3 || '/' || $4, '', 'w1', $7, $7, $7
		FROM bindings b WHERE b.ip = $1::text::inet AND b.closed_at IS NULL
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET product = EXCLUDED.product, version = EXCLUDED.version, os = EXCLUDED.os,
			cpes = EXCLUDED.cpes, data = EXCLUDED.data, last_seen = EXCLUDED.last_seen, device_id = EXCLUDED.device_id, generation = EXCLUDED.generation`,
		ip, port, product, version, os, cpes, w.now)
}

// long is a first look that's been over for long.
func (w *world) long() time.Time { return w.now.Add(-48 * time.Hour) }

// record makes a CVE about versions of software before one.
func (w *world) record(id, product, before, severity string) feed.CVE {
	c := feed.CVE{ID: id, Status: "Analyzed", Published: w.now, Modified: w.now, Description: "Example",
		Score: &feed.Score{Version: "3.1", Value: map[string]float64{"critical": 9.8, "high": 7.5, "medium": 5, "low": 2}[severity], Vector: "v", Severity: severity}}
	if product != "" {
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:a:example:" + product + ":*:*:*:*:*:*:*:*", EndExcluding: before,
		}}}}}}
	}
	return c
}

// vendorSays adds what the vendor has to say: that versions before one are affected, and maybe that no
// others are.
func vendorSays(c feed.CVE, product, before string, closed bool) feed.CVE {
	c.Vendor = []match.Configuration{{Closed: closed, Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
		Vulnerable: true, Criteria: "cpe:2.3:a:example:" + product + ":*:*:*:*:*:*:*:*", EndExcluding: before,
	}}}}}}
	return c
}

func (w *world) load(cves ...feed.CVE) {
	w.t.Helper()
	l, err := w.c.NextLoad(w.ctx)
	if err == nil {
		l, err = w.c.Add(w.ctx, l, &feed.Page{Total: len(cves), CVEs: cves})
	}
	if err == nil {
		_, err = w.c.Finish(w.ctx, l)
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) kev(ids ...string) {
	w.t.Helper()
	k := &feed.KEV{Version: w.now.String(), Released: w.now}
	for _, id := range ids {
		k.Entries = append(k.Entries, feed.Exploit{ID: id, Name: "Example", Added: w.now})
	}
	w.exec(`UPDATE vuln_sources SET records = 0 WHERE source = 'kev'`) // these lists are too short for a tenth
	if _, err := w.c.ApplyKEV(w.ctx, k); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) epss(scores map[string]float32) {
	w.t.Helper()
	e := &feed.EPSS{Model: "v1", Day: w.now}
	for id, s := range scores {
		e.Scores = append(e.Scores, feed.Probability{ID: id, Score: s})
	}
	w.exec(`UPDATE vuln_sources SET records = 0 WHERE source = 'epss'`)
	if _, err := w.c.ApplyEPSS(w.ctx, e); err != nil {
		w.t.Fatal(err)
	}
}

// arrives says when a device was new, and whether that was news.
func (w *world) arrives(device string, news bool) {
	w.t.Helper()
	w.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $3, $4, '')`,
		fmt.Sprintf("%s-%d", device, w.now.UnixNano()), w.now, device, !news)
}

// drain works through the queue, and returns the events that came of it: the device, the type,
// whether it's a baseline, or why if it says so, and the CVEs.
func (w *world) drain() []string {
	w.t.Helper()
	for range 100 {
		if _, err := w.e.Expire(w.ctx); err != nil {
			w.t.Fatal(err)
		}
		n, err := w.e.Step(w.ctx, 3)
		if err != nil {
			w.t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	w.want("the queue", w.lines(`SELECT device_id FROM vuln_queue`))
	w.want("the news", w.lines(`SELECT device_id, what FROM vuln_news`))
	return w.events()
}

// events takes the events out of the outbox.
func (w *world) events() []string {
	w.t.Helper()
	rows, _ := w.pool.Query(w.ctx, `WITH gone AS (DELETE FROM outbox WHERE subject LIKE 'evt.%' RETURNING id, payload) SELECT payload FROM gone ORDER BY id`)
	list, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, b := range list {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(b, ev); err != nil {
			w.t.Fatal(err)
		}
		var named []*eventsv1.Vulnerability
		total := uint32(0)
		switch d := ev.GetDetail().(type) {
		case *eventsv1.Event_VulnNew:
			named, total = d.VulnNew.GetVulnerabilities(), d.VulnNew.GetTotal()
		case *eventsv1.Event_VulnKev:
			named, total = d.VulnKev.GetVulnerabilities(), d.VulnKev.GetTotal()
		case *eventsv1.Event_VulnEpss:
			named, total = d.VulnEpss.GetVulnerabilities(), d.VulnEpss.GetTotal()
		case *eventsv1.Event_VulnNamed:
			named, total = d.VulnNamed.GetVulnerabilities(), d.VulnNamed.GetTotal()
		}
		var ids []string
		for _, v := range named {
			id := v.GetCveId()
			if v.GetUnrepaired() {
				id += "!"
			}
			if v.GetPassedOn() {
				id += "*"
			}
			if v.GetSoftware() != "" {
				id += " in " + v.GetSoftware()
			}
			ids = append(ids, id)
			if len(v.GetServices()) == 0 && v.GetSoftware() == "" {
				w.t.Errorf("%s of %s has no service", v.GetCveId(), ev.GetDeviceId())
			}
			at := map[string]bool{}
			for _, s := range v.GetServices() {
				if len(s.GetIp()) == 0 {
					w.t.Errorf("%s of %s has a service without an address", v.GetCveId(), ev.GetDeviceId())
				}
				at[fmt.Sprint(s.GetAddressSpaceId(), string(s.GetIp()), s.GetTransport(), s.GetPort())] = true
			}
			if len(at) < len(v.GetServices()) {
				w.t.Errorf("%s of %s names a service twice: %v", v.GetCveId(), ev.GetDeviceId(), v.GetServices())
			}
		}
		if int(total) != len(ids) {
			w.t.Errorf("an event says %d, and names %d", total, len(ids))
		}
		quiet := fmt.Sprint(ev.GetBaseline())
		switch {
		case ev.GetFirstScan() && ev.GetNewData() || ev.GetNewRules() && (ev.GetFirstScan() || ev.GetNewData()):
			w.t.Errorf("an event says more than one thing about why it's quiet: %v", ev)
		case (ev.GetFirstScan() || ev.GetNewData() || ev.GetNewRules()) && !ev.GetBaseline():
			w.t.Errorf("an event says why it's quiet, and isn't: %v", ev)
		case ev.GetFirstScan():
			quiet = "first_scan"
		case ev.GetNewData():
			quiet = "new_data"
		case ev.GetNewRules():
			quiet = "new_rules"
		case ev.GetQuietBecause() == eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE:
			quiet = "only_possible"
		}
		out = append(out, fmt.Sprintf("%s %s %s %s", ev.GetDeviceId(), wire.EventType(ev), quiet, strings.Join(ids, ",")))
	}
	slices.Sort(out)
	return out
}

const matches = `SELECT host(ip) || ':' || port, cve_id, confidence FROM vuln_matches ORDER BY ip, port, cve_id`

func TestIntegrationFindsVulnerabilities(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "1.5", "critical"), w.record("CVE-2024-0003", "other", "9", "low"))
	w.drain()

	// A service that turns up later on is news.
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("the events", w.drain(), "d1 vuln.new false CVE-2024-0002,CVE-2024-0001") // the worst first
	w.want("the matches", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 likely", "192.0.2.1:80 CVE-2024-0002 likely")
	w.want("the reasons", w.lines(`SELECT DISTINCT cpe, criterion ->> 'versionEndExcluding' FROM vuln_matches ORDER BY 2`),
		"cpe:2.3:a:example:server:1.4:*:*:*:*:*:*:* 1.5", "cpe:2.3:a:example:server:1.4:*:*:*:*:*:*:* 2.0")
	w.want("the index", w.lines(`SELECT version FROM devices`), "2")
	w.want("the trigger", w.lines(`SELECT subject FROM outbox`), "idx.acme.d1")

	// It's the same again on another port, and on another day.
	w.serve("192.0.2.1", 8080, w.long(), "", "server:1.4")
	w.want("the same on another port", w.drain())
	// An update gets rid of one of them.
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.6")
	w.serve("192.0.2.1", 8080, w.long(), "", "server:1.6")
	w.want("after an update", w.drain())
	w.want("the matches after an update", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 likely", "192.0.2.1:8080 CVE-2024-0001 likely")
	// Going back isn't news either.
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("after going back", w.drain())

	// A CVE that comes out later, one that changes, and one that's rejected.
	w.step(time.Hour)
	w.load(w.record("CVE-2024-0004", "server", "3.0", "medium"))
	w.want("a new CVE", w.drain(), "d1 vuln.new false CVE-2024-0004")
	w.step(time.Hour)
	w.load(w.record("CVE-2024-0004", "", "", "medium"), w.record("CVE-2024-0003", "server", "9", "low"))
	w.want("a CVE that's about something else", w.drain(), "d1 vuln.new false CVE-2024-0003")
	w.want("the matches at the end", w.lines(matches),
		"192.0.2.1:80 CVE-2024-0001 likely", "192.0.2.1:80 CVE-2024-0002 likely", "192.0.2.1:80 CVE-2024-0003 likely",
		"192.0.2.1:8080 CVE-2024-0001 likely", "192.0.2.1:8080 CVE-2024-0003 likely")
	w.exec(`DELETE FROM active_services`)
	w.drain()
	w.want("without services", w.lines(matches))
	w.want("the software", w.lines(`SELECT product FROM vuln_device_products`))
}

// Vendors are heard before the NVD has looked into a CVE. If it then says something else, that's
// still shown, but nobody is told any more.
func TestIntegrationWhatVendorsSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "other", "1.0", "low"))
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("before", w.drain())
	matches := func() []string {
		return w.lines(`SELECT cve_id, source, confidence, caveats FROM vuln_matches ORDER BY 1`)
	}

	w.step(2 * time.Hour)
	fresh := vendorSays(w.record("CVE-2024-0002", "", "", "high"), "server", "1.5", true)
	fresh.Status = "Received"
	w.load(fresh)
	w.want("a CVE that only the vendor describes", w.drain(), "d1 vuln.new false CVE-2024-0002")
	w.want("its match", matches(), "CVE-2024-0002 vendor likely []")

	w.step(2 * time.Hour)
	w.load(vendorSays(w.record("CVE-2024-0002", "server", "1.4.5", "high"), "server", "1.5", true))
	w.want("the NVD agrees", w.drain())
	w.want("its match", matches(), "CVE-2024-0002 both likely []")

	w.step(2 * time.Hour)
	w.load(vendorSays(w.record("CVE-2024-0002", "server", "1.2", "high"), "server", "1.5", true),
		vendorSays(w.record("CVE-2024-0003", "server", "2.0", "critical"), "server", "1.2", true))
	w.want("they don't agree", w.drain())
	w.want("both sides", matches(), "CVE-2024-0002 vendor possible [disputed]", "CVE-2024-0003 nvd possible [disputed]")
}

func TestIntegrationWhatIsNoNews(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.device("d2")
	w.bind("d1", "192.0.2.1")
	w.bind("d2", "192.0.2.2")
	// Services from before the first load.
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("without any data", w.drain())
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.want("the first load", w.drain(), "d1 vuln.new new_data CVE-2024-0001")
	// The first look at an address.
	w.serve("192.0.2.2", 80, w.now, "", "server:1.4")
	w.want("the first look", w.drain(), "d2 vuln.new true CVE-2024-0001")
	// Four CVEs at once are a bulk change here.
	w.step(2 * time.Hour)
	w.load(w.record("CVE-2024-0002", "server", "2.0", "high"), w.record("CVE-2024-0003", "server", "2.0", "high"),
		w.record("CVE-2024-0004", "server", "2.0", "high"), w.record("CVE-2024-0005", "server", "2.0", "high"))
	w.want("many at once", w.drain(), "d1 vuln.new new_data CVE-2024-0005,CVE-2024-0004,CVE-2024-0003,CVE-2024-0002", "d2 vuln.new new_data CVE-2024-0005,CVE-2024-0004,CVE-2024-0003,CVE-2024-0002")
	// From then on, they're devices like any other.
	w.step(2 * time.Hour)
	w.load(w.record("CVE-2024-0006", "server", "2.0", "high"))
	w.want("one more", w.drain(), "d1 vuln.new false CVE-2024-0006", "d2 vuln.new false CVE-2024-0006")
	// A distribution repairs old versions, so nobody is told.
	w.serve("192.0.2.2", 81, w.long(), "Debian", "package:1.0")
	w.step(2 * time.Hour)
	w.load(w.record("CVE-2024-0007", "package", "2.0", "critical"))
	w.want("a package", w.drain())
	w.want("its match", w.lines(`SELECT port, confidence, caveats FROM vuln_matches WHERE cve_id = 'CVE-2024-0007'`), "81 possible [packaged]")
	w.serve("192.0.2.2", 81, w.long(), "", "package:1.0")
	w.want("it's no package after all", w.drain(), "d2 vuln.new false CVE-2024-0007")
}

// A new version can have other rules. Then everything is compared again, and nobody gets an alert for
// what has been there all along.
func TestIntegrationNewRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	renew := func(what string, want int) {
		t.Helper()
		if n, err := w.e.Renew(w.ctx); err != nil || n != want {
			t.Errorf("%s: %d devices are compared again, %v; want %d", what, n, err, want)
		}
	}
	for i, id := range []string{"d1", "d2", "d3"} {
		w.device(id)
		w.bind(id, fmt.Sprintf("192.0.2.%d", i+1))
	}
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "2.0", "critical"))
	w.kev("CVE-2024-0002")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.serve("192.0.2.2", 80, w.long(), "", "server:1.4-3ubuntu1")
	w.serve("192.0.2.3", 80, w.long(), "") // nothing to compare
	w.want("at first", w.drain(), "d1 vuln.kev false CVE-2024-0002", "d1 vuln.new false CVE-2024-0002,CVE-2024-0001")
	w.exec(`UPDATE vuln_rules SET rules = 0`) // or none at all, as before there was a table for them
	renew("the first time", 2)
	w.want("the same as before", w.drain())
	renew("by the same rules", 0)

	// As if older rules had missed one, and had been sure about a package.
	w.exec(`DELETE FROM vuln_matches WHERE host(ip) = '192.0.2.1' AND cve_id = 'CVE-2024-0002'`)
	w.exec(`DELETE FROM vuln_device_cves WHERE cve_id = 'CVE-2024-0002'`)
	w.exec(`UPDATE vuln_matches SET confidence = 'likely', caveats = '{}' WHERE host(ip) = '192.0.2.2'`)
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	w.want("nobody notices by themselves", w.drain())
	renew("by other rules", 2)
	renew("a second time", 0)
	w.want("what's new is no news", w.drain(), "d1 vuln.kev new_rules CVE-2024-0002", "d1 vuln.new new_rules CVE-2024-0002")
	w.want("the matches", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 likely", "192.0.2.1:80 CVE-2024-0002 likely",
		"192.0.2.2:80 CVE-2024-0001 possible", "192.0.2.2:80 CVE-2024-0002 possible")
}

// Services are a device's as long as it has their address by itself, and once it's gone altogether.
func TestIntegrationWhoseServices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	exploited := []string{"CVE-2024-9999"}
	w.kev(exploited...)
	const theClose = `closed_at = now(), relevant_until = now()`
	for i, tt := range []struct {
		what   string
		change string // $1 is the device, and $2 its first address
		counts bool
		then   string // and then it counts again
	}{
		{"nothing", `SELECT $1::text, $2::text`, true, ``},
		{"it has given the address up", `UPDATE bindings SET ` + theClose + `, close_reason = 'absent' WHERE device_id = $1 AND host(ip) = $2`, false,
			`UPDATE devices SET status = 'stale' WHERE device_id = $1 AND $2 <> ''`},
		{"somebody else uses it as well", `UPDATE bindings SET contested = true WHERE device_id = $1 AND host(ip) = $2`, false,
			`UPDATE bindings SET contested = false WHERE device_id = $1 AND host(ip) = $2`},
		{"it's what is left of another device", `UPDATE bindings SET ` + theClose + `, close_reason = 'merged', device_id = NULL WHERE device_id = $1 AND host(ip) = $2`, false,
			`UPDATE bindings SET closed_at = NULL, close_reason = NULL, relevant_until = NULL, device_id = $1 WHERE host(ip) = $2`},
		{"it has a new generation", `UPDATE bindings SET generation = 2 WHERE device_id = $1 AND host(ip) = $2`, false,
			`UPDATE active_services SET generation = 2 WHERE device_id = $1 AND host(ip) = $2`},
		{"it's in the archive", `DELETE FROM bindings WHERE device_id = $1 AND host(ip) = $2`, false, ``},
		{"it's gone", `WITH b AS (UPDATE bindings SET ` + theClose + `, close_reason = 'absent' WHERE device_id = $1) UPDATE devices SET status = 'stale' WHERE device_id = $1 AND $2 <> ''`, true, ``},
	} {
		// Each has a device with software of its own.
		id, first, second := fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", 2*i+1), fmt.Sprintf("192.0.2.%d", 2*i+2)
		one, other := fmt.Sprintf("a%d", i), fmt.Sprintf("b%d", i)
		cve, another := fmt.Sprintf("CVE-2024-01%02d", i), fmt.Sprintf("CVE-2024-02%02d", i)
		w.load(w.record(cve, one, "2.0", "high"), w.record(another, other, "2.0", "high"))
		w.device(id)
		w.bind(id, first)
		w.bind(id, second)
		w.serve(first, 80, w.long(), "", one+":1.4")
		w.serve(second, 80, w.long(), "", other+":1.4")
		w.drain()
		w.exec(tt.change, id, first)
		w.want(tt.what, w.drain())
		products, owner, told := []string{other}, "<nil>", another
		if tt.counts {
			products, owner, told = []string{one, other}, id, another+","+cve
		}
		w.want(tt.what+": the software", w.lines(`SELECT product FROM vuln_device_products WHERE device_id = $1 ORDER BY 1`, id), products...)
		w.want(tt.what+": whose it is", w.lines(`SELECT vuln_owner(s) FROM active_services s WHERE host(ip) = $1`, first), owner)

		// Attackers use both now.
		w.step(time.Hour)
		exploited = append(exploited, cve, another)
		w.kev(exploited...)
		w.want(tt.what+", and both are exploited", w.drain(), id+" vuln.kev false "+told)
		if tt.then == "" {
			continue
		}
		w.exec(tt.then, id, first)
		quiet := "new_data"
		if strings.Contains(tt.then, "active_services") { // a scan has found it there again
			quiet = "false"
		}
		w.want(tt.what+", and then it counts again", w.drain(), id+" vuln.kev "+quiet+" "+cve)
	}
}

// Two devices that are gone can both have had an address. A service is only the last one's.
func TestIntegrationOneOwner(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i, id := range []string{"d1", "d2", "d3"} {
		w.device(id)
		w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, relevant_until, last_observed, source_interval)
			VALUES ('acme', $1, 'lan', '192.0.2.1', $1, 1, $2, $2, 'absent', $2, $2, '30 minutes')`, id, w.now.Add([]time.Duration{0, time.Hour, time.Minute}[i]))
	}
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.1', 'tcp', 80, 1, 'd3', '', 'w1', $1, $1, $1)`, w.now)
	owner := func() []string { return w.lines(`SELECT vuln_owner(s) FROM active_services s`) }
	w.want("none is gone", owner(), "<nil>")
	w.exec(`UPDATE devices SET status = 'stale'`)
	w.want("all are gone", owner(), "d2")
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'd2'`)
	w.want("the last one is back", owner(), "d3")
}

// What happens to one device is news, even if every device is in the queue at the same time for something
// else. What comes of that isn't.
func TestIntegrationNewsInTheMiddleOfMuch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999")
	w.epss(map[string]float32{"CVE-2024-9999": 0.1})
	run := 0
	var id, ip string // each run has a device with software of its own
	cve := func(n int) string { return fmt.Sprintf("CVE-2024-%02d%02d", run, n) }
	product := func(name string) string { return fmt.Sprintf("%s%d", name, run) }
	for _, tt := range []struct {
		what string
		news func()
		want func() []string
	}{
		{"nothing", func() {}, func() []string { return nil }},
		{"a scan", func() { w.serve(ip, 81, w.long(), "", product("other")+":1.4") },
			func() []string { return []string{id + " vuln.new false " + cve(2)} }},
		{"a CVE has changed", func() { w.load(w.record(cve(3), product("server"), "2.0", "low")) },
			func() []string { return []string{id + " vuln.new false " + cve(3)} }},
		{"one is exploited", func() { w.kev("CVE-2024-9999", cve(4)) },
			func() []string { return []string{id + " vuln.kev false " + cve(4)} }},
		{"one has a score", func() { w.epss(map[string]float32{"CVE-2024-9999": 0.1, cve(4): 0.9}) },
			func() []string { return []string{id + " vuln.epss false " + cve(4)} }},
		{"a suppression is taken back", func() {
			if err := w.unsuppress(w.lines(`SELECT suppression_id FROM vuln_suppressions WHERE cve_id = $1`, cve(5))[0]); err != nil {
				t.Fatal(err)
			}
		}, func() []string { return []string{id + " vuln.new false " + cve(5)} }},
		{"a suppression runs out", func() {
			w.step(3 * time.Hour)
			if _, err := w.e.Expire(w.ctx); err != nil {
				t.Fatal(err)
			}
		}, func() []string { return []string{id + " vuln.new false " + cve(6)} }},
		{"a scan, and it's a part of another device", func() {
			w.serve(ip, 81, w.long(), "", product("other")+":1.4")
			old := id
			id = "before-" + id // so that the queue has it first
			w.device(id)
			w.exec(`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, old, id)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, old, id, w.now)
			w.exec(`UPDATE bindings SET device_id = $2 WHERE device_id = $1`, old, id)
		}, func() []string { return []string{id + " vuln.new false " + cve(2)} }},
	} {
		for _, first := range []bool{true, false} {
			run++
			w.step(time.Hour)
			id, ip = fmt.Sprintf("d%d", run), fmt.Sprintf("192.0.2.%d", run)
			what := fmt.Sprintf("%s, and it's first: %t", tt.what, first)
			w.load(w.record(cve(1), product("server"), "2.0", "high"), w.record(cve(2), product("other"), "2.0", "high"), w.record(cve(4), product("server"), "2.0", "high"),
				w.record(cve(5), product("server"), "2.0", "high"), w.record(cve(6), product("server"), "2.0", "high"))
			w.device(id)
			w.bind(id, ip)
			for _, s := range []Suppression{{DeviceID: id, CVE: cve(5)}, {DeviceID: id, CVE: cve(6), Expires: w.now.Add(2 * time.Hour)}} {
				if _, err := w.suppress(s); err != nil {
					t.Fatal(err)
				}
			}
			w.serve(ip, 80, w.long(), "", product("server")+":1.4")
			w.want(what+": before", w.drain(), id+" vuln.new false "+cve(4)+","+cve(1))

			// The rules have changed, and find one that they didn't find before.
			w.exec(`DELETE FROM vuln_matches WHERE cve_id = $1`, cve(1))
			w.exec(`DELETE FROM vuln_device_cves WHERE cve_id = $1`, cve(1))
			w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
			if first {
				tt.news()
			}
			if _, err := w.e.Renew(w.ctx); err != nil {
				t.Fatal(err)
			}
			if !first {
				tt.news()
			}
			why := "new_rules"
			if strings.HasPrefix(id, "before-") {
				why = "new_data" // its addresses count for another device now, which nobody finds more to say about
			}
			want := append(tt.want(), id+" vuln.new "+why+" "+cve(1))
			slices.Sort(want)
			w.want(what, w.drain(), want...)
			w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = $1`, id) // its suppressions run out some time
		}
	}
}

// A service changes while somebody is looking at the device, and everything is to be compared again. The next
// look still knows that it's news.
func TestIntegrationNewsWhileLooking(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "other", "2.0", "high"))
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 81, w.long(), "", "tool:1.4")
	w.drain()
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")

	// Somebody is writing the same match, so the look stops there.
	block, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback(context.WithoutCancel(w.ctx)) }()
	if _, err := block.Exec(w.ctx, `INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at)
		VALUES ('acme', 'lan', '192.0.2.1', 'tcp', 80, 'CVE-2024-0001', 'likely', '{}', '', '', '{}', $1)`, w.now); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := w.e.Step(w.ctx, 1)
		result <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); len(w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database()`)) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it doesn't get to the match")
		}
	}
	w.serve("192.0.2.1", 80, w.long(), "", "other:1.4")
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if _, err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := block.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	w.want("the first look", w.events(), "d1 vuln.new false CVE-2024-0001")
	w.want("the second one", w.drain(), "d1 vuln.new false CVE-2024-0002")
}

// A scan comes in after somebody has read what's news about the device, and before they read its services. So
// they find what it has found, and have to know that it's news.
func TestIntegrationNewsBetweenTwoReads(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "other", "2.0", "high"))
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "tool:1.4")
	w.drain()
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, true)`)

	// Between the two, it takes over what people know of merged devices.
	block, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback(context.WithoutCancel(w.ctx)) }()
	if _, err := block.Exec(w.ctx, `LOCK TABLE vuln_device_cves IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := w.e.Step(w.ctx, 1)
		result <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); len(w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database()`)) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it doesn't get that far")
		}
	}
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	if err := block.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	w.want("the first look", w.events(), "d1 vuln.new false CVE-2024-0001")
	w.want("the news that's left", w.lines(`SELECT what FROM vuln_news`), "lan 192.0.2.1 tcp 80")
	w.want("the second one", w.drain())
}

// A device can have hundreds of services, and Postgres may not know that. Then it mustn't go through everything
// that the organization has for each of them. How long that takes depends on the machine, so this counts what's read.
func TestIntegrationManyServices(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	for _, table := range []string{"active_services", "bindings", "devices", "vuln_matches", "vuln_queue", "vuln_news", "vuln_cves", "vuln_cve_products", "vuln_device_products", "vuln_device_cves"} {
		if _, err := d.Owner(t).Exec(w.ctx, `ALTER TABLE `+table+` SET (autovacuum_enabled = false)`); err != nil { // that makes statistics, too
			t.Fatal(err)
		}
	}
	cfg := w.pool.Config()
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_generic_plan"
	pool, err := pgxpool.NewWithConfig(w.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	e := NewEngine(pool, w.e.cfg, slog.New(slog.DiscardHandler))

	const others, many, cves = 2000, 512, 10
	for i := range cves {
		w.load(w.record(fmt.Sprintf("CVE-2024-%04d", i), "server", "2.0", "high"))
	}
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'other' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, $2::integer) n`, w.now, others)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', 'other' || n, 'lan', '2001:db8::'::inet + n, 'other' || n, 1, $1, $1, '30 minutes' FROM generate_series(1, $2::integer) n`, w.now, others)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	const services = `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, cpes, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', p, b.generation, b.device_id, '{cpe:2.3:a:example:server:1.4:*:*:*:*:*:*:*}', '', 'w1', $1, $1, $1 FROM bindings b, generate_series(1, $2::integer) p WHERE (b.device_id = 'd1') = $3`
	w.exec(services, w.now, 2, false)
	w.exec(services, w.now, many, true)

	w.exec(`DELETE FROM vuln_queue WHERE device_id <> 'd1'`)
	w.exec(`DELETE FROM vuln_news WHERE device_id <> 'd1'`)
	if _, err := e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}

	reads := func(what string, most int, do func(ctx context.Context, tx *inventory.Tx) error) {
		t.Helper()
		if err := e.store.Update(w.ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
			var before, after int
			const read = `SELECT sum(coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0))::bigint FROM pg_stat_xact_user_tables`
			if err := tx.QueryRow(ctx, read).Scan(&before); err != nil {
				return err
			}
			if err := do(ctx, tx); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, read).Scan(&after); err != nil {
				return err
			}
			if n := after - before; n > most {
				t.Errorf("%s reads %d rows, want at most %d", what, n, most)
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	// The first look writes all of the matches, and what Postgres checks for those by itself doesn't count.
	if _, err := e.Step(w.ctx, 1); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, true)`)
		reads(fmt.Sprintf("look %d", i+2), 10*many*cves, func(ctx context.Context, tx *inventory.Tx) error { return e.look(ctx, tx, job{org: "acme", id: "d1"}) })
	}
	w.want("the matches", w.lines(`SELECT count(*) FROM vuln_matches`), fmt.Sprint(many*cves))
	w.exec(`UPDATE vuln_rules SET rules = 0`)
	reads("comparing everything again", 10*(2*others+many), func(ctx context.Context, tx *inventory.Tx) error {
		_, err := e.renew(ctx, tx)
		return err
	})
	w.want("the queue", w.lines(`SELECT count(*) FROM vuln_queue`), fmt.Sprint(others+1))
}

// Whoever builds something else of the same version only shows in the banner. The rest of a banner can be
// different each time, and nothing has to be compared again for that.
func TestIntegrationBanners(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "")
	for _, tt := range []struct {
		cpe, from, to string
		again         bool
	}{
		{"apache:http_server:2.4.49", "Server: Apache/2.4.49\nDate: Tue", "Server: Apache/2.4.49\nDate: Wed", false},
		{"apache:http_server:2.4.49", "Server: Apache/2.4.49\nDate: Tue", "Server: Apache/2.4.49 (Unix)\nDate: Tue", true},
		{"apache:http_server:2.4.49", "Server: Apache/2.4.49 (Unix)\nDate: Tue", "Server: Apache/2.4.49 (Unix) PHP/8.4\nDate: Wed", false},
		{"f5:nginx:1.29.0", "Server: nginx/1.29.0", "Server: nginx/1.29.0\nVia: Apache/2.4.49 (Unix)", false},
		{"mariadb:mariadb:11.8.10", "11.8.10-MariaDB-ubu2404 \u0001a", "11.8.10-MariaDB-ubu2404 \u0001b", false},
		{"mariadb:mariadb:11.8.10", "11.8.10-MariaDB-0ubuntu0.24.04.1", "11.8.10-MariaDB-ubu2404", true},
		{"mariadb:mariadb:10.6.5", "5.5.5-10.6.5-MariaDB-1:10.6.5+maria~focal", "5.5.5-10.6.5-MariaDB-0ubuntu0.20.04.1", true},
	} {
		w.exec(`UPDATE active_services SET cpes = ARRAY['cpe:2.3:a:' || $1 || ':*:*:*:*:*:*:*'], data = $2`, tt.cpe, tt.from)
		w.drain()
		w.exec(`UPDATE active_services SET data = $1`, tt.to)
		if again := len(w.lines(`SELECT 1 FROM vuln_queue`)) > 0; again != tt.again {
			t.Errorf("from %q to %q: it's compared again: %t", tt.from, tt.to, again)
		}
		w.drain()
	}
}

// Some only say in their banner who has built them.
func TestIntegrationWhoBuiltIt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.record("CVE-2024-0001", "server", "2.4.51", "high")
	c.Configurations[0].Nodes[0].Criteria[0].Criteria = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
	w.load(c)
	for i, server := range []string{"Apache/2.4.49", "Apache/2.4.49 (Unix)"} {
		id, ip := fmt.Sprintf("d%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)
		w.device(id)
		w.bind(id, ip)
		w.serve(ip, 22, w.long(), "Ubuntu", "ssh:9.6p1")
		w.serve(ip, 80, w.long(), "", "server:2.4.49")
		w.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*}', data = E'HTTP/1.1 200 OK\nServer: ' || $2 WHERE host(ip) = $1 AND port = 80`, ip, server)
	}
	w.drain()
	w.want("the matches", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 possible", "192.0.2.2:80 CVE-2024-0001 likely")
}

func TestIntegrationExploitedAndLikely(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "2.0", "low"))
	w.kev("CVE-2024-0009")
	w.epss(map[string]float32{"CVE-2024-0001": 0.1, "CVE-2024-0002": 0.1})
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("a service", w.drain(), "d1 vuln.new false CVE-2024-0001,CVE-2024-0002")

	w.step(time.Hour)
	w.kev("CVE-2024-0009", "CVE-2024-0002")
	w.want("one gets exploited", w.drain(), "d1 vuln.kev false CVE-2024-0002")
	w.step(time.Hour)
	w.kev("CVE-2024-0009")
	w.want("it's taken out of the list", w.drain())
	w.step(time.Hour)
	w.kev("CVE-2024-0009", "CVE-2024-0002")
	w.want("it's back in", w.drain())

	for _, s := range []struct {
		score float32
		want  []string
	}{
		{0.49, nil}, {0.51, []string{"d1 vuln.epss false CVE-2024-0001"}}, {0.9, nil},
		{0.45, nil}, {0.52, nil}, // it hasn't been calm
		{0.39, nil}, {0.6, []string{"d1 vuln.epss false CVE-2024-0001"}},
	} {
		w.step(24 * time.Hour)
		w.epss(map[string]float32{"CVE-2024-0001": s.score, "CVE-2024-0002": 0.1})
		w.want(fmt.Sprintf("a score of %v", s.score), w.drain(), s.want...)
	}

	// Something new that's both.
	w.step(time.Hour)
	w.kev("CVE-2024-0009", "CVE-2024-0002", "CVE-2024-0003")
	w.epss(map[string]float32{"CVE-2024-0001": 0.6, "CVE-2024-0002": 0.1, "CVE-2024-0003": 0.8})
	w.load(w.record("CVE-2024-0003", "server", "2.0", "medium"))
	w.want("one that's exploited, likely and new", w.drain(), "d1 vuln.epss false CVE-2024-0003", "d1 vuln.kev false CVE-2024-0003", "d1 vuln.new false CVE-2024-0003")
}

// A score can fall and rise again while nobody knows whether it matters here. Once that's known, it's news.
func TestIntegrationAScoreThatFallsWhilePossible(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2024-0001"
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	c := w.record(cve, "server", "2.0", "high")
	c.Configurations[0].Operator = "AND"
	c.Configurations[0].Nodes = append(c.Configurations[0].Nodes, match.Node{Operator: "OR", Criteria: []match.Criterion{{Criteria: "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}})
	w.load(c)
	score := func(s float32, want ...string) {
		t.Helper()
		w.step(24 * time.Hour)
		w.epss(map[string]float32{cve: s})
		w.want(fmt.Sprintf("a score of %v", s), w.drain(), want...)
	}
	score(0.8)
	w.serve("192.0.2.1", 80, w.long(), "Windows", "server:1.4")
	w.want("on Windows", w.drain(), "d1 vuln.epss false "+cve, "d1 vuln.new false "+cve)
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("nobody knows what it runs on", w.drain())
	score(0.45) // not calm yet
	score(0.8)
	w.serve("192.0.2.1", 80, w.long(), "Windows", "server:1.4")
	w.want("it was never calm", w.drain())
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("again nobody knows", w.drain())
	score(0.1)
	score(0.8)
	w.serve("192.0.2.1", 80, w.long(), "Windows", "server:1.4")
	w.want("it has fallen and risen", w.drain(), "d1 vuln.epss false "+cve)
}

// Nobody has named a version that repairs it. That alone is a reason for doubt, until attackers use it.
func TestIntegrationExploitedWithoutRepair(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999")
	for i, version := range []string{"1.4", "1.4-3ubuntu1"} {
		id, ip := fmt.Sprintf("d%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)
		w.device(id)
		w.bind(id, ip)
		w.serve(ip, 80, w.long(), "", "server:"+version)
	}
	byVendor := vendorSays(w.record("CVE-2024-0002", "", "", "high"), "server", "", true)
	byVendor.Vendor[0].Nodes[0].Criteria[0].Caveat, byVendor.Vendor[0].Nodes[0].Criteria[0].StartIncluding = match.Unrepaired, "1.0"
	nobody := w.record("CVE-2024-0003", "server", "", "high") // which versions it is
	nobody.Configurations[0].Nodes[0].Criteria[0].Criteria = "cpe:2.3:a:example:server:-:*:*:*:*:*:*:*"
	w.load(w.record("CVE-2024-0001", "server", "", "critical"), byVendor, nobody, w.record("CVE-2024-0004", "server", "2.0", "low"))
	w.want("before", w.drain(), "d1 vuln.new false CVE-2024-0004")
	const mine = `SELECT cve_id, confidence FROM vuln_matches WHERE host(ip) = '192.0.2.1' ORDER BY 1`
	w.want("the matches before", w.lines(mine), "CVE-2024-0001 possible", "CVE-2024-0002 possible", "CVE-2024-0003 possible", "CVE-2024-0004 likely")

	version := func() string { return w.lines(`SELECT version FROM devices WHERE device_id = 'd1'`)[0] }
	was := version()
	w.step(time.Hour)
	w.kev("CVE-2024-0001", "CVE-2024-0002")
	w.want("attackers use two", w.drain(), "d1 vuln.kev false CVE-2024-0001!,CVE-2024-0002!", "d1 vuln.new false CVE-2024-0001!,CVE-2024-0002!")
	w.step(time.Hour)
	w.kev("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004")
	w.want("attackers use the others as well", w.drain(), "d1 vuln.kev false CVE-2024-0004")
	w.want("the matches after", w.lines(mine), "CVE-2024-0001 likely", "CVE-2024-0002 likely", "CVE-2024-0003 possible", "CVE-2024-0004 likely")
	w.want("the package", w.lines(`SELECT DISTINCT confidence FROM vuln_matches WHERE host(ip) = '192.0.2.2'`), "possible")
	if version() == was {
		t.Error("the index hasn't heard of it")
	}

	w.step(time.Hour)
	w.kev("CVE-2024-0004")
	w.want("they're taken out of the list", w.drain())
	w.want("the matches in the end", w.lines(mine), "CVE-2024-0001 possible", "CVE-2024-0002 possible", "CVE-2024-0003 possible", "CVE-2024-0004 likely")
}

// behind has the certificate that Traefik makes up shown at every port, as results stores it. No trigger notices that.
func (w *world) behind(certificate string) {
	w.t.Helper()
	b, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: certificate}}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec(`UPDATE active_services SET protocol = 'http', service = $1`, b)
}

// Before the proxy rules, what's behind a proxy counted as its own. The update takes that back without a word, and so does
// one after somebody has returned to the version before.
func TestIntegrationPassedOnBefore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "critical"), w.record("CVE-2024-0002", "server", "2.0", "high"))
	w.kev("CVE-2024-0002")
	w.serve("192.0.2.1", 443, w.long(), "", "server:1.4")
	w.want("as it was", w.drain(), "d1 vuln.kev false CVE-2024-0002", "d1 vuln.new false CVE-2024-0002,CVE-2024-0001")
	w.behind("TRAEFIK DEFAULT CERT")
	for _, what := range []string{"the update", "the version before, and up again"} {
		w.exec(`UPDATE vuln_matches SET confidence = 'likely', caveats = '{}'`)
		w.exec(`UPDATE vuln_rules SET rules = $1`, match.Rules-1)
		if n, err := w.e.Renew(w.ctx); err != nil || n != 1 {
			t.Errorf("%s: %d devices are compared again, %v", what, n, err)
		}
		w.want(what, w.drain())
		w.want("the matches after "+what, w.lines(`SELECT cve_id, confidence, caveats FROM vuln_matches ORDER BY 1`), "CVE-2024-0001 possible [passed_on]", "CVE-2024-0002 possible [passed_on]")
	}
}

func TestIntegrationForwardedSystem(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "Debian")
	w.behind("TRAEFIK DEFAULT CERT")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.want("the system only came from the proxy", w.drain(), "d1 vuln.new false CVE-2024-0001")
	w.want("the separate service", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 likely")
}

// People hear once that attackers use something behind a proxy, and nothing else about it. If the proxy goes away, it's the device's.
func TestIntegrationExploitedBehindAProxy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999") // the first list is a quiet baseline, the next one is news
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 443, w.long(), "", "server:1.4")
	w.behind("TRAEFIK DEFAULT CERT")
	w.epss(map[string]float32{"CVE-2024-0001": 0.9, "CVE-2024-0002": 0.9})
	w.load(w.record("CVE-2024-0001", "server", "2.0", "critical"), w.record("CVE-2024-0002", "server", "2.0", "high"))
	w.want("nobody uses it", w.drain())
	w.step(time.Hour)
	w.kev("CVE-2024-0002")
	w.want("attackers use one", w.drain(), "d1 vuln.kev false CVE-2024-0002*")
	again := func() {
		w.step(time.Hour)
		w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, false)`)
	}
	again()
	w.want("once more", w.drain())

	w.behind("intranet.example.com")
	again()
	w.want("without the proxy", w.drain(), "d1 vuln.epss false CVE-2024-0002,CVE-2024-0001", "d1 vuln.kev false CVE-2024-0002", "d1 vuln.new false CVE-2024-0002,CVE-2024-0001")
	w.want("the matches", w.lines(matches), "192.0.2.1:443 CVE-2024-0001 likely", "192.0.2.1:443 CVE-2024-0002 likely")

	// A falling score resets both earlier alarms, even while one is known to be exploited.
	w.behind("TRAEFIK DEFAULT CERT")
	again()
	w.want("forwarded again", w.drain())
	for _, score := range []float32{0.39, 0.60} {
		w.step(24 * time.Hour)
		w.epss(map[string]float32{"CVE-2024-0001": score, "CVE-2024-0002": score})
		w.want("the score changed behind the proxy", w.drain())
	}
	w.behind("intranet.example.com")
	again()
	w.want("direct again", w.drain(), "d1 vuln.epss false CVE-2024-0002,CVE-2024-0001")

	// It's on a port of its own as well. Then it's the device's.
	w.behind("TRAEFIK DEFAULT CERT")
	w.serve("192.0.2.1", 8080, w.long(), "", "server:1.4")
	w.load(w.record("CVE-2024-0003", "server", "2.0", "high"))
	w.kev("CVE-2024-0002", "CVE-2024-0003")
	w.want("on both", w.drain(), "d1 vuln.kev false CVE-2024-0003", "d1 vuln.new false CVE-2024-0003")
}

// What only matters on a system that nobody has seen here causes no alert. If older rules have sent one, that stays
// as it is: nobody hears of it again, whatever becomes known later.
func TestIntegrationOnlyOnACertainSystem(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i, id := range []string{"d1", "d2"} {
		w.device(id)
		w.bind(id, fmt.Sprintf("192.0.2.%d", i+1))
	}
	c := w.record("CVE-2024-0001", "server", "2.0", "high")
	c.Configurations[0].Operator = "AND"
	c.Configurations[0].Nodes = append(c.Configurations[0].Nodes, match.Node{Operator: "OR", Criteria: []match.Criterion{{Criteria: "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}})
	w.load(c)
	w.kev("CVE-2024-0001")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.serve("192.0.2.2", 80, w.long(), "", "server:1.4")
	w.want("nobody knows the system", w.drain())
	const why = `SELECT host(ip), confidence, platform, caveats::text FROM vuln_matches ORDER BY ip`
	possible := []string{"192.0.2.1 possible unconfirmed {system}", "192.0.2.2 possible unconfirmed {system}"}
	w.want("they stay visible", w.lines(why), possible...)

	// As if older rules had been sure of one, and had said so.
	w.exec(`UPDATE vuln_matches SET confidence = 'likely', caveats = '{}' WHERE host(ip) = '192.0.2.1'`)
	w.exec(`INSERT INTO vuln_device_cves (org_id, device_id, cve_id, first_seen, told_new, told_kev, epss_high) VALUES ('acme', 'd1', 'CVE-2024-0001', $1, true, true, false)`, w.now)
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	version := func() string { return w.lines(`SELECT version FROM devices WHERE device_id = 'd1'`)[0] }
	was := version()
	if n, err := w.e.Renew(w.ctx); err != nil || n != 2 {
		t.Errorf("%d devices are compared again: %v", n, err)
	}
	w.want("other rules are no news", w.drain())
	w.want("the matches by the new rules", w.lines(why), possible...)
	if version() == was {
		t.Error("the index hasn't heard of it")
	}

	// Now both say what they run on. One has been told of already.
	w.serve("192.0.2.1", 80, w.long(), "Windows", "server:1.4")
	w.serve("192.0.2.2", 80, w.long(), "Windows", "server:1.4")
	w.want("only the other one is news", w.drain(), "d2 vuln.kev false CVE-2024-0001", "d2 vuln.new false CVE-2024-0001")
	w.want("the matches on Windows", w.lines(why), "192.0.2.1 likely confirmed {}", "192.0.2.2 likely confirmed {}")
}

// Hardly anybody uses ssh on a switch. A hole in there is no reason to wake somebody.
func TestIntegrationNotInTheServer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	server, client := w.record("CVE-2024-0001", "", "", "high"), w.record("CVE-2024-0002", "", "", "critical")
	server.Description, client.Description = "sshd in OpenSSH before 9.0 does something", "The feature in ssh-agent in OpenSSH before 9.0 does something"
	for _, c := range []*feed.CVE{&server, &client} {
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", EndExcluding: "9.0",
		}}}}}}
	}
	w.load(server, client)
	w.kev("CVE-2024-0002")
	w.serve("192.0.2.1", 22, w.long(), "", "server:1.4")
	w.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:openbsd:openssh:8.1:*:*:*:*:*:*:*}'`)
	w.want("only the server's is news", w.drain(), "d1 vuln.new false CVE-2024-0001")
	w.want("both stay visible", w.lines(`SELECT cve_id, confidence, caveats::text FROM vuln_matches ORDER BY 1`), "CVE-2024-0001 likely {}", "CVE-2024-0002 possible {client}")
}

// Nobody repairs Debian 10 any more. What was published before that ended is as doubtful as ever.
func TestIntegrationNobodyRepairsIt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	before, after := w.record("CVE-2024-0001", "", "", "high"), w.record("CVE-2024-0002", "", "", "critical")
	before.Published, after.Published = time.Date(2023, 5, 1, 0, 0, 0, 0, time.UTC), time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []*feed.CVE{&before, &after} {
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", EndExcluding: "2.4.62",
		}}}}}}
	}
	w.load(before, after)
	w.serve("192.0.2.1", 80, w.long(), "Debian", "server:1.4")
	w.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:apache:http_server:2.4.38:*:*:*:*:*:*:*}'`)
	w.want("what nobody repairs is news", w.drain(), "d1 vuln.new false CVE-2024-0002")
	w.want("the matches", w.lines(`SELECT cve_id, confidence, caveats::text FROM vuln_matches ORDER BY 1`), "CVE-2024-0001 possible {packaged}", "CVE-2024-0002 likely {}")
}

// Attackers use a flaw in HTTP/2. Whoever has it off isn't woken, and hears of it once somebody turns it on.
func TestIntegrationOnlyWithHTTP2(t *testing.T) {
	t.Parallel()
	const reset = "CVE-2023-44487"
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	c := w.record(reset, "", "", "high")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{
		{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", EndExcluding: "1.25.3"}, {Vulnerable: true, Criteria: "cpe:2.3:a:eclipse:jetty:*:*:*:*:*:*:*:*", EndExcluding: "9.4.53"},
	}}}}}
	w.load(c)
	w.kev(reset)
	web := func(port int, cpe string, alpn ...string) {
		t.Helper()
		whole, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Status: 200}, Ssl: &enrichv1.Ssl{Alpn: alpn}, Data: "HTTP/1.1 200 OK"})
		if err != nil {
			t.Fatal(err)
		}
		w.serve("192.0.2.1", port, w.long(), "", "server:1.4")
		w.exec(`UPDATE active_services SET protocol = 'http', cpes = ARRAY[$2], service = $3 WHERE port = $1`, port, cpe, whole)
	}
	const why = `SELECT port, confidence, caveats::text FROM vuln_matches ORDER BY 1`
	web(80, "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*")
	web(8080, "cpe:2.3:a:eclipse:jetty:8.1.8:*:*:*:*:*:*:*")
	w.want("nothing offers HTTP/2", w.drain())
	w.want("the old Jetty can't have it", w.lines(why), "80 possible {http2}")

	web(443, "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*", "h2")
	w.want("one port does", w.drain(), "d1 vuln.kev false "+reset, "d1 vuln.new false "+reset)
	w.want("the matches", w.lines(why), "80 possible {http2}", "443 likely {}")
}

// ssh puts OpenSSH on an address, with what it offers.
func (w *world) ssh(ip, version string, offers *enrichv1.Ssh) {
	w.t.Helper()
	whole, err := proto.Marshal(&enrichv1.Service{Protocol: "ssh", Ssh: offers})
	if err != nil {
		w.t.Fatal(err)
	}
	w.serve(ip, 22, w.long(), "", "ssh:1")
	w.exec(`UPDATE active_services SET protocol = 'ssh', cpes = ARRAY[$2], service = $3 WHERE host(ip) = $1`, ip, "cpe:2.3:a:openbsd:openssh:"+version+":*:*:*:*:*:*:*", whole)
}

// Older rules were sure of what only matters on a Mac, with GSSAPI, or with other ciphers, and have said so. Nobody hears that it's
// less now, and nobody hears of it a second time.
func TestIntegrationReadByHand(t *testing.T) {
	t.Parallel()
	const mac, gssapi, terrapin, other = "CVE-2026-106588", "CVE-2026-106555", "CVE-2023-48795", "CVE-2024-0001"
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	var list []feed.CVE
	for _, id := range []string{mac, gssapi, terrapin, other} {
		c := w.record(id, "server", "99", "high")
		c.Configurations[0].Nodes[0].Criteria[0].Criteria = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
		list = append(list, c)
	}
	w.load(list...)
	w.kev(mac, terrapin)
	w.drain()
	w.ssh("192.0.2.1", "8.1", &enrichv1.Ssh{Ciphers: []string{"aes128-ctr"}, Macs: []string{"hmac-sha2-256"}})
	w.want("only one is sure", w.drain(), "d1 vuln.new false "+other)
	const why = `SELECT cve_id, confidence, caveats::text FROM vuln_matches ORDER BY 1`
	now := []string{other + " likely {}", gssapi + " possible {gssapi}", mac + " possible {system}"}
	w.want("the matches", w.lines(why), now...)

	w.exec(`UPDATE vuln_matches SET confidence = 'likely', caveats = '{}'`)
	w.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		SELECT org_id, address_space_id, ip, transport, port, $1, confidence, caveats, platform, cpe, criterion, first_matched_at, source FROM vuln_matches WHERE cve_id = $2`, terrapin, other)
	w.exec(`INSERT INTO vuln_device_cves (org_id, device_id, cve_id, first_seen, told_new, told_kev, epss_high) SELECT 'acme', 'd1', id, $1, true, true, false FROM unnest($2::text[]) id
		ON CONFLICT (org_id, device_id, cve_id) DO UPDATE SET told_kev = true`, w.now, []string{mac, gssapi, terrapin})
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	was := w.lines(`SELECT version FROM devices`)
	if n, err := w.e.Renew(w.ctx); err != nil || n != 1 {
		t.Errorf("%d devices are compared again: %v", n, err)
	}
	w.want("less is no news", w.drain())
	w.want("the matches by the new rules", w.lines(why), now...)
	if slices.Equal(w.lines(`SELECT version FROM devices`), was) {
		t.Error("the index hasn't heard of it")
	}

	w.ssh("192.0.2.1", "8.1", &enrichv1.Ssh{KexAlgorithms: []string{"gss-group14-sha256-abc"}, Ciphers: []string{"chacha20-poly1305@openssh.com"}})
	w.want("people know of all that's sure now", w.drain())
	w.want("what it offers now", w.lines(why), terrapin+" likely {}", other+" likely {}", gssapi+" likely {}", mac+" possible {system}")
}

// Who has made a device is known once it's been classified, which can be after its services were compared. Then OpenSSH 8.0 on a
// switch isn't Red Hat's any more. That's no news about the device.
func TestIntegrationWhoHasMadeIt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	c := w.record("CVE-2024-0001", "server", "9.0", "high")
	c.Configurations[0].Nodes[0].Criteria[0].Criteria = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
	w.load(c)
	w.kev("CVE-2024-0001")
	w.ssh("192.0.2.1", "8.0", nil)
	w.want("nobody knows who has made it", w.drain())
	const why, queue = `SELECT confidence, caveats::text FROM vuln_matches`, `SELECT rematch, baseline FROM vuln_queue`
	w.want("it could be Red Hat's", w.lines(why), "possible {packaged}")

	w.device("d2")
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'd2', 'maker', 'Extreme Networks', 1, false, 'mac', '', '[]')`)
	w.want("there's nothing to compare on another one", w.lines(queue))
	w.exec(`DELETE FROM device_facts`)

	fact := func(value string, probably bool) {
		t.Helper()
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'd1', 'maker', $1, 1, $2, 'mac', '', '[]')
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, probably = EXCLUDED.probably, confidence = 0.9`, value, probably)
	}
	fact("Extreme Networks", true)
	w.want("a guess is no reason to compare", w.lines(queue))
	fact("Extreme Networks", false)
	w.want("it's compared, and that's no news", w.lines(queue), "true true")
	w.want("people read of it later", w.drain(), "d1 vuln.kev new_data CVE-2024-0001", "d1 vuln.new new_data CVE-2024-0001")
	w.want("it's the maker's", w.lines(why), "likely {}")
	fact("Extreme Networks", false)
	w.want("the same again", w.lines(queue))
	fact("Dell", false)
	w.want("a computer", w.drain())
	w.want("it could be Red Hat's again", w.lines(why), "possible {packaged}")
	fact("Extreme Networks", false)
	w.drain()
	w.exec(`DELETE FROM device_facts`)
	w.want("nobody knows any more", w.drain())
	w.want("it could be Red Hat's once more", w.lines(why), "possible {packaged}")

	// Whoever deletes a device leaves nothing behind.
	fact("Extreme Networks", false)
	w.drain()
	w.exec(`UPDATE devices SET status = 'retired'`)
	w.exec(`DELETE FROM vuln_queue`)
	w.exec(`DELETE FROM device_facts`)
	w.want("a device that's gone", w.lines(queue))
}

// If the rules have changed, and there's much new data as well, it's the data that people hear of.
func TestIntegrationRulesAndData(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.drain()
	for i, data := range []bool{false, true} {
		w.step(time.Hour)
		id := fmt.Sprintf("CVE-2024-000%d", i)
		w.load(w.record(id, "server", "2.0", "high"))
		w.exec(`DELETE FROM vuln_queue`)
		w.exec(`DELETE FROM vuln_news`)
		w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
		if _, err := w.e.Renew(w.ctx); err != nil {
			t.Fatal(err)
		}
		if data {
			w.exec(`UPDATE vuln_queue SET baseline = true`)
		}
		w.want(id, w.drain(), "d1 vuln.new "+map[bool]string{false: "new_rules", true: "new_data"}[data]+" "+id)
	}
}

func TestIntegrationDevicesThatChange(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, id := range []string{"d1", "d2", "d3"} {
		w.device(id)
	}
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "other", "2.0", "high"))
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("a service", w.drain(), "d1 vuln.new false CVE-2024-0001")

	// The device gets another address, and its old one goes to somebody else.
	w.bind("d1", "192.0.2.9")
	w.serve("192.0.2.9", 80, w.long(), "", "server:1.4")
	w.want("another address", w.drain())
	w.bind("d2", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("another device", w.drain(), "d2 vuln.new false CVE-2024-0001")

	// d2 turns out to be a part of d3. Nobody hears of the same thing again.
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd3' WHERE device_id = 'd2'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd2', 'd3', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'd3' WHERE device_id = 'd2'`)
	w.want("after a merge", w.drain())
	w.serve("192.0.2.1", 81, w.long(), "", "other:1.4", "server:1.4")
	w.want("after a merge, something new", w.drain(), "d3 vuln.new false CVE-2024-0002")
	w.want("what's remembered", w.lines(`SELECT device_id, cve_id FROM vuln_device_cves ORDER BY 1, 2`), "d1 CVE-2024-0001", "d3 CVE-2024-0001", "d3 CVE-2024-0002")
	w.want("the software", w.lines(`SELECT DISTINCT device_id, product FROM vuln_device_products ORDER BY 1, 2`), "d1 server", "d3 other", "d3 server")

	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'd1'`)
	w.step(time.Hour)
	w.load(w.record("CVE-2024-0003", "server", "2.0", "high"))
	w.want("a retired device", w.drain(), "d3 vuln.new false CVE-2024-0003")
}

func (w *world) suppress(s Suppression) (string, error) {
	w.t.Helper()
	s.OrgID, s.By = "acme", "u1"
	if s.Reason == "" {
		s.Reason = Accepted
	}
	var id string
	err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) (err error) {
		id, err = Suppress(w.ctx, tx, s, w.now)
		return err
	})
	return id, err
}

func (w *world) unsuppress(id string) error {
	return pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error { return Unsuppress(w.ctx, tx, "acme", id, w.now) })
}

func TestIntegrationSuppressions(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.device("d2")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "2.0", "high"))
	w.drain()
	version := func() string { return w.lines(`SELECT version FROM devices WHERE device_id = 'd1'`)[0] }

	// Before there's anything to tell: one on every port, and one on one of two ports.
	everywhere, err := w.suppress(Suppression{DeviceID: "d1", CVE: "CVE-2024-0001", Note: " it's in a lab ", Expires: w.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.suppress(Suppression{DeviceID: "d1", CVE: "CVE-2024-0002", Port: 80, Reason: FalsePositive}); err != nil {
		t.Fatal(err)
	}
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("both are suppressed", w.drain())
	w.serve("192.0.2.1", 81, w.long(), "", "server:1.4")
	w.want("on another port", w.drain(), "d1 vuln.new false CVE-2024-0002")
	w.want("the matches stay", w.lines(`SELECT count(*) FROM vuln_matches`), "4")

	if _, err := w.suppress(Suppression{DeviceID: "d1", CVE: "CVE-2024-0001"}); !errors.Is(err, ErrSuppressed) {
		t.Errorf("the same once more: %v", err)
	}
	for name, s := range map[string]Suppression{
		"an unknown device":   {DeviceID: "d9", CVE: "CVE-2024-0001"},
		"an unknown CVE":      {DeviceID: "d1", CVE: "CVE-2024-9999"},
		"a date in the past":  {DeviceID: "d1", CVE: "CVE-2024-0002", Expires: w.now},
		"another reason":      {DeviceID: "d1", CVE: "CVE-2024-0002", Reason: "because"},
		"a port over 65535":   {DeviceID: "d1", CVE: "CVE-2024-0002", Port: 70000},
		"a note that's long":  {DeviceID: "d1", CVE: "CVE-2024-0002", Note: strings.Repeat("é", MaxNote+1)},
		"a note with escapes": {DeviceID: "d1", CVE: "CVE-2024-0002", Note: "\x1b[31m"},
	} {
		if _, err := w.suppress(s); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}

	// It runs out, and then somebody hears of it.
	before := version()
	w.step(time.Hour)
	w.want("after an hour", w.drain(), "d1 vuln.new false CVE-2024-0001")
	if version() == before {
		t.Error("the index isn't told that a suppression has run out")
	}
	if err := w.unsuppress(everywhere); !errors.Is(err, ErrNotFound) {
		t.Errorf("taking back one that has run out: %v", err)
	}
	again, err := w.suppress(Suppression{DeviceID: "d1", CVE: "CVE-2024-0001"})
	if err != nil {
		t.Fatalf("suppressing it again: %v", err)
	}
	before = version()
	w.want("suppressing something that people know", w.drain())
	if version() == before {
		t.Error("the index isn't told of a suppression")
	}

	// It goes along when the device turns out to be another one, and so does what nobody has been told yet.
	w.exec(`DELETE FROM vuln_device_cves`)
	w.serve("192.0.2.1", 81, w.long(), "Windows", "server:1.4")
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd2' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'd2' WHERE device_id = 'd1'`)
	w.want("after a merge", w.drain(), "d2 vuln.new false CVE-2024-0002")
	if err := w.unsuppress(again); err != nil {
		t.Fatal(err)
	}
	w.want("after taking it back", w.drain(), "d2 vuln.new false CVE-2024-0001")
	// By its old name.
	if _, err := w.suppress(Suppression{DeviceID: "d1", CVE: "CVE-2024-0002"}); err != nil {
		t.Errorf("suppressing by the ID from before the merge: %v", err)
	}
	w.want("whose it is", w.lines(`SELECT device_id FROM vuln_suppressions WHERE ended_at IS NULL AND port IS NULL`), "d2")
}

// What somebody has suppressed while two devices were one was about both. So once they're two again, it also counts for the
// services that go along. What's from before that was about the one that it's on.
func TestIntegrationSuppressionsOfAPart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.device("d2")
	w.bind("d1", "192.0.2.1")
	w.bind("d1", "192.0.2.2")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "2.0", "high"), w.record("CVE-2024-0003", "other", "2.0", "high"))
	w.serve("192.0.2.1", 80, w.long(), "", "other:1.4")
	w.serve("192.0.2.2", 80, w.long(), "", "server:1.4")
	w.drain()
	set := func(s Suppression) {
		t.Helper()
		if _, err := w.suppress(s); err != nil {
			t.Fatal(err)
		}
	}
	set(Suppression{DeviceID: "d1", CVE: "CVE-2024-0002"})
	w.step(time.Hour)
	merged := w.now
	w.step(time.Hour)
	set(Suppression{DeviceID: "d1", CVE: "CVE-2024-0001", Port: 80, Note: "it's in a lab"})
	set(Suppression{DeviceID: "d1", CVE: "CVE-2024-0003"})

	w.exec(`UPDATE bindings SET device_id = 'd2' WHERE ip = '192.0.2.2'`)
	w.exec(`UPDATE active_services SET device_id = 'd2' WHERE ip = '192.0.2.2'`)
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return Parted(t.Context(), tx, "acme", "d1", "d2", merged) }); err != nil {
		t.Fatal(err)
	}
	w.want("what the new one has", w.lines(`SELECT cve_id || ' ' || port || ' ' || note FROM vuln_suppressions WHERE device_id = 'd2' AND ended_at IS NULL`), "CVE-2024-0001 80 it's in a lab")
	w.want("what stays", w.lines(`SELECT cve_id FROM vuln_suppressions WHERE device_id = 'd1' AND ended_at IS NULL ORDER BY 1`), "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003")
}

// Every match is asked for its suppressions, and there can be many of both.
func TestIntegrationManySuppressions(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, 3000) i`)
	w.exec(`INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, reason, created_by, created_at)
		SELECT 'acme', 's' || i, 'd' || i, 'CVE-2020-' || 1000 + i, 'accepted', 'u1', now() FROM generate_series(1, 3000) i`)
	plan := strings.Join(w.lines(`EXPLAIN SELECT 1 FROM unnest($1::text[]) c (cve_id) WHERE `+Suppressed("'acme'", "'d7'", "c.cve_id", "80", "now()"), []string{"CVE-2020-1007"}), "\n")
	if !strings.Contains(plan, "vuln_suppressions_cve") {
		t.Errorf("it goes through all of them:\n%s", plan)
	}
}

// While Panoptes is upgraded, an old process and a new one work on the same queue. Whatever the new one
// has put in there is compared by its rules in the end.
func TestIntegrationTwoGenerations(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	for i, id := range []string{"d1", "d2"} {
		w.device(id)
		w.bind(id, fmt.Sprintf("192.0.2.%d", i+1))
		w.serve(fmt.Sprintf("192.0.2.%d", i+1), 80, w.long(), "", "server:1.4")
	}
	generation := func(rules int) *Engine {
		e := NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler))
		e.rules = rules
		return e
	}
	step := func(what string, e *Engine, want int) {
		t.Helper()
		if n, err := e.Step(w.ctx, 10); err != nil || n != want {
			t.Errorf("%s: it's done with %d devices (%v), want %d", what, n, err, want)
		}
	}
	renew := func(what string, e *Engine, want int) {
		t.Helper()
		if n, err := e.Renew(w.ctx); err != nil || n != want {
			t.Errorf("%s: %d devices are to be compared again (%v), want %d", what, n, err, want)
		}
	}
	const queue, rules = `SELECT device_id FROM vuln_queue ORDER BY 1`, `SELECT rules FROM vuln_rules`
	before, after := generation(7), generation(8)
	step("an organization that nobody has seen to", before, 2)
	w.want("the rules", w.lines(rules), "7")

	renew("the upgrade", after, 2)
	step("the old one meanwhile", before, 0)
	w.want("what's left for the new one", w.lines(queue), "d1", "d2")
	late := generation(7)
	renew("an old one that starts after the new one", late, 0)
	step("that one", late, 0)
	w.want("the rules after that", w.lines(rules), "8")
	step("the new one", after, 2)
	w.want("the queue", w.lines(queue))
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.5")
	step("a service that changes, for the old one", before, 0)
	step("and for the new one", after, 1)

	// The old one is in the middle of a device when the new one comes. Somebody has the service, so that it
	// stops there.
	block, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback(context.WithoutCancel(w.ctx)) }()
	w.exec(`DELETE FROM vuln_matches`)
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, false)`)
	if _, err := block.Exec(w.ctx, `SELECT 1 FROM active_services WHERE device_id = 'd1' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		n, err := after.Step(w.ctx, 1)
		if n != 1 && err == nil {
			err = fmt.Errorf("it's done with %d devices", n)
		}
		result <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); len(w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database()`)) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it doesn't get to the service")
		}
	}
	newest := generation(9)
	renew("another upgrade in the middle of that", newest, 2)
	if err := block.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	w.want("nothing is lost", w.lines(queue), "d1", "d2")
	step("the newest one", newest, 2)
	w.want("the queue in the end", w.lines(queue))
}

// Somebody returns to the version before. It would leave the devices to the newer one forever, so upgrade.sh takes
// the rules back once that one has stopped. Whoever returns in another way hears of it.
func TestIntegrationGoingBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	var said bytes.Buffer
	log := slog.New(slog.NewTextHandler(&said, nil))
	before, after := NewEngine(w.pool, w.e.cfg, log), NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler))
	before.rules, after.rules = 7, 8
	for _, e := range []*Engine{before, after} {
		if _, err := e.Renew(w.ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Step(w.ctx, 10); err != nil {
			t.Fatal(err)
		}
	}
	w.events()
	var left behind
	look := func(what string, warned bool) {
		t.Helper()
		said.Reset()
		if err := before.lookBack(w.ctx, &left); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(said.String(), "a newer version of Panoptes was here") && strings.Contains(said.String(), "UPDATE vuln_rules SET rules = 0"); got != warned {
			t.Errorf("%s: it says %q", what, said.String())
		}
	}

	w.load(w.record("CVE-2024-0002", "server", "2.0", "high"))
	if n, err := before.Step(w.ctx, 10); err != nil || n != 0 {
		t.Errorf("the old one is done with %d devices: %v", n, err)
	}
	look("during the upgrade", false)
	w.step(patience - time.Minute)
	look("still during the upgrade", false)
	w.step(time.Minute)
	look("after it", true)
	w.step(time.Hour)
	look("once more", false)

	w.exec(`UPDATE vuln_rules SET rules = 0`) // what Retake and upgrade.sh say
	if n, err := before.Renew(w.ctx); err != nil || n != 1 {
		t.Errorf("the old one compares %d devices again: %v", n, err)
	}
	if n, err := before.Step(w.ctx, 10); err != nil || n != 1 {
		t.Errorf("now the old one is done with %d devices: %v", n, err)
	}
	w.want("the news", w.events(), "d1 vuln.new false CVE-2024-0002")
	look("everything is well", false)
	if left != (behind{}) {
		t.Errorf("it still remembers %+v", left)
	}
}

// The new process renews the organization while the old one is looking up what it has to do. Then the old one
// mustn't take the new one's job for its own.
func TestIntegrationUpgradeBeforeTheJob(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.drain()
	before, after := NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler)), NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler))
	before.rules, after.rules = w.e.rules, w.e.rules+1
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, false)`)

	// The old one can read anything but the queue, until the upgrade is over.
	upgrade, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upgrade.Rollback(context.WithoutCancel(w.ctx)) }()
	if _, err := upgrade.Exec(w.ctx, `LOCK TABLE vuln_queue IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- before.store.Update(w.ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return before.look(ctx, tx, job{org: "acme", id: "d1"})
		})
	}()
	for deadline := time.Now().Add(20 * time.Second); len(w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database()`)) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it doesn't get to the queue")
		}
	}
	if n, err := after.renew(w.ctx, upgrade); err != nil || n != 1 {
		t.Fatalf("the upgrade puts %d devices in the queue: %v", n, err)
	}
	if err := upgrade.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, errNewer) {
		t.Errorf("the old one says %v, want that a newer one sees to it", err)
	}
	w.want("the new one's job", w.lines(`SELECT device_id FROM vuln_queue`), "d1")
	if n, err := after.Step(w.ctx, 10); err != nil || n != 1 {
		t.Errorf("the new one is done with %d devices: %v", n, err)
	}
	w.want("the queue in the end", w.lines(`SELECT device_id FROM vuln_queue`))
}

// Somebody connects a device, people hear of it, and the first scan finds what attackers use already.
// That can't wait for a digest.
func TestIntegrationFirstScans(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "2.0", "critical"), w.record("CVE-2024-0003", "server", "2.0", "low"))
	w.kev("CVE-2024-0002")
	w.epss(map[string]float32{"CVE-2024-0003": 0.9})
	w.step(2 * time.Hour)
	const all = "CVE-2024-0002,CVE-2024-0001,CVE-2024-0003"
	for i, tt := range []struct {
		what    string
		prepare func(id string)
		looked  time.Duration
		want    []string
	}{
		{"it was news", func(id string) { w.arrives(id, true) }, 0,
			[]string{"vuln.epss first_scan CVE-2024-0003", "vuln.kev false CVE-2024-0002", "vuln.new first_scan " + all}},
		{"it was there when Panoptes came", func(id string) { w.arrives(id, false) }, 0,
			[]string{"vuln.epss true CVE-2024-0003", "vuln.kev true CVE-2024-0002", "vuln.new true " + all}},
		{"nobody remembers", func(string) {}, 0,
			[]string{"vuln.epss true CVE-2024-0003", "vuln.kev true CVE-2024-0002", "vuln.new true " + all}},
		{"it was there once, and came as another one", func(id string) { w.arrives(id, false); w.step(time.Hour); w.arrives(id, true) }, 0,
			[]string{"vuln.epss first_scan CVE-2024-0003", "vuln.kev false CVE-2024-0002", "vuln.new first_scan " + all}},
		{"it was news before it was merged", func(id string) {
			w.device("old-" + id)
			w.arrives("old-"+id, true)
			w.exec(`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, "old-"+id, id)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, "old-"+id, id, w.now)
		}, 0, []string{"vuln.epss first_scan CVE-2024-0003", "vuln.kev false CVE-2024-0002", "vuln.new first_scan " + all}},
		{"after its first scan", func(id string) { w.arrives(id, true) }, 48 * time.Hour,
			[]string{"vuln.epss false CVE-2024-0003", "vuln.kev false CVE-2024-0002", "vuln.new false " + all}},
	} {
		id, ip := fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", i+1)
		w.device(id)
		tt.prepare(id)
		w.bind(id, ip)
		w.serve(ip, 80, w.now.Add(-tt.looked), "", "server:1.4")
		var want []string
		for _, line := range tt.want {
			want = append(want, id+" "+line)
		}
		w.want(tt.what, w.drain(), want...)
	}

	// Everything is compared again while it's being looked at for the first time. It's still a new device.
	w.device("d9")
	w.arrives("d9", true)
	w.bind("d9", "192.0.2.99")
	w.serve("192.0.2.99", 80, w.now, "", "server:1.4")
	w.exec(`UPDATE vuln_queue SET baseline = true`)
	w.want("in the middle of a bulk change", w.drain(), "d9 vuln.epss first_scan CVE-2024-0003", "d9 vuln.kev false CVE-2024-0002", "d9 vuln.new first_scan "+all)
}

// The index has to hear of a change even if the device is waiting to be compared again, and that finds
// nothing new.
func TestIntegrationChangesThatMeet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.drain()
	version := func() string { return w.lines(`SELECT version FROM devices WHERE device_id = 'd1'`)[0] }
	oses := []string{"Windows", "", "Windows", "", "Windows", ""}
	for i, change := range []struct {
		what string
		do   func()
	}{
		{"nothing", func() {}},
		{"a suppression", func() {
			if _, err := w.suppress(Suppression{DeviceID: "d1", CVE: "CVE-2024-0001"}); err != nil {
				t.Fatal(err)
			}
		}},
		{"a CVE that's exploited", func() { w.kev("CVE-2024-0001") }},
		{"a score", func() { w.epss(map[string]float32{"CVE-2024-0001": 0.7}) }},
		{"another severity", func() { w.step(time.Hour); w.load(w.record("CVE-2024-0001", "server", "2.0", "critical")) }},
	} {
		for _, first := range []bool{true, false} {
			before := version()
			if first {
				w.serve("192.0.2.1", 80, w.long(), oses[i], "server:1.4")
			}
			change.do()
			if !first {
				w.serve("192.0.2.1", 80, w.long(), oses[i+1], "server:1.4")
			}
			w.drain()
			if told := version() != before; told != (i > 0) {
				t.Errorf("%s, with the service changed before it (%t): the index is told: %t", change.what, first, told)
			}
			if first && i > 0 { // undo it, for the other way around
				w.exec(`UPDATE vuln_suppressions SET ended_at = created_at`)
				w.kev("CVE-2024-9999")
				w.epss(map[string]float32{"CVE-2024-0001": 0.1})
				w.step(time.Hour)
				w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
				w.drain()
			}
		}
	}
}

// What's waiting for a device goes on to the one that it becomes a part of.
func TestIntegrationMergedWhileWaiting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.device("d2")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("a service", w.drain(), "d1 vuln.new false CVE-2024-0001")
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd2' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'd2' WHERE device_id = 'd1'`)
	w.drain()

	// As if somebody had put it in before the merge, and only finished now.
	w.exec(`INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2024-0001', 'Example', $1, '', false)`, w.now)
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, reindex, baseline) VALUES ('acme', 'd1', false, true, false)`)
	w.want("something about the old device", w.drain(), "d2 vuln.kev false CVE-2024-0001")

	// The service still says that it's the old one's. It has an address, and that's the other one's.
	w.exec(`UPDATE active_services SET cpes = ARRAY ['cpe:2.3:a:example:server:2.5:*:*:*:*:*:*:*']`)
	w.drain()
	w.want("what's left after an update", w.lines(matches))

	// Why it was in there goes along.
	for _, why := range []string{"rematch", "reindex", "baseline", "renewed"} {
		w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, reindex, baseline, renewed) VALUES ('acme', 'd1', $1 = 'rematch', $1 = 'reindex', $1 = 'baseline', $1 = 'renewed')`, why)
		if _, err := w.e.Step(w.ctx, 1); err != nil {
			t.Fatal(err)
		}
		w.want(why, w.lines(`SELECT device_id FROM vuln_queue WHERE (rematch, reindex, baseline, renewed) = ($1 = 'rematch', $1 = 'reindex', $1 = 'baseline', $1 = 'renewed')`, why), "d2")
		w.drain()
	}
}

// One bad device doesn't hold up the others, and several engines don't get in each other's way.
func TestIntegrationManyEngines(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	for i := range 30 {
		id, ip := fmt.Sprintf("d%02d", i), fmt.Sprintf("192.0.2.%d", i+1)
		w.device(id)
		w.bind(id, ip)
		w.serve(ip, 80, w.long(), "", "server:1.4")
	}
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'nobody', true, false)`)
	results := make(chan error, 4)
	for range 4 {
		e := NewEngine(w.pool, Config{Now: func() time.Time { return w.now }}, slog.New(slog.DiscardHandler))
		go func() {
			for {
				rows, err := w.pool.Query(w.ctx, `SELECT 1 FROM vuln_queue LIMIT 1`)
				left := err == nil && rows.Next()
				if rows != nil {
					rows.Close()
				}
				if _, stepErr := e.Step(w.ctx, 10); stepErr != nil || err != nil || !left {
					results <- errors.Join(err, stepErr)
					return
				}
			}
		}()
	}
	for range 4 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if events := w.drain(); len(events) != 30 {
		t.Errorf("there are %d events, want one for each of 30 devices", len(events))
	}
	w.want("the matches", w.lines(`SELECT count(*) FROM vuln_matches`), "30")
}

// The role needs a login that may write public data, and says so if it hasn't got one.
func TestIntegrationNeedsItsOwnLogin(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	if err := mayWrite(t.Context(), d.App); err == nil || !strings.Contains(err.Error(), "PANOPTES_VULNDATA_DB_URL") {
		t.Errorf("as the application: %v, want an error that says what to do", err)
	}
	if err := mayWrite(t.Context(), d.Vulndata(t)); err != nil {
		t.Errorf("as the role vulndata: %v", err)
	}
}

// fakeSource answers like the real ones, out of a list.
type fakeSource struct {
	cves  []feed.CVE
	page  int
	err   error // for the next NVD request
	moved bool  // the list changes after the first page
	at    time.Time
	// during happens during the next request.
	during func()
	asked  []string
}

func (f *fakeSource) NVD(_ context.Context, w *feed.Window, start int) (*feed.Page, error) {
	f.asked = append(f.asked, fmt.Sprintf("%t %d", w != nil, start))
	if err := f.err; err != nil {
		f.err = nil
		return nil, err
	}
	if do := f.during; do != nil {
		f.during = nil
		do()
	}
	list := f.cves
	if f.moved && start > 0 {
		f.moved = false
		list = list[1:]
	}
	return &feed.Page{Start: start, At: f.at, Total: len(list), CVEs: list[min(start, len(list)):min(start+f.page, len(list))]}, nil
}

func (f *fakeSource) Support(context.Context) (*feed.Support, error) {
	return nil, errors.New("not now")
}
func (f *fakeSource) Debian(context.Context, time.Time, string) (*feed.DistroFixes, error) {
	return nil, errors.New("not now")
}
func (f *fakeSource) Ubuntu(context.Context, time.Time, string) (*feed.DistroFixes, error) {
	return nil, errors.New("not now")
}
func (f *fakeSource) KEV(context.Context) (*feed.KEV, error)   { return nil, errors.New("not now") }
func (f *fakeSource) EPSS(context.Context) (*feed.EPSS, error) { return nil, errors.New("not now") }

// Whoever runs Panoptes sees in the log how much of what vendors write is left out.
func TestIntegrationCountsWhatIsNotClear(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	f := &fakeSource{page: 1}
	for i, version := range []string{"1.2 build 3 and earlier", "1.2 and earlier", "some"} {
		c := w.record(fmt.Sprintf("CVE-2024-%04d", i), "server", "2.0", "high")
		c.Statements = []vendor.Statement{{Vendor: "F5", Product: "NGINX", Versions: []vendor.Version{{Version: version, Status: "affected"}}}}
		c.Read()
		f.cves = append(f.cves, c)
	}
	var said bytes.Buffer
	s := &syncer{pool: w.pool, catalog: w.c, from: f, log: slog.New(slog.NewTextHandler(&said, nil)), now: func() time.Time { return w.now }}
	const line = "they're left out"
	if _, _, err := s.nvd(t.Context()); err != nil || strings.Count(said.String(), line) != 1 || !strings.Contains(said.String(), "versions=2") {
		t.Errorf("it says %q (%v), want 2 versions that aren't clear", said.String(), err)
	}

	said.Reset()
	w.step(3 * time.Hour)
	f.cves = f.cves[1:2]
	if _, _, err := s.nvd(t.Context()); err != nil || strings.Contains(said.String(), line) {
		t.Errorf("it says %q (%v), and all of that is clear", said.String(), err)
	}
}

func TestIntegrationFetchesTheNVD(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	f := &fakeSource{page: 2}
	for i := range 5 {
		f.cves = append(f.cves, w.record(fmt.Sprintf("CVE-2024-%04d", i), "server", "2.0", "high"))
	}
	s := &syncer{pool: w.pool, catalog: w.c, from: f, log: slog.New(slog.DiscardHandler), now: func() time.Time { return w.now }}
	if out, more, err := s.nvd(t.Context()); err != nil || more || out.Records != 5 {
		t.Fatalf("the first load: %+v, %t, %v", out, more, err)
	}
	w.want("what it asked for", f.asked, "false 0", "false 2", "false 4")

	// A failure on the way. The next try goes on from there.
	w.step(3 * time.Hour)
	f.asked = nil
	if l, err := w.c.NextLoad(t.Context()); err != nil {
		t.Fatal(err)
	} else if _, err := w.c.Add(t.Context(), l, &feed.Page{Total: 5, CVEs: f.cves[:2]}); err != nil {
		t.Fatal(err)
	}
	f.err = errors.New("busy")
	if _, _, err := s.nvd(t.Context()); err == nil {
		t.Fatal("it doesn't say that a request failed")
	}
	if _, _, err := s.nvd(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want("what it asked for after a failure", f.asked, "true 2", "true 2", "true 4")

	// The list changes under it, so it starts again.
	w.step(3 * time.Hour)
	f.asked, f.moved = nil, true
	if _, _, err := s.nvd(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want("what it asked for when the list changed", f.asked, "true 0", "true 2", "true 0", "true 2", "true 4")

	// Somebody imports a bundle while it's fetching. It starts again from that one.
	w.step(3 * time.Hour)
	f.asked, f.during = nil, func() {
		done := false
		if _, err := w.c.ApplyAll(t.Context(), catalog.Source{Version: vendor.Edition, AsOf: w.now, Records: len(f.cves), Kept: true}, func() (list []feed.CVE, err error) {
			if !done {
				list, done = f.cves, true
			}
			return list, nil
		}); err != nil {
			t.Error(err)
		}
	}
	if _, _, err := s.nvd(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want("what it asked for when a bundle came", f.asked, "true 0", "true 0", "true 2", "true 4")

	// This clock is ahead by a year, and then right again. Nothing goes missing, and it doesn't ask over and over.
	w.step(3 * time.Hour)
	f.at = w.now
	w.step(365 * 24 * time.Hour)
	for part := range 3 {
		if _, more, err := s.nvd(t.Context()); err != nil || more {
			t.Fatalf("with the clock ahead, part %d: more is %t, %v", part, more, err)
		}
	}
	if have, err := w.c.Sources(t.Context()); err != nil || have[catalog.NVD].AsOf.After(f.at) {
		t.Errorf("with the clock ahead, the data is as of %s (%v), and the NVD's clock says %s", have[catalog.NVD].AsOf, err, f.at)
	}
	w.now, f.at = f.at.Add(time.Hour), time.Time{}

	// After half a year, one window isn't enough.
	w.step(180 * 24 * time.Hour)
	if _, more, err := s.nvd(t.Context()); err != nil || !more {
		t.Errorf("after half a year: more is %t, %v", more, err)
	}
	if _, more, err := s.nvd(t.Context()); err != nil || more {
		t.Errorf("after the second part: more is %t, %v", more, err)
	}
}

// onPage has a web server of a device show the page of an application, as package results stores it. named says whether that was
// done by a version of Panoptes that knows what the NVD calls it.
func (w *world) onPage(ip string, port int, rule, version, product string, named bool) {
	w.t.Helper()
	s := &enrichv1.Service{Protocol: "http", Product: product, Data: "HTTP/1.1 200 OK", Http: &enrichv1.Http{Status: 200},
		About: []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: rule, Revision: 1, Name: rule, Version: version}}}
	cpes := []string{}
	if product == "nginx" {
		cpes = append(cpes, "cpe:2.3:a:f5:nginx:1.99.0:*:*:*:*:*:*:*")
	}
	if named {
		cpes = append(cpes, about.Default().Names(s.GetAbout())...)
	}
	s.Cpes = cpes
	b, err := proto.Marshal(s)
	if err != nil {
		w.t.Fatal(err)
	}
	w.serve(ip, port, w.long(), "")
	w.exec(`UPDATE active_services SET protocol = 'http', product = $3, cpes = $4, data = $5, service = $6 WHERE ip = $1::text::inet AND port = $2`, ip, port, product, cpes, s.GetData(), b)
}

// Since an update, Panoptes knows what the NVD calls an application that it has recognized for long. Nothing has happened to the
// devices, so nobody gets an alert, not even for what's exploited. What happens to them after that is news.
func TestIntegrationApplicationsThatGetAName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.e.Renew(w.ctx); err != nil { // the version before was here
		t.Fatal(err)
	}
	for i, id := range []string{"d1", "d2", "d3"} {
		w.device(id)
		w.bind(id, fmt.Sprintf("192.0.2.%d", i+1))
	}
	one := w.record("CVE-2026-0001", "", "", "high")
	one.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", EndExcluding: "12.0.3"}}}}}}
	two := w.record("CVE-2026-0002", "", "", "critical")
	two.Configurations = one.Configurations
	w.load(one, two)
	w.kev("CVE-2026-0002")
	w.onPage("192.0.2.1", 3000, "grafana", "12.0.2", "", false)
	w.onPage("192.0.2.2", 443, "grafana", "12.0.2", "nginx", false)
	w.onPage("192.0.2.3", 3000, "grafana", "12.0.4", "", false)
	w.want("before the update", w.drain())
	w.want("the matches before it", w.lines(matches))

	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if n, err := w.e.Renew(w.ctx); err != nil || n != 3 {
		t.Fatalf("%d devices are compared again (%v), want 3", n, err)
	}
	// Of what nginx passes on, only the exploited one is worth a line, and that's as quiet.
	w.want("the news of the update", w.drain(), "d1 vuln.kev new_rules CVE-2026-0002", "d1 vuln.new new_rules CVE-2026-0002,CVE-2026-0001", "d2 vuln.kev new_rules CVE-2026-0002*")
	all := []string{"192.0.2.1:3000 CVE-2026-0001 likely", "192.0.2.1:3000 CVE-2026-0002 likely", "192.0.2.2:443 CVE-2026-0001 possible", "192.0.2.2:443 CVE-2026-0002 possible"}
	w.want("the matches", w.lines(matches), all...)
	w.want("the one behind nginx", w.lines(`SELECT DISTINCT caveats FROM vuln_matches WHERE host(ip) = '192.0.2.2'`), "[passed_on]")
	var whole []byte
	if err := w.pool.QueryRow(w.ctx, `SELECT service FROM active_services WHERE host(ip) = '192.0.2.2'`).Scan(&whole); err != nil {
		t.Fatal(err)
	}
	s := &enrichv1.Service{}
	if err := proto.Unmarshal(whole, s); err != nil || len(s.GetCpes()) != 2 {
		t.Errorf("the service that the search shows has the names %q (%v)", s.GetCpes(), err)
	}

	// Once more, there's nothing to learn.
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if n, err := w.e.learnPages(w.ctx); err != nil || n != 0 {
		t.Errorf("the second time, %d services get a name (%v)", n, err)
	}
	if _, err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("the second time", w.drain())

	// Somebody goes back to a version with the holes. That's news.
	w.onPage("192.0.2.3", 3000, "grafana", "12.0.1", "", true)
	w.want("another version", w.drain(), "d3 vuln.kev false CVE-2026-0002", "d3 vuln.new false CVE-2026-0002,CVE-2026-0001")
}

// Something has happened to a service, and nobody has heard of it when the update comes. It stays news.
func TestIntegrationNewsBeforeAnApplicationGetsAName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.e.Renew(w.ctx); err != nil { // the version before was here
		t.Fatal(err)
	}
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	c := w.record("CVE-2026-0001", "", "", "high")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", EndExcluding: "12.0.3"}}}}}}
	w.load(c)
	w.onPage("192.0.2.1", 3000, "grafana", "12.0.2", "", false)
	w.want("before that", w.drain())
	w.exec(`INSERT INTO vuln_news (org_id, device_id, what) SELECT 'acme', 'd1', vuln_place(s) FROM active_services s`)
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if _, err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("the news", w.drain(), "d1 vuln.new false CVE-2026-0001")
}

// When every CVE is fetched once more, such as after an update of Panoptes, people hear at once of what was published since
// the last time, also if it's exploited already. The others that turn up go into a digest.
func TestIntegrationPublishedBeforeAWholeLoad(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.drain() // or else the service itself is news
	first := w.record("CVE-2024-0001", "server", "2.0", "high")
	w.load(first)
	w.want("the first load", w.drain(), "d1 vuln.new new_data CVE-2024-0001")

	w.step(3 * time.Hour)
	before, after := w.record("CVE-2024-0002", "server", "2.0", "high"), w.record("CVE-2026-0003", "server", "2.0", "high")
	before.Published, after.Published = w.now.AddDate(0, -1, 0), w.now.Add(-time.Hour)
	w.kev("CVE-2026-0003")
	w.want("exploited, and nobody knows what it's about", w.drain())
	w.exec(`UPDATE vuln_sources SET kept_as_of = NULL WHERE source = 'nvd'`) // so all of it is fetched
	w.load(first, before, after)
	w.want("everything once more", w.drain(), "d1 vuln.kev false CVE-2026-0003", "d1 vuln.new false CVE-2026-0003", "d1 vuln.new new_data CVE-2024-0002")
}

// When the names or rules for what vendors write have changed, the syncer reads what's there once more, with and without
// internet. What has changed at the NVD comes right after it, and nothing else is fetched.
func TestIntegrationReadsAgain(t *testing.T) {
	t.Parallel()
	for _, online := range []bool{true, false} {
		t.Run(fmt.Sprintf("online %t", online), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.device("d1")
			w.bind("d1", "192.0.2.1")
			w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen, cpes)
				VALUES ('acme', 'lan', '192.0.2.1', 'tcp', 80, 1, 'd1', 'http', 'w1', $1, $1, $1, '{cpe:2.3:a:f5:nginx:1.25.1:*:*:*:*:*:*:*}')`, w.long())
			c := w.record("CVE-2024-0001", "other", "2.0", "high")
			c.Configurations = nil // the NVD hasn't got to it yet
			c.Statements = []vendor.Statement{{Vendor: "F5", Product: "NGINX", Versions: []vendor.Version{{Version: "1.25.0", LessThan: "1.25.3", Status: "affected"}}}}
			w.load(c) // as if older rules didn't know NGINX
			w.exec(`UPDATE vuln_sources SET version = 'older' WHERE source = 'nvd'`)
			w.want("by older rules", w.drain())

			f := &fakeSource{page: 2}
			s := &syncer{pool: w.pool, catalog: w.c, log: slog.New(slog.DiscardHandler), now: func() time.Time { return w.now }}
			w.step(3 * time.Hour)
			if online {
				s.from = f
				if _, _, err := s.nvd(t.Context()); err != nil {
					t.Fatal(err)
				}
				w.want("what it asked for", f.asked, "true 0")
			} else if err := s.lead(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.want("by which rules", w.lines(`SELECT version FROM vuln_sources WHERE source = 'nvd'`), vendor.Edition)
			w.want("what's left of it", w.lines(`SELECT number FROM vuln_nvd_load`))
			w.want("the news", w.drain(), "d1 vuln.new new_data CVE-2024-0001")
			w.want("the matches", w.lines(matches), "192.0.2.1:80 CVE-2024-0001 likely")
			if !online {
				if err := s.lead(t.Context()); err != nil {
					t.Fatal(err)
				}
				w.want("the news after another look", w.drain())
			}
		})
	}
}

// Random changes to everything. Whenever the queue is empty, the matches have to be what comparing
// every service with every CVE gives, and people must have been told everything once.
func TestIntegrationRandomChanges(t *testing.T) {
	t.Parallel()
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	// One database for all of them. The server that the tests share doesn't have room for more.
	w := newWorld(t)
	first := env("VULNS_SEED", 1)
	for seed := first; seed < first+env("VULNS_ROUNDS", 5); seed++ {
		randomChanges(t, w, rand.New(rand.NewPCG(uint64(seed), 0)))
		if t.Failed() {
			t.Fatalf("failing seed: VULNS_SEED=%d VULNS_ROUNDS=1", seed)
		}
	}
}

type fakeService struct {
	os       string
	software []string
}

func randomChanges(t *testing.T, w *world, rnd *rand.Rand) {
	t.Helper()
	for _, table := range []string{"vuln_matches", "vuln_device_cves", "vuln_device_products", "vuln_cves", "vuln_kev", "vuln_epss", "active_services", "enriched_addresses", "vuln_queue", "vuln_news"} {
		w.exec(`DELETE FROM ` + table)
	}
	w.exec(`UPDATE vuln_suppressions SET ended_at = coalesce(ended_at, now())`)
	w.e.cfg.Turn = []int{1, 3, 8, 10_000}[rnd.IntN(4)] // some devices need several turns
	w.exec(`UPDATE vuln_sources SET as_of = NULL, records = 0`)
	// Devices and addresses can't be deleted, so each round has its own.
	run := fmt.Sprintf("r%d", w.now.UnixNano())
	w.events()
	const devices = 4
	name := func(i int) string { return fmt.Sprintf("%s-%d", run, i) }
	alias := map[string]string{} // merged devices
	who := func(id string) string {
		if to, ok := alias[id]; ok {
			return to
		}
		return id
	}
	holder := map[string]string{}
	// Addresses that their holder has given up, or that somebody else seems to use as well, and devices that
	// are gone.
	closed, contested, stale := map[string]bool{}, map[string]bool{}, map[string]bool{}
	counts := func(ip string) bool {
		if closed[ip] {
			return stale[holder[ip]]
		}
		return !contested[ip]
	}
	giveUp := func(ip string) {
		w.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2, contested = false WHERE ip = $1::text::inet AND closed_at IS NULL`, ip, w.now)
		closed[ip], contested[ip] = true, false
	}
	comeBack := func(id string) {
		w.exec(`UPDATE devices SET status = 'active' WHERE device_id = $1`, id)
		stale[id] = false
	}
	model := map[string]map[int]fakeService{}
	cves := map[string]feed.CVE{}
	kev, epss := map[string]bool{"CVE-2024-9999": true}, map[string]float32{"CVE-2024-9999": 0.1}
	type key struct {
		device, cve string
		port        int
	}
	suppressed := map[key]string{}
	told := map[string]bool{} // "<type> <device> <cve>"
	for i := range devices {
		w.device(name(i))
	}
	address := func(i int) string {
		a := netip.MustParseAddr("2001:db8::").As16()
		n := w.now.Unix()
		for b := range 6 {
			a[6+b] = byte(n >> (8 * b))
		}
		a[15] = byte(i)
		return netip.AddrFrom16(a).String()
	}
	var ips []string
	for i := range 4 {
		ips = append(ips, address(i))
		holder[ips[i]] = name(rnd.IntN(devices))
		w.bind(holder[ips[i]], ips[i])
		model[ips[i]] = map[int]fakeService{}
	}
	versions := []string{"1.0", "1.5", "2.0", "*"}
	products := []string{"server", "library", "tool"}
	ids := []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004", "CVE-2024-0005"}
	living := func() string {
		for {
			if id := name(rnd.IntN(devices)); alias[id] == "" {
				return id
			}
		}
	}

	// hear takes note of what people have been told so far. Two devices can each be told the same
	// before they turn out to be one, so it has to be called before that.
	hear := func(lines []string) {
		for _, line := range lines {
			f := strings.Fields(line)
			for cve := range strings.SplitSeq(f[3], ",") {
				if f[1] == "vuln.epss" {
					continue // that can come again
				}
				k := f[1] + " " + who(f[0]) + " " + strings.TrimSuffix(cve, "!")
				if told[k] {
					t.Errorf("somebody hears twice of %s", k)
				}
				told[k] = true
			}
		}
	}

	// Of each device: what the index shows of its vulnerabilities, and the version that it was last told
	// of. When a service goes, or gets another device, somebody else tells it. moved says that one has.
	shown := map[string][2]string{}
	moved := false
	for range 40 {
		hear(w.events())
		w.step(time.Duration(rnd.IntN(600)) * time.Second)
		switch op := rnd.IntN(25); {
		case op < 6: // a service comes, or changes
			ip, port := ips[rnd.IntN(len(ips))], 80+rnd.IntN(2)
			if closed[ip] {
				continue
			}
			s := fakeService{os: []string{"", "", "Debian", "Windows"}[rnd.IntN(4)]}
			for range rnd.IntN(3) {
				s.software = append(s.software, products[rnd.IntN(3)]+":"+versions[rnd.IntN(4)])
			}
			looked := w.long()
			if rnd.IntN(3) == 0 {
				looked = w.now
			}
			w.serve(ip, port, looked, s.os, s.software...)
			model[ip][port] = s
		case op < 7: // one goes
			ip, port := ips[rnd.IntN(len(ips))], 80+rnd.IntN(2)
			w.exec(`DELETE FROM active_services WHERE ip = $1::text::inet AND port = $2`, ip, port)
			moved = true
			delete(model[ip], port)
		case op < 8: // an address changes hands
			ip := ips[rnd.IntN(len(ips))]
			holder[ip] = living()
			w.exec(`DELETE FROM active_services WHERE ip = $1::text::inet`, ip)
			moved = true
			model[ip] = map[int]fakeService{}
			comeBack(holder[ip])
			w.bind(holder[ip], ip)
			closed[ip], contested[ip] = false, false
		case op < 9: // two devices are one
			from, to := living(), living()
			if from == to || len(alias) == devices-2 {
				continue
			}
			w.exec(`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, from, to)
			w.exec(`UPDATE device_aliases SET new_device_id = $2 WHERE new_device_id = $1`, from, to)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, from, to, w.now)
			w.exec(`UPDATE bindings SET device_id = $2 WHERE device_id = $1`, from, to)
			moved = true
			for old, now := range alias {
				if now == from {
					alias[old] = to
				}
			}
			alias[from] = to
			comeBack(to)
			for ip, h := range holder {
				holder[ip] = who(h)
			}
		case op < 13: // CVEs come, or change
			var list []feed.CVE
			for _, id := range ids {
				if rnd.IntN(3) > 0 {
					continue
				}
				c := w.record(id, products[rnd.IntN(3)], versions[1+rnd.IntN(2)], []string{"critical", "high", "low"}[rnd.IntN(3)])
				switch rnd.IntN(6) {
				case 0:
					c = w.record(id, "", "", "low")
				case 3: // nobody has repaired it
					c = w.record(id, products[rnd.IntN(3)], "", "high")
				case 1: // only on Windows
					c.Configurations[0].Operator = "AND"
					c.Configurations[0].Nodes = append(c.Configurations[0].Nodes, match.Node{Criteria: []match.Criterion{{Criteria: "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}})
				case 2: // only together with something else
					c.Configurations[0].Operator = "AND"
					c.Configurations[0].Nodes = append(c.Configurations[0].Nodes, match.Node{Criteria: []match.Criterion{{Criteria: "cpe:2.3:a:example:" + products[rnd.IntN(3)] + ":*:*:*:*:*:*:*:*"}}})
				}
				if rnd.IntN(2) == 0 {
					c = vendorSays(c, products[rnd.IntN(3)], versions[1+rnd.IntN(2)], rnd.IntN(2) == 0)
				}
				cves[id] = c
				list = append(list, c)
			}
			w.load(list...)
		case op < 14:
			id := ids[rnd.IntN(len(ids))]
			if kev[id] {
				delete(kev, id)
			} else {
				kev[id] = true
			}
			w.kev(slices.Collect(maps.Keys(kev))...)
		case op < 15:
			epss[ids[rnd.IntN(len(ids))]] = float32(rnd.IntN(11)) / 10
			w.epss(epss)
		case op < 17:
			k := key{living(), ids[rnd.IntN(len(ids))], []int{0, 80, 81}[rnd.IntN(3)]}
			s := Suppression{DeviceID: k.device, CVE: k.cve, Port: k.port}
			if rnd.IntN(2) == 0 {
				s.Expires = w.now.Add(time.Duration(1+rnd.IntN(3600)) * time.Second)
			}
			if id, err := w.suppress(s); err == nil {
				suppressed[k] = id
			} else if !errors.Is(err, ErrSuppressed) && !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
		case op < 18:
			for k, id := range suppressed {
				if err := w.unsuppress(id); err != nil && !errors.Is(err, ErrNotFound) {
					t.Fatal(err)
				}
				delete(suppressed, k)
				break
			}
		case op < 19: // somebody gives an address up, but stays
			giveUp(ips[rnd.IntN(len(ips))])
			moved = true
		case op < 20: // somebody else uses it as well, or they don't any more
			if ip := ips[rnd.IntN(len(ips))]; !closed[ip] {
				contested[ip] = !contested[ip]
				w.exec(`UPDATE bindings SET contested = $2 WHERE ip = $1::text::inet AND closed_at IS NULL`, ip, contested[ip])
				moved = true
			}
		case op < 21: // a device goes, or comes back without any of its addresses
			id := living()
			if moved = true; stale[id] {
				comeBack(id)
				break
			}
			for _, ip := range ips {
				if holder[ip] == id {
					giveUp(ip)
				}
			}
			w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = $1`, id)
			stale[id] = true
		case op < 22: // everything is compared again
			w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
			if _, err := w.e.Renew(w.ctx); err != nil {
				t.Fatal(err)
			}
		default: // some of the queue
			if _, err := w.e.Step(w.ctx, 1+rnd.IntN(3)); err != nil {
				t.Fatal(err)
			}
		}
		if rnd.IntN(4) > 0 {
			continue
		}

		hear(w.events())
		// Merged devices share what people were told.
		merged := map[string]bool{}
		for k := range told {
			f := strings.Fields(k)
			merged[f[0]+" "+who(f[1])+" "+f[2]] = true
		}
		told = merged
		hear(w.drain())

		for i := range devices {
			id := name(i)
			if alias[id] != "" {
				continue
			}
			state := strings.Join(w.lines(`
				SELECT host(s.ip), s.port, c.cve_id, c.severity, m.confidence, m.platform, m.source, coalesce(e.score, 0)::text, k.cve_id IS NOT NULL, `+
				Suppressed("'acme'", "$1::text", "c.cve_id", "s.port", "$2::timestamptz")+`
				FROM active_services s JOIN vuln_matches m USING (org_id, address_space_id, ip, transport, port) JOIN vuln_cves c USING (cve_id)
				LEFT JOIN vuln_epss e USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id) WHERE vuln_owner(s) = $1 ORDER BY 1, 2, 3`, id, w.now), "\n")
			now := [2]string{state, w.lines(`SELECT version FROM devices WHERE device_id = $1`, id)[0]}
			if before, ok := shown[id]; ok && !moved && before[0] != now[0] && before[1] == now[1] {
				t.Errorf("the index hasn't heard that %s went from\n%s\nto\n%s", id, before[0], now[0])
			}
			shown[id] = now
		}
		moved = false

		var want []string
		open := map[string]bool{} // device and CVE, for those that people should know about
		for ip, ports := range model {
			for port, s := range ports {
				if !counts(ip) {
					continue
				}
				var others []match.Service
				for ip2, ports2 := range model {
					for port2, s2 := range ports2 {
						if counts(ip2) && holder[ip2] == holder[ip] && (ip2 != ip || port2 != port) {
							others = append(others, match.Service{CPEs: namesOf(s2), OS: s2.os})
						}
					}
				}
				software := match.New(match.Service{CPEs: namesOf(s), OS: s.os}, others...)
				for id, c := range cves {
					m, ok := software.Weigh(c.Configurations, c.Vendor)
					if !ok {
						continue
					}
					if kev[id] && m.WithoutRepair() {
						m.Confidence = match.Likely
					}
					want = append(want, fmt.Sprintf("%s %d %s %s %s %s", ip, port, id, m.Source, m.Confidence, m.Platform))
					hidden := w.lines(`SELECT 1 WHERE `+Suppressed("'acme'", "$1::text", "$2::text", "$3::integer", "$4::timestamptz"), holder[ip], id, port, w.now)
					if m.Confidence == match.Likely && len(hidden) == 0 {
						open[holder[ip]+" "+id] = true
					}
				}
			}
		}
		slices.Sort(want)
		got := w.lines(`SELECT host(ip), port, cve_id, source, confidence, platform FROM vuln_matches JOIN active_services s USING (org_id, address_space_id, ip, transport, port)
			WHERE vuln_owner(s) IS NOT NULL`)
		slices.Sort(got)
		w.want("the matches", got, want...)
		for k := range open {
			_, cve, _ := strings.Cut(k, " ")
			if !told["vuln.new "+k] || kev[cve] && !told["vuln.kev "+k] {
				t.Errorf("nobody was told of %s, which is exploited: %t", k, kev[cve])
			}
		}
		if t.Failed() {
			return
		}
	}
}

func namesOf(s fakeService) []string {
	var out []string
	for _, n := range s.software {
		out = append(out, "cpe:2.3:a:example:"+n+":*:*:*:*:*:*:*")
	}
	return out
}

func TestIntegrationSupport(t *testing.T) {
	w := newWorld(t)
	for _, x := range [][3]string{
		{"windows", "11 23H2", "windows 11-23h2-w,11-23h2-e false"},
		{"windows", "10 22H2", "windows 10-22h2 true"},
		{"debian", "12.3", ""},
		{"freebsd", "13.2-RELEASE-p4", ""},
		{"openwrt", "23.05.1", ""},
		{"ios-xe", "16.12.13", ""},
		{"ios-xe", "17.9.4a", "cisco-ios-xe 17.9 false"},
		{"windows", "11 26H2", "windows 11-26h2-w,11-26h2-e false"},
		{"windows", "11 24H2 Enterprise", "windows 11-24h2-e false"}, {"windows", "11 24H2 Education", "windows 11-24h2-e false"}, {"windows", "11 24H2 IoT Enterprise", "windows 11-24h2-e false"},
		{"windows", "11 24H2 Pro", "windows 11-24h2-w false"}, {"windows", "11 24H2 Pro Education", "windows 11-24h2-w false"}, {"windows", "11 25H2 Home", "windows 11-25h2-w false"},
		{"windows", "11 24H2 Enterprise LTSC", "windows 11-24h2-e-lts false"}, {"windows", "11 24H2 IoT Enterprise LTSC", "windows 11-24h2-iot-lts false"},
		{"windows", "10 22H2 Enterprise", "windows 10-22h2 true"}, {"windows", "10 21H2 Enterprise LTSC", "windows 10-21h2-e-lts false"}, {"windows", "10 1607 Enterprise 2016 LTSB", "windows 10-1607-e-lts false"},
		{"windows", "10 21H1 Pro", "windows 10-21h1 false"}, {"windows", "10 21H2", ""}, {"windows", "10 Pro", ""}, {"windows", "7 Professional", ""}, {"windows", "Server 2025 Standard", ""},
		{"windows", "11 24H2 Enterprise or 11 25H2 Enterprise", ""}, {"windows", "10 21H1, 10 22H2 or Server 2022", ""},
		{"windows", "11 24H2, 11 25H2, 11 26H2 or Server 2025", ""},
		{"windows", "11 22H2 or 11 23H2", ""},
		{"windows", "11 24H2 or Server 2025", ""},
		{"windows", "11 24H2", ""},
		{"windows", "10", ""},
		{"debian", "", ""},
		{"ubuntu", "22.04", ""},
		{"pfsense", "13.2-RELEASE", ""},
		{"openwrt", "23.5", ""},
		{"ios-xe", "15.5(3)S4b", ""},
		{"freebsd", "13.2-STABLE", ""},
		{"openssl", "1.1.1", ""},
	} {
		got := w.lines("SELECT product,array_to_string(cycles,','),needs_extension FROM support_cycles($1,$2)", x[0], x[1])
		if strings.Join(got, ";") != x[2] {
			t.Errorf("%v got %v", x, got)
		}
	}
	w.device("d1")
	w.exec(`INSERT INTO device_facts(org_id,device_id,fact,value,confidence,probably,version,clue,rule,reasons) VALUES ('acme','d1','os','windows',1,false,'11 23H2','snmp','example','[]')`)
	w.drain() // its version is known now, which is another matter
	early, late := "2025-01-02", "2026-10-12"
	s := &feed.Support{Generated: w.now, Version: "1.2.1", License: feed.SupportLicense, Cycles: []feed.Cycle{{Product: "windows", Name: "11-23h2-w", EOL: &early}, {Product: "windows", Name: "11-23h2-e", EOL: &late}, {Product: "windows", Name: "10-22h2", EOL: &early, Extended: &late}}}
	apply := func() {
		t.Helper()
		if _, err := w.c.ApplySupport(w.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	w.want("both editions", w.lines("SELECT ends::text,shared,probable FROM device_support"), late+" true false")
	w.want("only reindex", w.lines("SELECT rematch,reindex,baseline FROM vuln_queue"), "false true false")
	w.want("no news", w.drain())
	s.Cycles[0].IsEOL = new(true)
	apply()
	w.want("status alone doesn't change the index", w.lines("SELECT device_id FROM vuln_queue"))
	s.Generated = w.now.Add(-time.Hour)
	if _, err := w.c.ApplySupport(w.ctx, s); err == nil {
		t.Fatal("accepted older data")
	}
	w.want("still there", w.lines("SELECT ends::text FROM device_support"), late)
	s.Generated = w.now
	s.Cycles[1].EOL = nil
	apply()
	w.want("no date for one edition", w.lines("SELECT ends FROM device_support"))
	w.want("withdrawal", w.lines("SELECT reindex FROM vuln_queue"), "true")
}

// The dates are from Microsoft's own pages, and are there without any download. A build that a PC has as well says nothing.
func TestIntegrationSupportOfWindowsServer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := 0
	for version, ends := range map[string]string{
		"Server 2008": "2020-01-14", "Server 2008 R2": "2020-01-14", "Server 2012": "2023-10-10", "Server 2012 R2": "2023-10-10",
		"Server 2016": "2027-01-12", "Server 2019": "2029-01-09", "Server 2022": "2031-10-14", "Server 2025": "2034-11-14",
		"Server 2008 Standard without Hyper-V": "2020-01-14", "Server 2008 R2 Enterprise": "2020-01-14", "Server 2012 R2 Standard": "2023-10-10", "Server 2016 Standard": "2027-01-12",
		"Server 2016x": "", "Server 20160 Standard": "",
		"10 1607 or Server 2016": "", "10 1809 or Server 2019": "", "11 24H2 or Server 2025": "", "10 1809": "", "Server 23H2": "", "Server": "", "": "",
	} {
		n++
		id := "d" + strconv.Itoa(n)
		w.device(id)
		w.runs(id, "windows", version)
		var want []string
		if ends != "" {
			want = []string{ends + " " + ends + " false false"} // whoever pays for updates after that has them, and nobody else
		}
		w.want(version, w.lines(`SELECT ends::text, regular::text, shared, probable FROM device_support WHERE device_id = $1`, id), want...)
	}
	w.exec(`UPDATE device_facts SET probably = true WHERE version = 'Server 2016'`)
	w.want("probably", w.lines(`SELECT ends::text, probable FROM device_support WHERE ends = '2027-01-12' ORDER BY probable DESC LIMIT 1`), "2027-01-12 true")
	w.exec(`UPDATE device_facts SET value = 'linux' WHERE version LIKE 'Server 2016%'`)
	w.want("another system", w.lines(`SELECT ends FROM device_support WHERE ends = '2027-01-12'`))
}

func TestIntegrationSupportUsesTheSystemsOwnNumber(t *testing.T) {
	w := newWorld(t)
	w.device("switch")
	w.exec(`INSERT INTO device_facts(org_id,device_id,fact,value,confidence,probably,clue,rule,reasons) VALUES
 ('acme','switch','os','ios-xe',1,false,'snmp','ios-xe-runs','[]'),
 ('acme','switch','firmware','17.9.4a',0.7,true,'snmp','other','[]')`)
	w.want("a different rule", w.lines("SELECT product FROM device_support_keys"))
	w.exec("UPDATE device_facts SET rule='ios-xe-runs' WHERE fact='firmware'")
	w.want("the same rule", w.lines("SELECT product,cycles[1],probable FROM device_support_keys"), "cisco-ios-xe 17.9 true")
	w.exec("UPDATE device_facts SET value='pfsense', built_on='freebsd', built_on_version='13.2-RELEASE' WHERE fact='os'")
	w.want("an appliance's base", w.lines("SELECT product FROM device_support_keys"))
}

// If the clock jumps ahead by a year, everything that somebody has suppressed for a while seems to have run out. It hasn't.
func TestIntegrationSuppressionsWaitForTheClock(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	w.e.cfg.Now, w.e.cfg.trusted = time.Now, inventory.TrustedAtFirst
	w.device("d1")
	w.exec(`INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, reason, note, created_by, created_at, expires_at) VALUES ('acme', 's1', 'd1', 'CVE-2024-0001', 'accepted', '', 'u1', now() - interval '200 days', now() - interval '20 days')`)
	for _, c := range []struct {
		what, sql string
		want      int
	}{
		{"while there's doubt", `UPDATE clock_state SET trusted = trusted - 365, last = last - 365, watched = 1, skipped = 364, person = true`, 0},
		{"once the date is right", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, 1},
	} {
		if _, err := d.Owner(t).Exec(w.ctx, c.sql); err != nil {
			t.Fatal(err)
		}
		if n, err := w.e.Expire(w.ctx); err != nil || n != c.want {
			t.Errorf("%s, %d have run out (%v), want %d", c.what, n, err, c.want)
		}
	}
}
