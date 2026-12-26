//go:build integration

package catalog

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// world is a database with the devices d1 to d3. d1 has nginx, d2 has Samba, and d3 has nothing.
// Its clock only moves when a test moves it. It's connected as the role vulndata.
type world struct {
	t    testing.TB
	ctx  context.Context
	pool *pgxpool.Pool
	c    *Catalog
	now  time.Time
}

func newWorld(t *testing.T, cfg Config) *world {
	t.Helper()
	return worldOn(t, dbtest.New(t), cfg)
}

func worldOn(t *testing.T, d *dbtest.DB, cfg Config) *world {
	t.Helper()
	w := &world{t: t, ctx: t.Context(), pool: d.Vulndata(t), now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	cfg.Now, cfg.Least = func() time.Time { return w.now }, map[string]int{}
	w.c = New(w.pool, cfg)
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	for i, product := range []string{"nginx", "samba", ""} {
		id := fmt.Sprintf("d%d", i+1)
		w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
			VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now)
		w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
			VALUES ('acme', $1, 'lan', $2, $1, 1, $3, $3, '30 minutes')`, id, fmt.Sprintf("192.0.2.%d", i+1), w.now)
		w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', $1, 'tcp', 80, 1, $2, '', 'w1', $3, $3, $3)`, fmt.Sprintf("192.0.2.%d", i+1), id, w.now)
		if product != "" {
			w.exec(`INSERT INTO vuln_device_products (org_id, device_id, vendor, product) VALUES ('acme', $1, 'example', $2)`, id, product)
		}
	}
	w.queue() // the triggers have put them in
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
		return strings.Trim(fmt.Sprint(values), "[]"), err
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

// queue empties the queue, and returns what was in it: the device, whether to compare it again,
// and whether it's a bulk change.
func (w *world) queue() []string {
	w.t.Helper()
	return w.lines(`WITH q AS (DELETE FROM vuln_queue RETURNING *) SELECT device_id, rematch, baseline FROM q ORDER BY device_id`)
}

// match gives a device a match.
func (w *world) match(device int, cve string) {
	w.t.Helper()
	w.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
		VALUES ('acme', 'lan', $1, 'tcp', 80, $2, 'likely', '{}', '', '', '{}', '', $3)`, fmt.Sprintf("192.0.2.%d", device), cve, w.now)
}

// cve makes a record about versions of a product before some version.
func (w *world) cve(id, product, before string, score float64) feed.CVE {
	c := feed.CVE{ID: id, Status: "Analyzed", Published: w.now.AddDate(-1, 0, 0), Modified: w.now, Description: "About " + product}
	if score > 0 {
		c.Score = &feed.Score{Version: "3.1", Value: score, Vector: "v", Severity: "high"}
	}
	if product != "" {
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:a:example:" + product + ":*:*:*:*:*:*:*:*", EndExcluding: before,
		}}}}}}
	}
	return c
}

// load runs a whole load, with pages of two records.
func (w *world) load(cves ...feed.CVE) (*Outcome, error) {
	w.t.Helper()
	l, err := w.c.NextLoad(w.ctx)
	if err != nil {
		return nil, err
	}
	for !l.Done() {
		end := min(l.Next+2, len(cves))
		if l, err = w.c.Add(w.ctx, l, &feed.Page{Start: l.Next, Total: len(cves), CVEs: cves[l.Next:end]}); err != nil {
			return nil, err
		}
	}
	return w.c.Finish(w.ctx, l)
}

func (w *world) mustLoad(cves ...feed.CVE) *Outcome {
	w.t.Helper()
	out, err := w.load(cves...)
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

const cves = `SELECT cve_id, severity, jsonb_array_length(configurations) FROM vuln_cves ORDER BY cve_id`

func TestIntegrationLoads(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	out := w.mustLoad(w.cve("CVE-2024-0001", "nginx", "2.0", 7.5), w.cve("CVE-2024-0002", "other", "2.0", 0), w.cve("CVE-2024-0003", "", "", 5))
	if *out != (Outcome{Records: 3, Changed: 1, Devices: 1, Bulk: true}) {
		t.Errorf("the first load: %+v", out)
	}
	w.want("the CVEs", w.lines(cves), "CVE-2024-0001 high 1", "CVE-2024-0002 unknown 1", "CVE-2024-0003 high 0")
	w.want("the products", w.lines(`SELECT product, cve_id FROM vuln_cve_products ORDER BY 1`), "nginx CVE-2024-0001", "other CVE-2024-0002")
	w.want("the queue after the first load", w.queue(), "d1 true true")
	w.want("what waits", w.lines(`SELECT (SELECT count(*) FROM vuln_nvd_incoming), (SELECT count(*) FROM vuln_nvd_load)`), "0 0")

	// The next one is about what has changed since, with some time to spare.
	loaded := w.now
	w.now = w.now.Add(2 * time.Hour)
	l, err := w.c.NextLoad(t.Context())
	if err != nil || l.Window == nil || !l.Window.From.Equal(loaded.Add(-overlap)) || !l.Window.To.Equal(w.now) {
		t.Fatalf("the next load is %+v, %v", l, err)
	}
	// One is about another product now, and one only has another score. The third is the same.
	w.match(3, "CVE-2024-0003")
	w.queue()
	out = w.mustLoad(w.cve("CVE-2024-0001", "samba", "2.0", 7.5), w.cve("CVE-2024-0002", "other", "2.0", 0), w.cve("CVE-2024-0003", "", "", 9))
	if *out != (Outcome{Records: 3, Changed: 1, Devices: 3, Bulk: false}) {
		t.Errorf("the second load: %+v", out)
	}
	w.want("the queue after the second load", w.queue(), "d1 true false", "d2 true false", "d3 false false")
	w.want("the products after the second load", w.lines(`SELECT product, cve_id FROM vuln_cve_products ORDER BY 1`), "other CVE-2024-0002", "samba CVE-2024-0001")

	// Nothing new changes nothing.
	w.now = w.now.Add(2 * time.Hour)
	if out = w.mustLoad(); *out != (Outcome{}) {
		t.Errorf("a load without anything in it: %+v", out)
	}
	w.want("the queue after nothing", w.queue())
	if s, err := w.c.Sources(t.Context()); err != nil || s[NVD].Records != 3 || !s[NVD].AsOf.Equal(w.now) || !s[Scores].AsOf.IsZero() {
		t.Errorf("the sources: %+v, %v", s, err)
	}

	// After a long time, one load isn't enough.
	w.now = w.now.AddDate(1, 0, 0)
	if l, err := w.c.NextLoad(t.Context()); err != nil || l.Window.To.Sub(l.Window.From) != feed.MaxWindow {
		t.Errorf("after a year, the load is %+v, %v", l, err)
	}
}

// One odd record mustn't keep all the others out. This one is like CVE-2025-26967.
func TestIntegrationLoadWithAnOddName(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.mustLoad(w.cve("CVE-2025-26967", "events_calendar*", "2.0", 7), w.cve("CVE-2025-0001", "nginx", "2.0", 7))
	w.want("the CVEs", w.lines(`SELECT cve_id FROM vuln_cves ORDER BY 1`), "CVE-2025-0001", "CVE-2025-26967")
	w.want("the products", w.lines(`SELECT product, cve_id FROM vuln_cve_products`), "nginx CVE-2025-0001")
}

func TestIntegrationLoadGoesOnWhereItStopped(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	all := []feed.CVE{w.cve("CVE-2024-0001", "nginx", "2.0", 7), w.cve("CVE-2024-0002", "nginx", "2.0", 7), w.cve("CVE-2024-0003", "nginx", "2.0", 7)}
	l, err := w.c.NextLoad(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first, err := w.c.Add(t.Context(), l, &feed.Page{Start: 0, Total: 3, CVEs: all[:2]})
	if err != nil {
		t.Fatal(err)
	}
	w.want("before the end", w.lines(cves))
	if _, err := w.c.Finish(t.Context(), first); err == nil {
		t.Error("it finishes a load that isn't complete")
	}
	started := l.To
	w.now = w.now.Add(time.Hour)
	l, err = New(w.pool, w.c.cfg).NextLoad(t.Context()) // another process
	if err != nil || l.Next != 2 || l.Total != 3 || l.Window != nil || !l.To.Equal(started) {
		t.Fatalf("after a restart, the load is %+v, %v", l, err)
	}
	if _, err := w.c.Add(t.Context(), l, &feed.Page{Start: 0, Total: 3, CVEs: all[:2]}); err == nil {
		t.Error("it takes a page that it has")
	}
	// A new CVE has come in at the end meanwhile. That's fine as long as there's no window.
	late := w.cve("CVE-2024-0004", "nginx", "2.0", 7)
	if l, err = w.c.Add(t.Context(), l, &feed.Page{Start: 2, Total: 4, CVEs: []feed.CVE{all[2], late}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.Finish(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	if got := len(w.lines(cves)); got != 4 {
		t.Errorf("there are %d CVEs, want 4", got)
	}

	// In a window, it means that something has been missed.
	if l, err = w.c.NextLoad(t.Context()); err != nil {
		t.Fatal(err)
	}
	if l, err = w.c.Add(t.Context(), l, &feed.Page{Start: 0, Total: 3, CVEs: all[:2]}); err != nil {
		t.Fatal(err)
	}
	if _, err = w.c.Add(t.Context(), l, &feed.Page{Start: 2, Total: 2}); !errors.Is(err, ErrMoved) {
		t.Errorf("a list that has changed: %v, want ErrMoved", err)
	}
	if err := w.c.Drop(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	if l, err = w.c.NextLoad(t.Context()); err != nil || l.Next != 0 || l.Total != -1 {
		t.Errorf("after starting again, the load is %+v, %v", l, err)
	}
}

// If a CVE names no product, and a maker's notice does, it's filed under that one, so that whoever has it is compared. Once it's rejected,
// it isn't any more, and they're compared again.
func TestIntegrationLoadsWhatOnlyANoticeDescribes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO vuln_device_products (org_id, device_id, vendor, product) VALUES ('acme', 'd3', 'extremenetworks', 'iq_engine')`)
	noticed, other := w.cve("CVE-2023-46272", "", "", 7), w.cve("CVE-2023-99999", "", "", 7)
	w.mustLoad(noticed, other)
	const products = `SELECT vendor, product, cve_id FROM vuln_cve_products ORDER BY 3, 1, 2`
	w.want("the products", w.lines(products), "extremenetworks iq_engine CVE-2023-46272")
	w.want("the queue", w.queue(), "d3 true true")

	w.now = w.now.Add(3 * time.Hour)
	noticed.Modified, noticed.Status = w.now, feed.Rejected
	if out := w.mustLoad(noticed, other); out.Changed != 1 || out.Devices != 1 {
		t.Errorf("once it's rejected: %+v, want one changed CVE for one device", out)
	}
	w.want("the products once it's rejected", w.lines(products))
	w.want("the queue once it's rejected", w.queue(), "d3 true false")
}

// said adds what F5 has to say about one of its products, up to the version that repairs it.
func said(c feed.CVE, product, before string) feed.CVE {
	c.Statements = []vendor.Statement{{Vendor: "F5", Product: product, Versions: []vendor.Version{{Version: "1.25.0", LessThan: before, Status: "affected"}}}}
	c.Read()
	return c
}

// forget makes the database look as if older rules had read the statements, which didn't know this product.
func (w *world) forget(cves ...string) {
	w.t.Helper()
	w.exec(`UPDATE vuln_cves SET vendor_configurations = '[]', match_hash = '\x00' WHERE cve_id = ANY ($1)`, cves)
	w.exec(`DELETE FROM vuln_cve_products WHERE vendor = 'f5' AND cve_id = ANY ($1)`, cves)
	w.exec(`UPDATE vuln_sources SET version = 'older' WHERE source = 'nvd'`)
}

const kept = `SELECT cve_id, coalesce(vendor_configurations -> 0 -> 'nodes' -> 0 -> 'cpeMatch' -> 0 ->> 'versionEndExcluding', '-'),
	coalesce(statements -> 0 ->> 'product', '-'), (SELECT count(*) FROM vuln_cve_products p WHERE p.cve_id = c.cve_id AND p.vendor = 'f5') FROM vuln_cves c ORDER BY cve_id`

// With other names or rules for what vendors write, nothing is fetched. The statements are there, and they're read once
// more, a few at a time. What was there before counts until that's done, and nothing of it is news.
func TestIntegrationOtherRulesForVendors(t *testing.T) {
	t.Parallel()
	for _, extra := range []int{0, 1} { // the last piece is full, or it isn't
		t.Run(fmt.Sprint(extra), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{Piece: 2})
			w.exec(`INSERT INTO vuln_device_products (org_id, device_id, vendor, product) VALUES ('acme', 'd3', 'f5', 'nginx')`)
			all := []feed.CVE{w.cve("CVE-2024-0001", "nginx", "2.0", 7), said(w.cve("CVE-2024-0002", "", "", 0), "NGINX", "1.25.3"),
				said(w.cve("CVE-2024-0003", "", "", 0), "Something Else", "1.25.4"), said(w.cve("CVE-2024-0004", "samba", "2.0", 7), "NGINX", "1.25.5")}
			for i := range extra {
				all = append(all, w.cve(fmt.Sprintf("CVE-2024-001%d", i), "", "", 0))
			}
			w.mustLoad(all...)
			w.exec(`UPDATE vuln_sources SET unread = '{CVE-2024-9999}' WHERE source = 'nvd'`)
			whole := w.lines(kept)
			w.want("what's kept", whole[:4], "CVE-2024-0001 - - 0", "CVE-2024-0002 1.25.3 NGINX 1", "CVE-2024-0003 - Something Else 0", "CVE-2024-0004 1.25.5 NGINX 1")
			const fresh = `SELECT as_of::text, applied_at::text, records, unread, kept_as_of = as_of FROM vuln_sources WHERE source = 'nvd'`
			before := w.lines(fresh)
			w.forget("CVE-2024-0002")
			// This one is from before the statements were kept, and the NVD hasn't had it since.
			w.exec(`UPDATE vuln_cves SET statements = '[]' WHERE cve_id = 'CVE-2024-0004'`)
			whole = append(slices.Clone(whole[:3]), append([]string{"CVE-2024-0004 1.25.5 - 1"}, whole[4:]...)...)
			w.queue()

			w.now = w.now.Add(3 * time.Hour)
			next := func(what string, again bool, at int) *Load {
				t.Helper()
				l, err := w.c.NextLoad(w.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if l.Again != again || l.Next != at || l.Done() {
					t.Fatalf("%s, the load is %+v; want one that reads again: %t, from %d on", what, l, again, at)
				}
				return l
			}
			begun := next("with older rules", true, 0)
			if _, err := w.c.ReadAgain(w.ctx, begun); err != nil {
				t.Fatal(err)
			}
			w.want("meanwhile", w.lines(kept)[:2], "CVE-2024-0001 - - 0", "CVE-2024-0002 - NGINX 0")
			w.want("the queue meanwhile", w.queue())
			// The process ends here, and another one goes on. The first one's place is taken.
			l := next("after a break", true, 2)
			if _, err := w.c.ReadAgain(w.ctx, begun); !errors.Is(err, ErrGone) {
				t.Errorf("the same piece once more: %v, want ErrGone", err)
			}
			for pieces := 1; !l.Done(); pieces++ {
				var err error
				if l, err = w.c.ReadAgain(w.ctx, l); err != nil {
					t.Fatal(err)
				}
				if pieces > 3 {
					t.Fatal("it never ends")
				}
			}
			if l.Next != len(all) {
				t.Errorf("it has read %d CVEs, and there are %d", l.Next, len(all))
			}
			out, err := w.c.Finish(w.ctx, l)
			if err != nil || out.Records != 1 || out.Changed != 1 || out.Devices != 1 || !out.Bulk {
				t.Errorf("the outcome is %+v (%v), want one changed CVE for one device, and no news", out, err)
			}
			w.want("afterwards", w.lines(kept), whole...)
			w.want("the queue", w.queue(), "d3 true true")
			w.want("how new the data is", w.lines(fresh), before...)
			w.want("by which rules", w.lines(`SELECT version FROM vuln_sources WHERE source = 'nvd'`), vendor.Edition)
			if l := next("after that", false, 0); l.Window == nil {
				t.Error("after that, everything is fetched")
			}
		})
	}
}

// Products that are only named come out of the same statements. If other rules can read more of them, or know another
// name, that shows after reading again, too. No device has to be compared for it.
func TestIntegrationNamesAreReadAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Piece: 2})
	w.exec(`INSERT INTO vuln_device_products (org_id, device_id, vendor, product) VALUES ('acme', 'd3', 'f5', 'nginx')`)
	unclear := func(id, product string) feed.CVE {
		c := w.cve(id, product, "2.0", 0)
		c.Statements = []vendor.Statement{{Vendor: "F5", Product: "NGINX", Versions: []vendor.Version{{Version: "1.2 build 3 and earlier", Status: "affected"}}}}
		c.Read()
		return c
	}
	w.mustLoad(said(w.cve("CVE-2024-0001", "", "", 0), "NGINX", "1.25.3"), unclear("CVE-2024-0002", ""), unclear("CVE-2024-0003", "nginx"), unclear("CVE-2024-0004", ""))
	w.queue()
	const names = `SELECT cve_id, vendor, product, says FROM vuln_cve_named ORDER BY cve_id`
	want := []string{"CVE-2024-0002 f5 nginx 1.2 build 3 and earlier", "CVE-2024-0004 f5 nginx 1.2 build 3 and earlier"}
	w.want("the names", w.lines(names), want...)

	// As if older rules couldn't read the first one, and didn't know the second one's name.
	w.exec(`INSERT INTO vuln_cve_named (vendor, product, cve_id, says) VALUES ('f5', 'nginx', 'CVE-2024-0001', 'before 1.25.3')`)
	w.exec(`DELETE FROM vuln_cve_named WHERE cve_id = 'CVE-2024-0002'`)
	w.exec(`UPDATE vuln_sources SET version = 'older' WHERE source = 'nvd'`)
	w.now = w.now.Add(3 * time.Hour)
	l, err := w.c.NextLoad(w.ctx)
	if err != nil || !l.Again {
		t.Fatalf("the load is %+v (%v), want one that reads again", l, err)
	}
	for !l.Done() {
		if l, err = w.c.ReadAgain(w.ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	if l.Unclear != 3 {
		t.Errorf("it counts %d versions that nobody can read, want 3", l.Unclear)
	}
	w.want("those for which something else comes out", w.lines(`SELECT cve_id FROM vuln_nvd_incoming ORDER BY 1`), "CVE-2024-0001", "CVE-2024-0002")
	if out, err := w.c.Finish(w.ctx, l); err != nil || out.Changed != 0 || out.Devices != 0 {
		t.Errorf("the outcome is %+v (%v), want nothing for any device", out, err)
	}
	w.want("the names afterwards", w.lines(names), want...)
	w.want("the queue", w.queue())
}

// What was begun by other rules is of no use, whether it fetches or reads again.
func TestIntegrationLoadsByOtherRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Piece: 1})
	w.mustLoad(said(w.cve("CVE-2024-0001", "", "", 0), "NGINX", "1.25.3"), said(w.cve("CVE-2024-0002", "", "", 0), "NGINX", "1.25.3"))
	w.now = w.now.Add(3 * time.Hour)
	l, err := w.c.NextLoad(w.ctx)
	if err == nil {
		_, err = w.c.Add(w.ctx, l, &feed.Page{Total: 2, CVEs: []feed.CVE{w.cve("CVE-2024-0001", "nginx", "3.0", 7)}})
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"a fetch", "reading again"} {
		w.forget("CVE-2024-0002")
		w.exec(`UPDATE vuln_nvd_load SET edition = 'older'`)
		l, err := w.c.NextLoad(w.ctx)
		if err != nil || !l.Again || l.Next != 0 {
			t.Fatalf("after %s by older rules, the load is %+v (%v), want one that reads again from the start", what, l, err)
		}
		w.want("what's put aside after "+what, w.lines(`SELECT cve_id FROM vuln_nvd_incoming`))
		if l, err = w.c.ReadAgain(w.ctx, l); err != nil || l.Next != 1 {
			t.Fatalf("%+v, %v", l, err)
		}
	}
}

// A version of Panoptes from before the statements were kept can be there again for a while. It lives with the columns
// that it doesn't know. What it writes has no statements, or old ones, so everything is fetched afterwards.
func TestIntegrationTheVersionBefore(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.mustLoad(said(w.cve("CVE-2024-0001", "", "", 0), "NGINX", "1.25.3"))
	w.now = w.now.Add(3 * time.Hour)
	// These are its own statements, as they were.
	w.exec(`DELETE FROM vuln_nvd_load WHERE edition <> 'vendors-before'`)
	w.exec(`INSERT INTO vuln_nvd_load (changed_from, changed_to, edition) VALUES (NULL, $1, 'vendors-before')`, w.now)
	const columns = `cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, vendor_configurations, match_hash`
	w.exec(`INSERT INTO vuln_nvd_incoming (`+columns+`, vendors, products)
		SELECT v.id, $1, $1, 'Received', '', NULL, NULL, NULL, 'unknown', '{}', '{}', '[]', '[]', '\x01', '{}', '{}' FROM (VALUES ('CVE-2024-0001'), ('CVE-2024-0002')) AS v (id)`, w.now)

	// It hasn't finished, so nothing is lost: this version goes on as if the other one hadn't been there.
	if l, err := w.c.NextLoad(w.ctx); err != nil || l.Again || l.Window == nil {
		t.Errorf("after a fetch that it hasn't finished, the load is %+v (%v), want what has changed", l, err)
	}
	w.exec(`DELETE FROM vuln_nvd_load`)
	w.exec(`INSERT INTO vuln_cves (`+columns+`) SELECT cve_id, $1, $1, 'Received', 'new', NULL, NULL, NULL, 'unknown', '{}', '{}', '[]', '[]', '\x01'
			FROM (VALUES ('CVE-2024-0001'), ('CVE-2024-0002')) AS v (cve_id)
		ON CONFLICT (cve_id) DO UPDATE SET modified_at = EXCLUDED.modified_at, description = EXCLUDED.description, vendor_configurations = EXCLUDED.vendor_configurations,
			match_hash = EXCLUDED.match_hash`, w.now)
	for _, version := range []string{"vendors-before", vendor.Edition} {
		w.exec(`UPDATE vuln_sources SET version = $1, as_of = $2, records = 2, applied_at = $2 WHERE source = 'nvd'`, version, w.now)
		if s, err := w.c.Sources(w.ctx); err != nil || s[NVD].Kept {
			t.Errorf("after it has written everything, the statements count as complete (%v)", err)
		}
		if l, err := w.c.NextAgain(w.ctx); err != nil || l != nil {
			t.Errorf("without internet, the load is %+v (%v), want none", l, err)
		}
		if l, err := w.c.NextLoad(w.ctx); err != nil || l.Again || l.Window != nil {
			t.Errorf("the load is %+v (%v), want everything", l, err)
		}
		w.exec(`DELETE FROM vuln_nvd_load`)
	}
	w.mustLoad(said(w.cve("CVE-2024-0001", "", "", 0), "NGINX", "1.25.3"), w.cve("CVE-2024-0002", "", "", 0))
	w.want("after everything was fetched", w.lines(kept), "CVE-2024-0001 1.25.3 NGINX 1", "CVE-2024-0002 - - 0")
	if s, err := w.c.Sources(w.ctx); err != nil || !s[NVD].Kept {
		t.Errorf("after everything was fetched, the statements don't count as complete (%v)", err)
	}
}

// Somebody goes back by a migration and up again, in the middle of a fetch. The statements are gone then, and the fetch mustn't
// go on as if they were there.
func TestIntegrationDownAndUpAgain(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d, Config{})
	all := []feed.CVE{said(w.cve("CVE-2024-0001", "", "", 0), "NGINX", "1.25.3"), said(w.cve("CVE-2024-0002", "", "", 0), "NGINX", "1.25.4")}
	w.mustLoad(all...)
	w.now = w.now.Add(3 * time.Hour)
	l, err := w.c.NextLoad(w.ctx)
	if err == nil {
		l, err = w.c.Add(w.ctx, l, &feed.Page{Total: 2, CVEs: all[:1]})
	}
	if err != nil || l.Window == nil || l.Next != 1 {
		t.Fatalf("the load is %+v (%v), want one of changes that's under way", l, err)
	}

	list, err := fs.Glob(db.Migrations(), "*_vulns_keep_statements.sql")
	if err != nil || len(list) != 1 {
		t.Fatalf("looking for the migration: %v, %v", list, err)
	}
	version, err := goose.NumericComponent(list[0])
	if err != nil {
		t.Fatal(err)
	}
	conn := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = conn.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, conn, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(w.ctx, version-1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.pool.Reset() // its connections know the tables as they were
	if l, err := w.c.NextLoad(w.ctx); err != nil || l.Again || l.Window != nil || l.Next != 0 {
		t.Errorf("after that, the load is %+v (%v), want everything from the start", l, err)
	}
	w.mustLoad(all...)
	w.want("after everything was fetched", w.lines(kept), "CVE-2024-0001 1.25.3 NGINX 1", "CVE-2024-0002 1.25.4 NGINX 1")
}

// When everything is fetched once more, or comes in a bundle, most of what changes is no news. What was published since the data
// that was there is, unless it's too much to tell one by one.
func TestIntegrationNewsInAWholeLoad(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Bulk: 2})
	old := func(n int) feed.CVE { return w.cve(fmt.Sprintf("CVE-2024-%04d", n), "nginx", "2.0", 7) } // from a year ago
	fresh := func(n int, ago time.Duration) feed.CVE {
		c := w.cve(fmt.Sprintf("CVE-2026-%04d", n), "nginx", "2.0", 7)
		c.Published = w.now.Add(-ago)
		return c
	}
	check := func(what string, news ...string) {
		t.Helper()
		w.want(what, w.lines(`WITH n AS (DELETE FROM vuln_news RETURNING *) SELECT device_id, what FROM n ORDER BY 1, 2`), news...)
		w.want("the queue: "+what, w.queue(), "d1 true true")
	}
	w.exec(`DELETE FROM vuln_news`) // the services
	all := []feed.CVE{old(1), fresh(1, time.Minute)}
	w.mustLoad(all...)
	check("the first load of all")

	again := func(more ...feed.CVE) {
		t.Helper()
		w.exec(`UPDATE vuln_sources SET kept_as_of = NULL WHERE source = 'nvd'`) // so all of it is fetched
		all = append(all, more...)
		w.mustLoad(all...)
	}
	w.now = w.now.Add(3 * time.Hour)
	other := w.cve("CVE-2026-0009", "other", "2.0", 7) // no device has that
	other.Published = w.now
	again(old(2), old(3), fresh(2, time.Hour), other)
	check("one was published since", "d1 CVE-2026-0002")

	// The NVD shows some a little after they were published.
	w.now = w.now.Add(3 * time.Hour)
	again(old(4), fresh(3, 3*time.Hour+30*time.Minute), fresh(4, 5*time.Hour))
	check("one from half an hour before the last load, and one from longer before", "d1 CVE-2026-0003")

	w.now = w.now.Add(3 * time.Hour)
	again(fresh(5, time.Hour), fresh(6, time.Hour), fresh(7, time.Hour))
	check("more than are told one by one")

	w.now = w.now.Add(3 * time.Hour)
	all = append(all, old(5), old(6), fresh(8, time.Hour))
	done := false
	if _, err := w.c.ApplyAll(w.ctx, Source{Version: vendor.Edition, AsOf: w.now, Records: len(all), Kept: true}, func() (list []feed.CVE, err error) {
		if !done {
			list, done = all, true
		}
		return list, nil
	}); err != nil {
		t.Fatal(err)
	}
	check("in a bundle", "d1 CVE-2026-0008")
}

// Where nothing can be fetched, there's only something to do when the rules have changed.
func TestIntegrationReadingAgainWithoutInternet(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	again := func(what string, want bool) {
		t.Helper()
		if l, err := w.c.NextAgain(w.ctx); err != nil || (l != nil) != want {
			t.Errorf("%s, the load is %+v (%v), want one: %t", what, l, err, want)
		}
	}
	again("with nothing", false)
	w.mustLoad(said(w.cve("CVE-2024-0001", "", "", 0), "NGINX", "1.25.3"))
	w.now = w.now.Add(3 * time.Hour)
	again("by the same rules", false)
	// Somebody has turned fetching off in the middle of it.
	if _, err := w.c.NextLoad(w.ctx); err != nil {
		t.Fatal(err)
	}
	again("after a fetch that can't go on", false)
	w.want("the loads", w.lines(`SELECT number FROM vuln_nvd_load`))
	w.forget("CVE-2024-0001")
	again("by other rules", true)
	again("by other rules, after a break", true)
}

// On a new installation there's nothing to compare with, so there's a least that each list has to have.
func TestIntegrationFirstLoadsThatAreTooSmall(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.c = New(w.pool, Config{Now: func() time.Time { return w.now }}) // as it's really run
	if _, err := w.c.ApplyEPSS(w.ctx, &feed.EPSS{Model: "v1", Day: w.now, Scores: []feed.Probability{{ID: "CVE-2024-0001", Score: 0.5}}}); !errors.Is(err, ErrRefused) {
		t.Errorf("one score: %v", err)
	}
	if _, err := w.c.ApplyKEV(w.ctx, w.kev(w.now, "CVE-2024-0001")); !errors.Is(err, ErrRefused) {
		t.Errorf("a KEV catalog of one: %v", err)
	}
	l, err := w.c.NextLoad(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// It doesn't take half an hour to notice.
	if _, err := w.c.Add(w.ctx, l, &feed.Page{Total: 1, CVEs: []feed.CVE{w.cve("CVE-2024-0001", "nginx", "2.0", 7)}}); !errors.Is(err, ErrRefused) {
		t.Errorf("an NVD with one CVE: %v", err)
	}
	done := false
	if _, err := w.c.ApplyAll(w.ctx, Source{AsOf: w.now, Records: 1}, func() (list []feed.CVE, err error) {
		if !done {
			list, done = []feed.CVE{w.cve("CVE-2024-0001", "nginx", "2.0", 7)}, true
		}
		return list, nil
	}); !errors.Is(err, ErrRefused) {
		t.Errorf("a bundle with one CVE: %v", err)
	}
	w.want("what's there", w.lines(`SELECT (SELECT count(*) FROM vuln_cves), (SELECT count(*) FROM vuln_kev), (SELECT count(*) FROM vuln_epss), count(as_of) FROM vuln_sources`), "0 0 0 0")
}

func TestIntegrationLoadsThatAreTooSmall(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	var many []feed.CVE
	for i := range 20 {
		many = append(many, w.cve(fmt.Sprintf("CVE-2024-%04d", i), "nginx", "2.0", 7))
	}
	w.mustLoad(many...)
	before := w.lines(cves)
	w.exec(`UPDATE vuln_sources SET as_of = NULL WHERE source = 'nvd'`) // everything once more
	if _, err := w.load(many[:17]...); !errors.Is(err, ErrRefused) {
		t.Errorf("17 of 20 CVEs: %v, want them refused", err)
	}
	w.want("after that", w.lines(cves), before...)
	if l, err := w.c.NextLoad(t.Context()); err != nil {
		t.Fatal(err)
	} else if err := w.c.Drop(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	w.mustLoad(many[:19]...)
	w.want("CVEs that are missing stay", w.lines(cves), before...)

	// The NVD said that there are more than came.
	l, err := w.c.NextLoad(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if l, err = w.c.Add(t.Context(), l, &feed.Page{Start: 0, Total: 5, CVEs: many[:1], Skipped: make([]feed.Unread, 4)}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.Finish(t.Context(), l); !errors.Is(err, ErrRefused) {
		t.Errorf("one of five CVEs: %v, want it refused", err)
	}
}

func (w *world) kev(released time.Time, ids ...string) *feed.KEV {
	k := &feed.KEV{Version: released.Format(time.DateOnly), Released: released}
	for _, id := range ids {
		k.Entries = append(k.Entries, feed.Exploit{ID: id, Name: "Example", Added: released})
	}
	return k
}

func TestIntegrationKEV(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.mustLoad(w.cve("CVE-2024-0001", "nginx", "2.0", 7), w.cve("CVE-2024-0002", "samba", "2.0", 7))
	w.match(1, "CVE-2024-0001")
	w.match(2, "CVE-2024-0002")
	w.queue()
	day := w.now
	apply := func(what string, k *feed.KEV, want Outcome, queue ...string) {
		t.Helper()
		out, err := w.c.ApplyKEV(t.Context(), k)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if *out != want {
			t.Errorf("%s: %+v, want %+v", what, *out, want)
		}
		w.want(what, w.queue(), queue...)
	}
	apply("the first catalog", w.kev(day, "CVE-2024-0001", "CVE-2024-9999"), Outcome{2, 1, 1, true}, "d1 true true")
	apply("the same one", w.kev(day, "CVE-2024-0001", "CVE-2024-9999"), Outcome{Records: 2})
	apply("one more", w.kev(day.Add(time.Hour), "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-9999"), Outcome{3, 1, 1, false}, "d2 true false")
	if _, err := w.c.ApplyKEV(t.Context(), w.kev(day, "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-9999")); !errors.Is(err, ErrRefused) {
		t.Errorf("an older catalog: %v, want it refused", err)
	}
	if _, err := w.c.ApplyKEV(t.Context(), w.kev(day.Add(2*time.Hour), "CVE-2024-0001")); !errors.Is(err, ErrRefused) {
		t.Errorf("a catalog that has lost two of three: %v, want it refused", err)
	}
	w.want("after those", w.lines(`SELECT cve_id FROM vuln_kev ORDER BY 1`), "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-9999")

	// One that's taken out again. In a longer list, that's not too much.
	var many []string
	for i := range 20 {
		many = append(many, fmt.Sprintf("CVE-2023-%04d", i))
	}
	apply("a long list", w.kev(day.Add(3*time.Hour), append([]string{"CVE-2024-0001"}, many...)...), Outcome{21, 1, 1, false}, "d2 true false")
	apply("without one", w.kev(day.Add(4*time.Hour), many...), Outcome{20, 1, 1, false}, "d1 true false")
}

func TestIntegrationEPSS(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Alarm: 0.5})
	w.mustLoad(w.cve("CVE-2024-0001", "nginx", "2.0", 7), w.cve("CVE-2024-0002", "samba", "2.0", 7))
	w.match(1, "CVE-2024-0001")
	w.match(2, "CVE-2024-0002")
	w.queue()
	day := w.now
	apply := func(what, model string, one, two float32, want Outcome, queue ...string) {
		t.Helper()
		day, w.now = day.AddDate(0, 0, 1), w.now.AddDate(0, 0, 1)
		out, err := w.c.ApplyEPSS(t.Context(), &feed.EPSS{Model: model, Day: day, Scores: []feed.Probability{{ID: "CVE-2024-0001", Score: one}, {ID: "CVE-2024-0002", Score: two}}})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if *out != want {
			t.Errorf("%s: %+v, want %+v", what, *out, want)
		}
		w.want(what, w.queue(), queue...)
	}
	apply("the first scores", "v1", 0.100, 0.495, Outcome{2, 2, 2, true}, "d1 false true", "d2 false true")
	apply("scores that hardly move", "v1", 0.105, 0.490, Outcome{Records: 2})
	apply("one that has moved a little for days", "v1", 0.111, 0.490, Outcome{2, 1, 1, false}, "d1 false false")
	apply("one that crosses the threshold", "v1", 0.111, 0.501, Outcome{2, 1, 1, false}, "d2 false false")
	w.want("the scores", w.lines(`SELECT cve_id, round(score::numeric, 3)::text FROM vuln_epss ORDER BY 1`), "CVE-2024-0001 0.111", "CVE-2024-0002 0.501")
	apply("another model", "v2", 0.300, 0.501, Outcome{2, 1, 1, true}, "d1 false true")
	if _, err := w.c.ApplyEPSS(t.Context(), &feed.EPSS{Model: "v2", Day: day.AddDate(0, 0, -1), Scores: []feed.Probability{{ID: "CVE-2024-0001"}, {ID: "CVE-2024-0002"}}}); !errors.Is(err, ErrRefused) {
		t.Errorf("yesterday's scores: %v, want them refused", err)
	}
	if _, err := w.c.ApplyEPSS(t.Context(), &feed.EPSS{Model: "v2", Day: day, Scores: []feed.Probability{{ID: "CVE-2024-0001"}}}); !errors.Is(err, ErrRefused) {
		t.Errorf("half of the scores: %v, want them refused", err)
	}
}

// What the source promises isn't enough: it has to be there. One in a hundred can be odd.
func TestIntegrationFirstLoadWithOddRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.c = New(w.pool, Config{Now: func() time.Time { return w.now }, Least: map[string]int{NVD: 200}})
	var many []feed.CVE
	for i := range 201 {
		many = append(many, w.cve(fmt.Sprintf("CVE-2024-%04d", i), "nginx", "2.0", 7))
	}
	for read, fine := range map[int]bool{199: false, 200: true} {
		l, err := w.c.NextLoad(w.ctx)
		if err == nil {
			l, err = w.c.Add(w.ctx, l, &feed.Page{Total: 201, CVEs: many[:read], Skipped: make([]feed.Unread, 201-read)})
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.c.Finish(w.ctx, l); (err == nil) != fine || err != nil && !errors.Is(err, ErrRefused) {
			t.Errorf("%d of 201 that can be read, and 200 are needed: %v", read, err)
		}
		if err := w.c.Drop(w.ctx, l); err != nil {
			t.Fatal(err)
		}
		w.exec(`DELETE FROM vuln_cves`)
		w.exec(`UPDATE vuln_sources SET as_of = NULL`)
	}
}

// Somebody imports a bundle while pages are being fetched. What was fetched is from before that, and
// counts for nothing: not even when there was nothing in it.
func TestIntegrationLoadsThatWereReplaced(t *testing.T) {
	t.Parallel()
	for name, pages := range map[string]*feed.Page{"nothing has changed": {Total: 0}, "one has": {Total: 1}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			old := []feed.CVE{w.cve("CVE-2024-0001", "nginx", "2.0", 7), w.cve("CVE-2024-0002", "nginx", "2.0", 7)}
			w.mustLoad(old...)
			w.now = w.now.Add(3 * time.Hour)
			fetched, err := w.c.NextLoad(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			begun := fetched
			pages.CVEs = old[:pages.Total]
			if fetched, err = w.c.Add(w.ctx, fetched, pages); err != nil {
				t.Fatal(err)
			}

			bundle := w.now.Add(time.Hour)
			w.now = bundle
			newer := w.cve("CVE-2024-0001", "nginx", "3.0", 9)
			done := false
			if _, err := w.c.ApplyAll(w.ctx, Source{Version: "from a bundle", AsOf: bundle, Records: 2}, func() (list []feed.CVE, err error) {
				if !done {
					list, done = []feed.CVE{newer, old[1]}, true
				}
				return list, nil
			}); err != nil {
				t.Fatal(err)
			}
			const all = `SELECT version, as_of = $1, records FROM vuln_sources WHERE source = 'nvd'`
			w.want("after the bundle", w.lines(all, bundle), "from a bundle true 2")
			if _, err := w.c.Finish(w.ctx, fetched); !errors.Is(err, ErrGone) {
				t.Errorf("finishing the fetch ends with %v, want ErrGone", err)
			}
			w.want("after the fetch", w.lines(all, bundle), "from a bundle true 2")
			w.want("the CVE", w.lines(`SELECT severity, cvss::text FROM vuln_cves WHERE cve_id = 'CVE-2024-0001'`), "high 9")

			// The same when somebody has started another one by now.
			next, err := w.c.NextLoad(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.c.Add(w.ctx, begun, pages); !errors.Is(err, ErrGone) {
				t.Errorf("another page for the old one: %v, want ErrGone", err)
			}
			if err := w.c.Drop(w.ctx, fetched); err != nil {
				t.Fatal(err)
			}
			if again, err := w.c.NextLoad(w.ctx); err != nil || again.number != next.number || !again.To.Equal(next.To) {
				t.Errorf("dropping the old one leaves %+v (%v), want %+v", again, err, next)
			}
		})
	}
}

// Clocks can be wrong: this one, the source's, or the one of whoever made the data. That mustn't make
// changes go missing, or keep out all of the data that comes later.
func TestIntegrationClocks(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	nginx := []feed.CVE{w.cve("CVE-2024-0001", "nginx", "2.0", 7)}
	real := w.now
	run := func(what string, at time.Time) *Load {
		t.Helper()
		l, err := w.c.NextLoad(w.ctx)
		if err == nil {
			l, err = w.c.Add(w.ctx, l, &feed.Page{Total: 2, CVEs: nginx, At: at, Skipped: []feed.Unread{{ID: "CVE-2024-0002"}}})
		}
		if err == nil {
			l, err = w.c.NextLoad(w.ctx) // another process
		}
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return l
	}
	asOf := func(what string, want time.Time) {
		t.Helper()
		if s, err := w.c.Sources(w.ctx); err != nil || !s[NVD].AsOf.Equal(want) {
			t.Errorf("%s, the data is as of %s (%v), want %s", what, s[NVD].AsOf, err, want)
		}
	}
	finish := func(what string, l *Load) {
		t.Helper()
		page := &feed.Page{Start: 1, Total: 2, CVEs: []feed.CVE{w.cve("CVE-2024-0003", "", "", 0)}, At: real.Add(time.Hour)}
		if l.Next == 1 {
			var err error
			if l, err = w.c.Add(w.ctx, l, page); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		}
		if _, err := w.c.Finish(w.ctx, l); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	// This clock is five days ahead. The NVD can't know yet what changes until then.
	w.now = real.AddDate(0, 0, 5)
	l := run("with this clock ahead", real)
	finish("with this clock ahead", l)
	asOf("with this clock ahead", real)
	if l.Behind(w.now, time.Hour) {
		t.Error("there's more to fetch at once, and so it goes on asking for the future")
	}
	// The clock is right again: it goes on from there.
	w.now = real.Add(2 * time.Hour)
	l, err := w.c.NextLoad(w.ctx)
	if err != nil || l.Window == nil || !l.Window.From.Equal(real.Add(-overlap)) {
		t.Fatalf("with the clock right again, the load is %+v (%v)", l, err)
	}
	if l, err = w.c.Add(w.ctx, l, &feed.Page{Total: 0, At: w.now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	finish("with the clock right again", l)
	asOf("with the clock right again", w.now)

	// Data from before this was right: nobody knows what's missing, so all of it is fetched again.
	w.exec(`UPDATE vuln_sources SET as_of = $1 WHERE source = 'nvd'`, w.now.AddDate(0, 1, 0))
	if l, err = w.c.NextLoad(w.ctx); err != nil || l.Window != nil {
		t.Errorf("with data from the future, the load is %+v (%v), want all of it", l, err)
	}

	// Lists from the future are refused, and one that's there already doesn't count.
	later := w.now.AddDate(0, 0, 2)
	scores := func(day time.Time) *feed.EPSS {
		return &feed.EPSS{Model: "v1", Day: day, Scores: []feed.Probability{{ID: "CVE-2024-0001", Score: 0.1}}}
	}
	if _, err := w.c.ApplyKEV(w.ctx, w.kev(later, "CVE-2024-0001")); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "clock") {
		t.Errorf("a KEV catalog from the day after tomorrow: %v", err)
	}
	if _, err := w.c.ApplyEPSS(w.ctx, scores(later)); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "clock") {
		t.Errorf("scores from the day after tomorrow: %v", err)
	}
	// Their day is over earlier in some places than in others.
	if _, err := w.c.ApplyEPSS(w.ctx, scores(w.now.Add(20*time.Hour))); err != nil {
		t.Errorf("tomorrow's scores: %v", err)
	}
	w.exec(`UPDATE vuln_sources SET as_of = '2030-01-01' WHERE source <> 'nvd'`)
	if _, err := w.c.ApplyKEV(w.ctx, w.kev(w.now, "CVE-2024-0001")); err != nil {
		t.Errorf("a KEV catalog after one from 2030: %v", err)
	}
	if _, err := w.c.ApplyEPSS(w.ctx, scores(w.now)); err != nil {
		t.Errorf("scores after some from 2030: %v", err)
	}
}

// If a CVE gets another severity together with something else, comparing the device again may well find
// nothing new. The index still has to hear of it.
func TestIntegrationSeverityAndVersions(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.mustLoad(w.cve("CVE-2024-0001", "nginx", "2.0", 5))
	w.match(1, "CVE-2024-0001")
	w.queue()
	w.now = w.now.Add(time.Hour)
	if out := w.mustLoad(w.cve("CVE-2024-0001", "nginx", "3.0", 9)); out.Devices != 1 {
		t.Errorf("the outcome is %+v", out)
	}
	w.want("the queue", w.lines(`SELECT device_id, rematch, reindex FROM vuln_queue`), "d1 true true")
}

// The records that can't be read are remembered until they can be.
func TestIntegrationUnreadRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	load := func(cves []feed.CVE, unread ...string) {
		t.Helper()
		w.now = w.now.Add(3 * time.Hour)
		l, err := w.c.NextLoad(w.ctx)
		page := &feed.Page{Total: len(cves) + len(unread), CVEs: cves}
		for _, id := range unread {
			page.Skipped = append(page.Skipped, feed.Unread{ID: id, Err: errors.New("it's odd")})
		}
		if err == nil {
			l, err = w.c.Add(w.ctx, l, page)
		}
		if err == nil {
			_, err = w.c.Finish(w.ctx, l)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	unread := func(what string, want ...string) {
		t.Helper()
		s, err := w.c.Sources(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		w.want(what, s[NVD].Unread, want...)
	}
	var many []feed.CVE
	for i := range 5 {
		many = append(many, w.cve(fmt.Sprintf("CVE-2023-%04d", i), "nginx", "2.0", 7))
	}
	load(many, "CVE-2024-0001")
	unread("after the first load", "CVE-2024-0001")
	load(many[:1])
	unread("after changes to others", "CVE-2024-0001")
	load(append(many[:2:2], w.cve("CVE-2024-0001", "nginx", "2.0", 7)), "CVE-2024-0002")
	unread("one can be read, and another one can't", "CVE-2024-0002")
	w.exec(`UPDATE vuln_sources SET kept_as_of = NULL WHERE source = 'nvd'`) // so all of it is fetched
	load(append(many, w.cve("CVE-2024-0001", "nginx", "2.0", 7)), "record 7")
	unread("after everything once more", "record 7")
}

// Writing a load takes a while. Nobody who changes a service meanwhile has to wait for it.
func TestIntegrationLoadsHoldNobodyUp(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"CVEs", "KEV", "EPSS"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			first := w.cve("CVE-2024-0001", "nginx", "2.0", 7)
			w.mustLoad(first, w.cve("CVE-2024-0002", "nginx", "2.0", 7))
			w.match(1, "CVE-2024-0001")
			w.match(1, "CVE-2024-0002")
			if _, err := w.c.ApplyKEV(w.ctx, w.kev(w.now, "CVE-2024-0002")); err != nil {
				t.Fatal(err)
			}
			if _, err := w.c.ApplyEPSS(w.ctx, &feed.EPSS{Model: "v1", Day: w.now, Scores: []feed.Probability{{ID: "CVE-2024-0002", Score: 0.1}}}); err != nil {
				t.Fatal(err)
			}
			w.queue()

			// Somebody holds one of the rows that it writes, and so it stops there.
			table := map[string]string{"CVEs": "vuln_cves", "KEV": "vuln_kev", "EPSS": "vuln_epss"}[name]
			block, err := w.pool.Begin(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = block.Rollback(context.WithoutCancel(w.ctx)) }()
			if _, err := block.Exec(w.ctx, `SELECT 1 FROM `+table+` WHERE cve_id = 'CVE-2024-0002' FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			w.now = w.now.Add(3 * time.Hour)
			result := make(chan error, 1)
			go func() {
				var err error
				switch name {
				case "CVEs":
					changed, second := first, w.cve("CVE-2024-0002", "nginx", "3.0", 7)
					changed.Modified, changed.Configurations = w.now, second.Configurations
					_, err = w.load(changed, second)
				case "KEV":
					_, err = w.c.ApplyKEV(w.ctx, w.kev(w.now, "CVE-2024-0001", "CVE-2024-0002"))
				default:
					_, err = w.c.ApplyEPSS(w.ctx, &feed.EPSS{Model: "v1", Day: w.now, Scores: []feed.Probability{{ID: "CVE-2024-0001", Score: 0.9}, {ID: "CVE-2024-0002", Score: 0.9}}})
				}
				result <- err
			}()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if len(w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database()`)) > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("it doesn't get to that row")
				}
			}
			if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error {
				if _, err := tx.Exec(w.ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
					return err
				}
				_, err := tx.Exec(w.ctx, `UPDATE active_services SET os = 'Debian' WHERE device_id = 'd1'`)
				return err
			}); err != nil {
				t.Errorf("changing a service meanwhile: %v", err)
			}
			if err := block.Rollback(w.ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			w.want("the queue", w.queue(), "d1 true false")
		})
	}
}

// If a change is about few CVEs, it's noted which. A device can be in the queue for a bulk change, too.
func TestIntegrationWhatIsNews(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Bulk: 2})
	w.exec(`DELETE FROM vuln_news`) // the services
	news := func() []string {
		return w.lines(`WITH n AS (DELETE FROM vuln_news RETURNING *) SELECT device_id, what FROM n ORDER BY 1, 2`)
	}
	kev := func(cves ...string) {
		t.Helper()
		w.now = w.now.Add(time.Hour)
		if _, err := w.c.ApplyKEV(w.ctx, w.kev(w.now, cves...)); err != nil {
			t.Fatal(err)
		}
	}
	epss := func(score float32) {
		t.Helper()
		w.now = w.now.Add(24 * time.Hour)
		if _, err := w.c.ApplyEPSS(w.ctx, &feed.EPSS{Model: "v1", Day: w.now, Scores: []feed.Probability{{ID: "CVE-2024-0001", Score: score}, {ID: "CVE-2024-0004", Score: 0.1}}}); err != nil {
			t.Fatal(err)
		}
	}
	load := func(before ...string) {
		t.Helper()
		w.now = w.now.Add(time.Hour)
		w.mustLoad(w.cve("CVE-2024-0001", "nginx", before[0], 7), w.cve("CVE-2024-0002", "samba", before[1], 7), w.cve("CVE-2024-0003", "nginx", before[2], 7), w.cve("CVE-2024-0004", "other", before[3], 7))
	}
	load("2.0", "2.0", "2.0", "2.0")
	w.match(1, "CVE-2024-0001")
	w.match(2, "CVE-2024-0002")
	kev("CVE-2024-0002", "CVE-2024-0004")
	epss(0.1)
	w.want("the first of everything", news())
	load("3.0", "3.0", "2.0", "3.0")
	w.want("two have changed that matter for some device", news(), "d1 CVE-2024-0001", "d2 CVE-2024-0002")
	kev("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0004")
	w.want("one is exploited", news(), "d1 CVE-2024-0001")
	epss(0.9)
	w.want("one has another score", news(), "d1 CVE-2024-0001")
	load("4.0", "4.0", "4.0", "3.0")
	w.want("many have changed", news())
	w.want("the queue", w.queue(), "d1 true true", "d2 true true")
}

// A service can still say that it's a device's that has become a part of another one, but the address is the
// other one's. Whatever changes is about that.
func TestIntegrationMergedDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.mustLoad(w.cve("CVE-2024-0001", "nginx", "2.0", 7), w.cve("CVE-2024-0002", "samba", "2.0", 7))
	w.match(1, "CVE-2024-0001")
	w.queue()
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd3' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd3', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'd3' WHERE device_id = 'd1'`)
	w.want("the merge", w.queue(), "d1 true true", "d3 true true")
	if _, err := w.c.ApplyKEV(w.ctx, w.kev(w.now, "CVE-2024-0001")); err != nil {
		t.Fatal(err)
	}
	w.want("one is exploited", w.queue(), "d3 true true")
	if _, err := w.c.ApplyEPSS(w.ctx, &feed.EPSS{Model: "v1", Day: w.now, Scores: []feed.Probability{{ID: "CVE-2024-0001", Score: 0.9}}}); err != nil {
		t.Fatal(err)
	}
	w.want("it has a score", w.queue(), "d3 false true")
	w.now = w.now.Add(time.Hour)
	w.mustLoad(w.cve("CVE-2024-0001", "nginx", "3.0", 7), w.cve("CVE-2024-0002", "samba", "2.0", 7))
	w.want("the CVE has changed", w.queue(), "d3 true false")
	w.exec(`UPDATE active_services SET os = 'Debian' WHERE device_id = 'd1'`)
	w.want("the service has changed", w.queue(), "d3 true false")
	w.exec(`DELETE FROM active_services WHERE device_id = 'd1'`)
	w.want("the service is gone", w.queue(), "d3 true false")
}

func TestIntegrationTried(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	if err := w.c.Tried(t.Context(), Exploited, errors.New("it's\x00 "+strings.Repeat("é", 1000))); err != nil {
		t.Fatal(err)
	}
	s, err := w.c.Sources(t.Context())
	if err != nil || !strings.HasPrefix(s[Exploited].Error, "it's é") || len(s[Exploited].Error) > 500 || !s[Exploited].TriedAt.Equal(w.now) {
		t.Errorf("after a failure: %+v, %v", s[Exploited], err)
	}
	if err := w.c.Tried(t.Context(), Exploited, nil); err != nil {
		t.Fatal(err)
	}
	if s, err = w.c.Sources(t.Context()); err != nil || s[Exploited].Error != "" {
		t.Errorf("after a success: %+v, %v", s[Exploited], err)
	}
}

// Random loads, one after another. After each, the catalog has to be what the loads add up to, and
// the queue has to have the devices with a product that something has changed for, and no others.
func TestIntegrationRandomLoads(t *testing.T) {
	t.Parallel()
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	first := env("VULNS_SEED", 1)
	// One database for all of them. The server that the tests share doesn't have room for more.
	w := newWorld(t, Config{Bulk: 2})
	for seed := first; seed < first+env("VULNS_ROUNDS", 3); seed++ {
		rnd := rand.New(rand.NewPCG(uint64(seed), 0))
		w.exec(`DELETE FROM vuln_cves`)
		w.exec(`DELETE FROM vuln_device_products WHERE device_id = 'd3'`)
		w.exec(`UPDATE vuln_sources SET as_of = NULL, records = 0`)
		w.exec(`INSERT INTO vuln_device_products (org_id, device_id, vendor, product) VALUES ('acme', 'd3', 'example', 'nginx'), ('acme', 'd3', 'example', 'samba')`)
		model := map[string]feed.CVE{}
		products := []string{"", "nginx", "samba", "other"}
		uses := map[string][]string{"nginx": {"d1", "d3"}, "samba": {"d2", "d3"}}
		for round := range 8 {
			w.now = w.now.Add(time.Hour)
			changed, relevant := map[string]bool{}, 0
			batch := map[string]feed.CVE{}
			for range rnd.IntN(7) {
				id := fmt.Sprintf("CVE-2024-%04d", rnd.IntN(8))
				if _, ok := batch[id]; ok {
					continue
				}
				c := w.cve(id, products[rnd.IntN(4)], []string{"2.0", "3.0"}[rnd.IntN(2)], float64(rnd.IntN(3)))
				if p := products[rnd.IntN(4)]; p != "" && rnd.IntN(2) == 0 {
					c.Vendor = w.cve("", p, []string{"2.0", "3.0"}[rnd.IntN(2)], 0).Configurations
				}
				batch[id] = c
				old, had := model[id]
				if had && fmt.Sprint(old.Configurations, old.Vendor) == fmt.Sprint(c.Configurations, c.Vendor) {
					continue
				}
				matters := false
				for _, v := range []feed.CVE{old, c} {
					for _, p := range v.Products() {
						for _, d := range uses[p.Name] {
							changed[d], matters = true, true
						}
					}
				}
				if matters {
					relevant++
				}
			}
			var list []feed.CVE
			for _, id := range slices.Sorted(maps.Keys(batch)) {
				list = append(list, batch[id])
			}
			rnd.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			out := w.mustLoad(list...)
			maps.Copy(model, batch)

			var want []string
			for _, id := range slices.Sorted(maps.Keys(model)) {
				c := model[id]
				value := 0.0
				if c.Score != nil {
					value = c.Score.Value
				}
				names := []string{}
				for _, p := range c.Products() {
					names = append(names, p.Name)
				}
				want = append(want, fmt.Sprintf("%s %v %d %d %s", id, value, len(c.Configurations), len(c.Vendor), strings.Join(names, ",")))
			}
			got := w.lines(`SELECT cve_id, coalesce(cvss, 0), jsonb_array_length(configurations), jsonb_array_length(vendor_configurations),
				coalesce((SELECT string_agg(product, ',' ORDER BY product) FROM vuln_cve_products p WHERE p.cve_id = c.cve_id), '') FROM vuln_cves c ORDER BY cve_id`)
			for i := range got {
				got[i] = strings.TrimSpace(got[i])
			}
			for i := range want {
				want[i] = strings.TrimSpace(want[i])
			}
			w.want("the catalog", got, want...)
			bulk := round == 0 || relevant > 2
			var devices []string
			for _, d := range slices.Sorted(maps.Keys(changed)) {
				devices = append(devices, fmt.Sprintf("%s true %t", d, bulk))
			}
			w.want("the queue", w.queue(), devices...)
			if out.Changed != relevant || out.Bulk != bulk || out.Devices != len(devices) {
				t.Errorf("the outcome is %+v, want %d changes for %d devices, and bulk to be %t", out, relevant, len(devices), bulk)
			}
			if t.Failed() {
				t.Fatalf("failing seed: VULNS_SEED=%d VULNS_ROUNDS=1, in round %d", seed, round)
			}
		}
	}
}
