//go:build integration

package vulns

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
	"github.com/melonsmasher/panoptes/internal/results"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

func beforeMigration(t *testing.T, suffix string) int64 {
	t.Helper()
	entries, err := fs.ReadDir(db.Migrations(), ".")
	if err != nil {
		t.Fatalf("reading migrations: %v", err)
	}
	type item struct {
		ver  int64
		name string
	}
	var all []item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			continue
		}
		ver, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatalf("parsing migration version %q: %v", e.Name(), err)
		}
		all = append(all, item{ver, e.Name()})
	}
	slices.SortFunc(all, func(a, b item) int { return cmp.Compare(a.ver, b.ver) })
	for i, it := range all {
		if strings.HasSuffix(it.name, suffix) {
			if i == 0 {
				t.Fatalf("no migration before %s", suffix)
			}
			return all[i-1].ver
		}
	}
	t.Fatalf("migration ending with %q not found", suffix)
	return 0
}

// TestIntegrationLastKnownUpgradePreservesStaleVulns migrates a database from the pre-upgrade schema
// containing a stale device with closed binding, active_services, and vuln_matches, applies both new
// migrations, drains vuln_queue without bumping match.Rules or calling Renew, and verifies the stale
// device keeps its vulnerability with zero non-baseline alerts.
func TestIntegrationLastKnownUpgradePreservesStaleVulns(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_results_last_known_services.sql")); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		VALUES ('CVE-2026-0001', $1, $1, 'Analyzed', 'Critical', '3.1', 9.8, 'v', 'critical', '{}', '{}',
			'[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:openssh:*:*:*:*:*:*:*:*","versionEndExcluding":"9.7"}]}]}]'::jsonb, '')`, now)
	exec(`INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('example', 'openssh', 'CVE-2026-0001')`)

	// Pre-upgrade stale device with closed binding, active_services, vuln_matches, and already-told vuln_device_cves.
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'stale-1', 1, 'mac', 'stale', $1, false, $1, $1, $1),
		       ('acme', 'proxy-1', 1, 'mac', 'stale', $1, false, $1, $1, $1),
		       ('acme', 'active-1', 1, 'mac', 'active', $1, false, $1, $1, $1)`, now)
	exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation)
		VALUES ('acme', 'lan', '192.0.2.10', 1), ('acme', 'lan', '192.0.2.11', 1), ('acme', 'lan', '192.0.2.12', 1)`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, relevant_until)
		VALUES ('acme', 'b1', 'lan', '192.0.2.10', 'stale-1', 1, $1::timestamptz - interval '2 hours', $1::timestamptz - interval '1 hour', 'absent', $1::timestamptz - interval '1 hour', '30 minutes', $1::timestamptz - interval '1 hour'),
		       ('acme', 'b3', 'lan', '192.0.2.12', 'proxy-1', 1, $1::timestamptz - interval '2 hours', $1::timestamptz - interval '1 hour', 'absent', $1::timestamptz - interval '1 hour', '30 minutes', $1::timestamptz - interval '1 hour'),
		       ('acme', 'b2', 'lan', '192.0.2.11', 'active-1', 1, $1::timestamptz - interval '2 hours', NULL, NULL, $1, '30 minutes', NULL)`, now)
	// It has the same software, but a proxy passes that on.
	forwarded, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "TRAEFIK DEFAULT CERT"}}})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os, data, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.12', 'tcp', 443, 1, 'proxy-1', 'http', 'openssh', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', 'HTTP/1.1 200 OK', $2, 'w1', $1, $1, $1)`, now, forwarded)
	exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os, data, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 1, 'stale-1', 'ssh', 'openssh', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', 'SSH-2.0-OpenSSH_9.6', '', 'w1', $1, $1, $1),
		       ('acme', 'lan', '192.0.2.11', 'tcp', 22, 1, 'active-1', 'ssh', 'openssh', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', 'SSH-2.0-OpenSSH_9.6', '', 'w1', $1, $1, $1)`, now)
	exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 'CVE-2026-0001', 'likely', '{}', '', 'cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*', '{}', $1, 'nvd'),
		       ('acme', 'lan', '192.0.2.11', 'tcp', 22, 'CVE-2026-0001', 'likely', '{}', '', 'cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*', '{}', $1, 'nvd')`, now)
	exec(`INSERT INTO vuln_device_cves (org_id, device_id, cve_id, first_seen, told_new, told_kev, epss_high)
		VALUES ('acme', 'stale-1', 'CVE-2026-0001', $1, true, false, false),
		       ('acme', 'active-1', 'CVE-2026-0001', $1, true, false, false)`, now)
	exec(`DELETE FROM vuln_queue`)
	exec(`DELETE FROM outbox`)

	// Upgrade through both new migrations.
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatalf("Up migrations: %v", err)
	}
	app := d.Vulndata(t) // and not AppURL: the engine files CVEs under products, which only this login may

	// Drain vuln_queue WITHOUT calling Renew or changing match.Rules.
	eng := NewEngine(app, Config{Now: func() time.Time { return now }}, slog.New(slog.DiscardHandler))
	for range 20 {
		n, err := eng.Step(t.Context(), 10)
		if err != nil {
			t.Fatalf("Engine.Step: %v", err)
		}
		if n == 0 {
			break
		}
	}

	var staleMatches, activeWarm, activeExposed, outboxCount int
	if err := app.QueryRow(t.Context(), `SELECT count(*) FROM active_device_vulns WHERE device_id = 'stale-1' AND cve_id = 'CVE-2026-0001'`).Scan(&staleMatches); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(t.Context(), `SELECT count(*) FROM vuln_device_matches WHERE device_id = 'active-1' AND cve_id = 'CVE-2026-0001'`).Scan(&activeWarm); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(t.Context(), `SELECT count(*) FROM active_device_vulns WHERE device_id = 'active-1'`).Scan(&activeExposed); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE subject LIKE 'evt.%'`).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	var passedOn string
	if err := app.QueryRow(t.Context(), `SELECT confidence || ' ' || caveats::text FROM active_device_vulns WHERE device_id = 'proxy-1'`).Scan(&passedOn); err != nil || passedOn != "possible {passed_on}" {
		t.Errorf("what a proxy passed on before the upgrade is %q (%v)", passedOn, err)
	}
	if staleMatches != 1 {
		t.Fatalf("stale-1 active_device_vulns after upgrade = %d, want 1", staleMatches)
	}
	if activeWarm != 1 || activeExposed != 0 {
		t.Fatalf("active-1 warm=%d exposed=%d, want 1 and 0", activeWarm, activeExposed)
	}
	if outboxCount != 0 {
		t.Fatalf("upgrade fired %d unexpected vuln alerts, want 0", outboxCount)
	}
}

// What a proxy passes on is as doubtful once the device is quiet as it was before: the matches stay the same, nobody hears of them, and
// if attackers use one, people still hear that it was passed on.
func TestIntegrationLastKnownBehindAProxy(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	scan := scans(t, w, d)
	told := func() []string {
		t.Helper()
		return slices.DeleteFunc(w.drain(), func(e string) bool { return !strings.Contains(e, " vuln.") })
	}
	w.kev("CVE-2024-9999") // the first list is a quiet baseline, the next one is news
	w.load(w.record("CVE-2026-0001", "httpd", "2.5.0", "critical"), w.record("CVE-2026-0002", "httpd", "2.5.0", "high"), w.record("CVE-2026-0003", "openssh", "9.7", "high"))
	w.drain()

	w.device("server")
	w.device("printer")
	w.bind("server", "192.0.2.10")
	w.bind("printer", "192.0.2.11")
	w.step(16 * time.Minute)
	behind := &enrichv1.Service{
		Protocol: "http", Product: "httpd", Version: "2.4.72", Cpes: []string{"cpe:2.3:a:example:httpd:2.4.72:*:*:*:*:*:*:*"},
		Data: "HTTP/1.1 200 OK\nServer: httpd/2.4.72", Http: &enrichv1.Http{Status: 200, Html: "<p>somebody's words</p>"},
		Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "TRAEFIK DEFAULT CERT"}},
	}
	scan("server", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 443, behind)
	scan("printer", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 22, &enrichv1.Service{Protocol: "ssh", Product: "openssh", Version: "9.6", Cpes: []string{"cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*"}})
	w.want("only the printer's own is news", told(), "printer vuln.new true CVE-2026-0003")
	w.step(48 * time.Hour)
	w.kev("CVE-2024-9999", "CVE-2026-0001")
	w.want("attackers use one", told(), "server vuln.kev false CVE-2026-0001*")

	const all = ` ORDER BY ip, port, cve_id`
	const about = `SELECT host(ip) || ':' || port, cve_id, confidence, caveats::text, platform, cpe FROM `
	live := w.lines(about + `vuln_matches` + all)
	const httpd, openssh = " cpe:2.3:a:example:httpd:2.4.72:*:*:*:*:*:*:*", " cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*"
	w.want("while they're there", live, "192.0.2.10:443 CVE-2026-0001 possible {passed_on} "+httpd, "192.0.2.10:443 CVE-2026-0002 possible {passed_on} "+httpd, "192.0.2.11:22 CVE-2026-0003 likely {} "+openssh)
	w.want("ready for when they're gone", w.lines(about+`vuln_device_matches`+all), live...)

	w.step(time.Hour)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1`, w.now)
	w.exec(`UPDATE devices SET status = 'stale'`)
	w.want("that's no news", told())
	w.want("once they're quiet", w.lines(about+`active_device_vulns`+all), live...)
	w.exec(`UPDATE vuln_rules SET rules = $1`, match.Rules-1)
	if _, err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("other rules are no news", told())
	w.want("by other rules", w.lines(about+`active_device_vulns`+all), live...)

	w.step(24 * time.Hour)
	w.epss(map[string]float32{"CVE-2026-0002": 0.9})
	w.want("a score says nothing about what's passed on", told())
	w.kev("CVE-2024-9999", "CVE-2026-0001", "CVE-2026-0002")
	w.want("attackers use the other one", told(), "server vuln.kev false CVE-2026-0002*")
}

// Whether a port has shown that it speaks HTTP/2 counts the same once the device is quiet.
func TestIntegrationLastKnownWithoutHTTP2(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	scan := scans(t, w, d)
	c := w.record("CVE-2023-44487", "", "", "high")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", EndExcluding: "1.25.3"}}}}}}
	w.load(c)
	w.drain()
	for i, device := range []string{"without", "with"} {
		w.device(device)
		w.bind(device, fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.step(16 * time.Minute)
	for device, alpn := range map[string][]string{"without": {"http/1.1"}, "with": {"h2"}} {
		scan(device, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 443, &enrichv1.Service{
			Protocol: "http", Product: "nginx", Version: "1.20.0", Cpes: []string{"cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"},
			Data: "HTTP/1.1 200 OK\nServer: nginx/1.20.0", Http: &enrichv1.Http{Status: 200}, Ssl: &enrichv1.Ssl{Versions: []string{"tlsv1.3"}, Alpn: alpn},
		})
	}
	w.drain()
	want := []string{"192.0.2.10 possible {http2}", "192.0.2.11 likely {}"}
	w.want("while they're there", w.lines(`SELECT host(ip), confidence, caveats::text FROM vuln_matches ORDER BY ip`), want...)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1`, w.now)
	w.drain()
	w.want("once they're quiet", w.lines(`SELECT host(ip), confidence, caveats::text FROM active_device_vulns ORDER BY ip`), want...)
}

// What a server has offered in SSH counts the same once the device is quiet.
func TestIntegrationLastKnownOffersOfSSH(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	scan := scans(t, w, d)
	c := w.record("CVE-2023-48795", "", "", "high")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", EndExcluding: "9.6"}}}}}}
	w.load(c)
	w.drain()
	for i, device := range []string{"open", "prevented", "unseen"} {
		w.device(device)
		w.bind(device, fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.step(16 * time.Minute)
	const chacha = "chacha20-poly1305@openssh.com"
	for device, offers := range map[string]*enrichv1.Ssh{
		"open": {Ciphers: []string{chacha}}, "prevented": {KexAlgorithms: []string{"kex-strict-s-v00@openssh.com"}, Ciphers: []string{chacha}}, "unseen": {},
	} {
		scan(device, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 22, &enrichv1.Service{
			Protocol: "ssh", Product: "OpenSSH", Version: "8.1", Cpes: []string{"cpe:2.3:a:openbsd:openssh:8.1:*:*:*:*:*:*:*"}, Data: "SSH-2.0-OpenSSH_8.1", Ssh: offers,
		})
	}
	w.drain()
	want := []string{"192.0.2.10 likely {}", "192.0.2.12 possible {ciphers}"} // the other one can't have it
	w.want("while they're there", w.lines(`SELECT host(ip), confidence, caveats::text FROM vuln_matches ORDER BY ip`), want...)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1`, w.now)
	w.drain()
	w.want("once they're quiet", w.lines(`SELECT host(ip), confidence, caveats::text FROM active_device_vulns ORDER BY ip`), want...)
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'open', 'maker', 'Extreme Networks', 1, false, 'mac', '', '[]')`)
	w.want("who has made it still counts", w.lines(`SELECT device_id FROM vuln_queue`), "open")
}

// scans has package results scan a device's only address, and find one service there.
func scans(t *testing.T, w *world, d *dbtest.DB) func(device string, outcome enrichv1.JobOutcome, port uint16, svc *enrichv1.Service) {
	t.Helper()
	resEng, err := results.New(d.App, nil, results.Config{Now: func() time.Time { return w.now }}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	w.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24')`)
	w.exec(`INSERT INTO workers (org_id, worker_id, name, places, checked_at) VALUES ('acme', 'w1', 'One', 1000, 'infinity')`)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lan')`)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w1', 'U' || repeat('A', 55))`)
	return func(device string, outcome enrichv1.JobOutcome, port uint16, svc *enrichv1.Service) {
		t.Helper()
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, asked_at) VALUES ('acme', $1, 'lan', $2, 'requested', $2)
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $2, reason = 'requested', asked_at = greatest($2, enrichment_schedule.issued_at + interval '1 microsecond')`, device, w.now)
		if err := resEng.IssueForTest(w.ctx); err != nil {
			t.Fatalf("IssueForTest(%s): %v", device, err)
		}
		rows, _ := w.pool.Query(w.ctx, `DELETE FROM outbox WHERE subject LIKE 'enrich.%' RETURNING payload`)
		jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrichv1.Job, error) {
			var b []byte
			j := &enrichv1.Job{}
			return j, errors.Join(row.Scan(&b), proto.Unmarshal(b, j))
		})
		if err != nil {
			t.Fatalf("reading issued jobs: %v", err)
		}
		var job *enrichv1.Job
		for _, j := range jobs {
			if j.GetDeviceId() == device {
				job = j
				break
			}
		}
		if job == nil || len(job.GetTargets()) == 0 {
			t.Fatalf("no job issued for %s (got %d jobs)", device, len(jobs))
		}
		tgt := job.GetTargets()[0]
		svc.Port, svc.Transport, svc.ObservedAt = uint32(port), enrichv1.Transport_TRANSPORT_TCP, timestamppb.New(w.now)
		r := &contract.Result{
			Worker: contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: "w1"}, SentAt: w.now,
			Result: &enrichv1.Result{
				JobId: job.GetJobId(), DeviceId: device, RunId: db.NewID(), Outcome: outcome,
				Targets: []*enrichv1.TargetResult{{
					Ip: tgt.GetIp(), Generation: tgt.GetGeneration(), StartedAt: timestamppb.New(w.now), FinishedAt: timestamppb.New(w.now),
					Responded: true, Services: []*enrichv1.Service{svc},
					Tcp: &enrichv1.Attempts{Attempted: contract.Ports(port).Ranges()},
				}},
			},
		}
		if err := resEng.ApplyForTest(w.ctx, r); err != nil {
			t.Fatalf("ApplyForTest(%s): %v", device, err)
		}
	}
}

// From real scan results to what people hear, with nothing put into the tables by hand. What a complete scan finds is ready for when the device
// is gone, a repair that only a short scan has seen isn't forgotten by that, and a new CVE is news for a device whose address somebody else
// has got just now.
func TestIntegrationLastKnownEndToEndRealScanShortScanAndLoudAlert(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)

	scanned := scans(t, w, d)
	scan := func(device string, outcome enrichv1.JobOutcome, port uint16, protoName, prod, ver, cpe string) {
		t.Helper()
		scanned(device, outcome, port, &enrichv1.Service{Protocol: protoName, Product: prod, Version: ver, Cpes: []string{cpe}})
	}

	// Initial NVD baseline load so subsequent single-CVE loads are non-bulk real-time deltas.
	w.load(
		w.record("CVE-2026-0001", "openssh", "9.7", "critical"),
		w.record("CVE-2026-0002", "nginx", "1.25.0", "high"),
	)
	w.drain()

	w.device("laptop")
	w.device("server")
	w.device("phone")
	w.bind("laptop", "192.0.2.10")
	w.bind("server", "192.0.2.11")
	w.step(16 * time.Minute) // past results' booted window so first_looked_at is recorded

	// 1. Real complete scans via results.IssueForTest + ApplyForTest populate device_last_scans and trigger vuln_queue.
	scan("laptop", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 22, "ssh", "openssh", "9.6", "cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*")
	scan("server", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 443, "http", "nginx", "1.24.0", "cpe:2.3:a:example:nginx:1.24.0:*:*:*:*:*:*:*")
	first := slices.DeleteFunc(w.drain(), func(e string) bool { return !strings.Contains(e, " vuln.") })
	slices.Sort(first)
	w.want("what the first scan of a device finds is no news", first, "laptop vuln.new true CVE-2026-0001", "server vuln.new true CVE-2026-0002")

	// Both devices have warm vuln_device_matches while still active (in_use=false).
	w.want("laptop warm match populated on complete scan", w.lines(`SELECT cve_id FROM vuln_device_matches WHERE device_id = 'laptop'`), "CVE-2026-0001")
	w.want("server warm match populated on complete scan", w.lines(`SELECT cve_id FROM vuln_device_matches WHERE device_id = 'server'`), "CVE-2026-0002")

	// 2. Cut-short scan patches laptop's OpenSSH to 9.8 while in_use=false -> refreshes live snapshot.
	w.step(time.Hour)
	scan("laptop", enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, 22, "ssh", "openssh", "9.8", "cpe:2.3:a:example:openssh:9.8:*:*:*:*:*:*:*")
	w.drain()
	w.want("short scan cleared warm match on laptop", w.lines(`SELECT cve_id FROM vuln_device_matches WHERE device_id = 'laptop'`))

	// 3. Both laptop and server lose their addresses. WITHOUT waiting for Engine.Step:
	//    - laptop stays clean (short scan was NOT forgotten).
	//    - server IMMEDIATELY exposes CVE-2026-0002 via active_device_vulns (zero clean window on move).
	w.step(time.Hour)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE device_id IN ('laptop', 'server')`, w.now)
	w.want("laptop stays clean immediately after move", w.lines(`SELECT cve_id FROM active_device_vulns WHERE device_id = 'laptop'`))
	w.want("server exposes CVE-2026-0002 immediately on move before queue drains", w.lines(`SELECT cve_id FROM active_device_vulns WHERE device_id = 'server'`), "CVE-2026-0002")
	w.drain()

	// 4. Phone takes server's old IP 192.0.2.11 and completes its first scan (setting enriched_addresses.first_looked_at = w.now).
	//    Then a non-bulk brand-new NVD CVE arrives for nginx 1.24.0 -> server MUST fire a LOUD alert (false, not baseline!).
	w.step(time.Minute)
	w.bind("phone", "192.0.2.11")
	w.step(16 * time.Minute)
	scan("phone", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 80, "http", "caddy", "2.8", "cpe:2.3:a:example:caddy:2.8:*:*:*:*:*:*:*")
	w.drain()

	w.step(time.Minute)
	w.load(w.record("CVE-2026-0003", "nginx", "1.25.0", "critical"))
	events := w.drain()
	w.want("reused IP recent first_looked_at does NOT suppress loud retroactive alert", events, "server vuln.new false CVE-2026-0003")
}

func TestIntegrationLastKnownRetroactiveAndMutualExclusion(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	app := d.App
	deletiontest.Allow(t, app, "acme")

	// Device scanned at 192.0.2.10 with OpenSSH 9.6 and nginx 1.24.0; no CVEs exist in NVD yet.
	w.device("laptop")
	w.device("phone")
	w.bind("laptop", "192.0.2.10")
	w.serve("192.0.2.10", 22, w.long(), "", "openssh:9.6")
	w.serve("192.0.2.10", 443, w.long(), "", "nginx:1.24.0")
	// Record a complete settled snapshot for (laptop, lan, 4) at 192.0.2.10.
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ('acme', 'laptop', 'lan', 4, $1, false, ARRAY['192.0.2.10'::inet], true)`, w.now)
	w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'laptop', address_space_id, 4, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen
		FROM active_services WHERE org_id = 'acme' AND ip = '192.0.2.10'`)
	w.drain()

	// Laptop leaves 192.0.2.10, phone takes 192.0.2.10 (active_services removed), then phone leaves (IP free again).
	w.step(time.Hour)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE device_id = 'laptop'`, w.now)
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'laptop'`)
	w.bind("phone", "192.0.2.10")
	w.exec(`DELETE FROM active_services WHERE ip = '192.0.2.10'`)
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE device_id = 'phone'`, w.now)
	w.drain()

	// A new NVD CVE arrives for openssh 9.6 while laptop has no active_services at all!
	w.step(time.Hour)
	w.load(w.record("CVE-2026-0001", "openssh", "9.7", "critical"))
	events := w.drain()
	w.want("retroactive NVD alert on moved device", events, "laptop vuln.new new_data CVE-2026-0001")
	w.want("stored in vuln_device_matches", w.lines(`SELECT device_id || ' ' || cve_id || ' ' || port || ' ' || confidence FROM active_device_vulns`),
		"laptop CVE-2026-0001 22 likely")

	// CISA adds CVE-2026-0001 to KEV: catalog.devicesWith & enqueueChanged must find laptop via active_device_vulns!
	w.step(time.Hour)
	w.kev("CVE-2026-0001")
	w.want("KEV update alerts on vuln_device_matches", w.drain(), "laptop vuln.kev new_data CVE-2026-0001")

	// EPSS crosses 0.5: catalog.ApplyEPSS must enqueue laptop via active_device_vulns!
	w.step(time.Hour)
	w.epss(map[string]float32{"CVE-2026-0001": 0.75})
	w.want("EPSS update alerts on vuln_device_matches", w.drain(), "laptop vuln.epss new_data CVE-2026-0001")

	// Port-scoped suppression holds on last_service port 22.
	if _, err := w.suppress(Suppression{OrgID: "acme", DeviceID: "laptop", CVE: "CVE-2026-0001", Port: 22, Reason: Accepted, By: "u1"}); err != nil {
		t.Fatal(err)
	}
	w.want("port suppression hides last_service match", w.lines(`SELECT count(*) FROM active_device_vulns m WHERE NOT `+Suppressed("'acme'", "m.device_id", "m.cve_id", "m.port", "$1::timestamptz"), w.now), "0")

	// Back at the same address (carryOver): active_services has 192.0.2.10:22 with vuln_matches while
	// binding.opened_at > scanned_at (in_use=true). live_service_holders must return 0 rows so nothing double-counts!
	w.step(time.Hour)
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'laptop'`)
	w.bind("laptop", "192.0.2.10")
	w.serve("192.0.2.10", 22, w.long(), "", "openssh:9.6")
	w.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 'CVE-2026-0001', 'likely', '{}', '', 'cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*', '{}', $1, 'nvd')`, w.now)
	w.want("carryOver excludes live_service_holders while in_use=true", w.lines(`SELECT count(*) FROM live_service_holders WHERE device_id = 'laptop'`), "0")
	w.want("carryOver keeps active_device_vulns active", w.lines(`SELECT count(*) FROM active_device_vulns WHERE device_id = 'laptop'`), "1")

	// Complete rescan finds patched openssh 9.8: snapshot updates (in_use=false) and vuln_device_matches clears.
	w.step(time.Hour)
	w.serve("192.0.2.10", 22, w.long(), "", "openssh:9.8")
	w.exec(`UPDATE device_last_scans SET scanned_at = $1, settled_ips = ARRAY['192.0.2.10'::inet] WHERE device_id = 'laptop'`, w.now)
	w.exec(`UPDATE device_last_services SET version = '9.8', cpes = ARRAY['cpe:2.3:a:example:openssh:9.8:*:*:*:*:*:*:*'] WHERE device_id = 'laptop' AND port = 22`)
	w.drain()
	w.want("patched complete rescan clears vuln_device_matches", w.lines(`SELECT count(*) FROM vuln_device_matches WHERE device_id = 'laptop'`), "0")
	w.want("patched complete rescan clears vuln_matches", w.lines(`SELECT count(*) FROM vuln_matches WHERE ip = '192.0.2.10'`), "0")

	// Verify Renew reaches moved devices that only exist in device_last_services, and status='retired' prunes them!
	w.device("moved")
	w.bind("moved", "192.0.2.55")
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE device_id = 'moved'`, w.now)
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'moved'`)
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ('acme', 'moved', 'lan', 4, $1, false, ARRAY['192.0.2.55'::inet], true)`, w.now)
	w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'moved', 'lan', 4, '192.0.2.55', 'tcp', 22, 'ssh', 'openssh', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', 'SSH-2.0-OpenSSH_9.6', 'w1', $1, $1, $1)`, w.now)
	w.drain()
	w.want("moved device matched via last-known", w.lines(`SELECT cve_id FROM vuln_device_matches WHERE device_id = 'moved'`), "CVE-2026-0001")

	// Bump rules and call Renew: must enqueue 'moved'.
	w.e.rules++
	queued, err := w.e.Renew(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if queued == 0 {
		t.Fatal("Renew did not enqueue moved device with last-known services")
	}
	w.want("Renew enqueued moved device", w.lines(`SELECT device_id FROM vuln_queue WHERE device_id = 'moved'`), "moved")
	w.drain()

	// Retire 'moved': trigger vuln_device_came_or_went fires and Engine.look prunes vuln_device_matches + vuln_device_products.
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'moved'`)
	w.want("retiring enqueued moved device", w.lines(`SELECT device_id FROM vuln_queue WHERE device_id = 'moved'`), "moved")
	w.drain()
	w.want("retiring pruned vuln_device_matches", w.lines(`SELECT count(*) FROM vuln_device_matches WHERE device_id = 'moved'`), "0")
	w.want("retiring pruned vuln_device_products", w.lines(`SELECT count(*) FROM vuln_device_products WHERE device_id = 'moved'`), "0")

	// Deletion leaves nothing behind.
	deletiontest.Delete(t, app, "acme", "laptop")
	deletiontest.NothingLeft(t, app, d.OwnerURL, "acme", "laptop")
}

func TestIntegrationLastKnownPartedSuppression(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2026-0010", "openssh", "9.7", "high"))
	w.device("from")
	w.device("to")
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ('acme', 'from', 'lan', 4, $1, false, ARRAY['192.0.2.80'::inet], true),
		       ('acme', 'to', 'lan', 4, $1, false, ARRAY['192.0.2.80'::inet], true)`, w.now)
	w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'from', 'lan', 4, '192.0.2.80', 'tcp', 22, 'ssh', 'openssh', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', '', 'w1', $1, $1, $1),
		       ('acme', 'to', 'lan', 4, '192.0.2.80', 'tcp', 22, 'ssh', 'openssh', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', '', 'w1', $1, $1, $1)`, w.now)
	w.drain()
	if _, err := w.suppress(Suppression{OrgID: "acme", DeviceID: "from", CVE: "CVE-2026-0010", Port: 22, Reason: Accepted, By: "u1"}); err != nil {
		t.Fatal(err)
	}
	tx, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := Parted(w.ctx, tx, identity.OrgID("acme"), identity.DeviceID("from"), identity.DeviceID("to"), time.Time{}); err != nil {
		_ = tx.Rollback(w.ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("port suppression copied to parted device with last_service match",
		w.lines(`SELECT cve_id || ':' || port FROM vuln_suppressions WHERE device_id = 'to' AND ended_at IS NULL`),
		"CVE-2026-0010:22")
}

// A device that has been gone for weeks has no address left that would say that something has changed when a merge is undone. What it was last
// known to run came along, and goes back with it.
func TestIntegrationLastKnownComesAlongWithAMerge(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2026-0001", "openssh", "9.7", "high"))
	w.device("old")
	w.device("new")
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, settled_ips) VALUES ('acme', 'old', 'lan', 4, $1, '{192.0.2.80}')`, w.now)
	w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, product, version, cpes, first_seen, since, last_seen)
		VALUES ('acme', 'old', 'lan', 4, '192.0.2.80', 'tcp', 22, 'openssh', '9.6', '{cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*}', $1, $1, $1)`, w.now)
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'old'`)
	w.drain()
	const matches = `SELECT device_id || ' ' || cve_id FROM vuln_device_matches ORDER BY 1`
	w.want("before", w.lines(matches), "old CVE-2026-0001")

	merged := w.now
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'new' WHERE device_id = 'old'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'old', 'new', $1)`, merged)
	w.want("merged, and people have heard of it", w.drain())
	w.want("merged", w.lines(matches), "new CVE-2026-0001")
	w.want("it counts", w.lines(`SELECT device_id FROM active_device_vulns`), "new")

	w.step(time.Hour)
	w.exec(`DELETE FROM device_aliases`)
	w.exec(`UPDATE devices SET status = 'stale', merged_into = NULL WHERE device_id = 'old'`)
	if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error { return Parted(w.ctx, tx, "acme", "new", "old", merged) }); err != nil {
		t.Fatal(err)
	}
	w.want("undone, and people have heard of it", w.drain())
	w.want("undone", w.lines(matches), "old CVE-2026-0001")
}

// TestIntegrationLastKnownMeasure5000 measures Renew, incremental NVD/KEV matching, and DB table sizes
// across 5,000 devices (half active settled, half moved/away).
func TestIntegrationLastKnownMeasure5000(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") != "1" {
		t.Skip("set PANOPTES_MEASURE=1 to run")
	}
	d := dbtest.New(t)
	w := worldOn(t, d)

	const nDevices = 5000
	w.load(
		w.record("CVE-2026-1001", "openssh", "9.7", "critical"),
		w.record("CVE-2026-1002", "nginx", "1.25.0", "high"),
	)
	w.kev("CVE-2026-1001")

	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', CASE WHEN i <= 2500 THEN 'active' ELSE 'stale' END, $1, false, $1, $1, $1
		FROM generate_series(1, $2) i`, w.now, nDevices)
	w.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation)
		SELECT 'acme', 'lan', ('198.18.0.0'::inet + i), 1 FROM generate_series(1, 2500) i`)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', 'b' || i, 'lan', ('198.18.0.0'::inet + i), 'd' || i, 1, $1::timestamptz - interval '1 hour', $1, '30 minutes'
		FROM generate_series(1, 2500) i`, w.now)
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		SELECT 'acme', 'd' || i, 'lan', 4, $1, false, ARRAY[('198.18.0.0'::inet + i)], true
		FROM generate_series(1, $2) i`, w.now, nDevices)
	w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'd' || i, 'lan', 4, ('198.18.0.0'::inet + i), 'tcp', p.port, p.proto, p.prod, p.ver,
			CASE WHEN p.prod <> '' THEN ARRAY['cpe:2.3:a:example:' || p.prod || ':' || p.ver || ':*:*:*:*:*:*:*'] ELSE '{}' END,
			'', p.banner, 'w1', $1, $1, $1
		FROM generate_series(1, $2) i
		CROSS JOIN (VALUES
			(22, 'ssh', 'openssh', '9.6', 'SSH-2.0-OpenSSH_9.6'),
			(443, 'http', 'nginx', '1.24.0', 'HTTP/1.1 200 OK\nServer: nginx/1.24.0'),
			(80, 'http', 'caddy', '2.8.0', 'HTTP/1.1 200 OK'),
			(8080, 'http', 'caddy', '2.8.0', 'HTTP/1.1 200 OK'),
			(9100, 'http', '', '', '')
		) AS p (port, proto, prod, ver, banner)`, w.now, nDevices)
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os, data, service, worker_id, first_seen, since, last_seen)
		SELECT org_id, address_space_id, ip, transport, port, 1, device_id, protocol, product, version, cpes, os, data, '', worker_id, first_seen, since, last_seen
		FROM device_last_services WHERE device_id IN (SELECT 'd' || i FROM generate_series(1, 2500) i)`)
	w.exec(`DELETE FROM vuln_queue`)
	w.exec(`INSERT INTO vuln_rules (org_id, rules) VALUES ('acme', $1) ON CONFLICT (org_id) DO UPDATE SET rules = EXCLUDED.rules`, w.e.rules)

	t0 := time.Now()
	w.e.rules++
	queued, err := w.e.Renew(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	renewEnqueueDur := time.Since(t0)
	if queued != nDevices {
		t.Fatalf("Renew enqueued %d devices, want %d", queued, nDevices)
	}

	t1 := time.Now()
	for {
		n, err := w.e.Step(w.ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	drainDur := time.Since(t1)

	var vmCount, vdmCount, activeVdmCount int
	var scansSize, servicesSize, matchesSize int64
	if err := w.pool.QueryRow(w.ctx, `SELECT count(*) FROM vuln_matches`).Scan(&vmCount); err != nil {
		t.Fatal(err)
	}
	if err := w.pool.QueryRow(w.ctx, `SELECT count(*) FROM vuln_device_matches`).Scan(&vdmCount); err != nil {
		t.Fatal(err)
	}
	if err := w.pool.QueryRow(w.ctx, `SELECT count(*) FROM active_device_vulns`).Scan(&activeVdmCount); err != nil {
		t.Fatal(err)
	}
	if err := w.pool.QueryRow(w.ctx, `SELECT pg_total_relation_size('device_last_scans'), pg_total_relation_size('device_last_services'), pg_total_relation_size('vuln_device_matches')`).
		Scan(&scansSize, &servicesSize, &matchesSize); err != nil {
		t.Fatal(err)
	}
	if vmCount != 5000 || vdmCount != 10000 || activeVdmCount != 5000 {
		t.Fatalf("unexpected match counts: vuln_matches=%d vuln_device_matches=%d active_device_vulns=%d (want 5000, 10000, 5000)", vmCount, vdmCount, activeVdmCount)
	}
	// A site goes down: everything that's there loses its address in one go.
	t2 := time.Now()
	w.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE closed_at IS NULL`, w.now.Add(time.Hour))
	t.Logf("MEASURE_5000: 2500 addresses lost at once=%s", time.Since(t2).Round(time.Millisecond))
	w.want("all of them are in the queue", w.lines(`SELECT count(*) FROM vuln_queue`), "2500")
	t2 = time.Now()
	w.exec(`UPDATE bindings SET last_observed = last_observed + interval '1 minute'`)
	t.Logf("MEASURE_5000: 2500 addresses heard again=%s", time.Since(t2).Round(time.Millisecond))
	t.Logf("MEASURE_5000: renew_enqueue=%s drain_5000=%s device_last_scans=%dB device_last_services=%dB vuln_device_matches=%dB",
		renewEnqueueDur.Round(time.Millisecond), drainDur.Round(time.Millisecond),
		scansSize, servicesSize, matchesSize)
}
