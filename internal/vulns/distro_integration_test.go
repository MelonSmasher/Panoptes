//go:build integration

package vulns

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

func (w *world) serveSSH(ip, version, osName, banner string) {
	w.t.Helper()
	cpeStr := "cpe:2.3:a:openbsd:openssh:" + version + ":*:*:*:*:*:*:*"
	w.exec(`INSERT INTO enriched_addresses (org_id, address_space_id, ip, generation, job_issued_at, first_looked_at, looked_at) VALUES ('acme', 'lan', $1::text::inet, 1, $2, $2, $2)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET first_looked_at = EXCLUDED.first_looked_at`, ip, w.long())
	w.exec(`DELETE FROM active_services s WHERE s.ip = $1::text::inet AND s.generation <> (SELECT generation FROM addresses WHERE ip = s.ip)`, ip)
	w.exec(`
		INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, os, cpes, data, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', 22, b.generation, b.device_id, 'OpenSSH', $2, $3, $4, $5, 'ssh', 'w1', $6, $6, $6
		FROM bindings b WHERE b.ip = $1::text::inet AND b.closed_at IS NULL
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET product = EXCLUDED.product, version = EXCLUDED.version, os = EXCLUDED.os,
			cpes = EXCLUDED.cpes, data = EXCLUDED.data, service = EXCLUDED.service, last_seen = EXCLUDED.last_seen, device_id = EXCLUDED.device_id, generation = EXCLUDED.generation`,
		ip, version, osName, []string{cpeStr}, banner, w.now)
}

func (w *world) sshCVE(id, before, severity string, vendorOnly bool) feed.CVE {
	c := feed.CVE{
		ID: id, Status: "Analyzed", Published: w.now, Modified: w.now, Description: "Example OpenSSH issue",
		Score: &feed.Score{Version: "3.1", Value: 7.5, Vector: "v", Severity: severity},
	}
	cfg := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
		Vulnerable: true, Criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", EndExcluding: before,
	}}}}}}
	if vendorOnly {
		c.Vendor = cfg
	} else {
		c.Configurations = cfg
	}
	return c
}

func TestIntegrationDistroRepairs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)

	// Load invented OpenSSH CVEs.
	w.load(
		w.sshCVE("CVE-2999-0001", "9.8", "high", false), // repaired
		w.sshCVE("CVE-2999-0002", "9.8", "high", false), // not_affected
		w.sshCVE("CVE-2999-0003", "9.8", "high", false), // unrepaired (fixed in later revision)
		w.sshCVE("CVE-2999-0004", "9.8", "high", false), // open + NVD -> likely
		w.sshCVE("CVE-2999-0005", "9.8", "high", false), // ignored -> stays possible
		w.sshCVE("CVE-2999-0006", "9.8", "high", true),  // open + vendor-only -> stays possible
		w.sshCVE("CVE-2999-0099", "9.8", "high", false), // missing from distro feeds -> stays possible
	)

	// Seed four made-up hosts on documentation IPs.
	for _, h := range []struct {
		id, ip, ver, os, banner string
	}{
		{"host-noble", "192.0.2.10", "9.6p1", "Ubuntu", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\nKey type: ssh-ed25519"},
		{"host-bookworm", "192.0.2.11", "9.2p1", "Debian", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u5\nKey type: ssh-ed25519"},
		{"host-relday", "192.0.2.12", "9.6p1", "Ubuntu", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\nKey type: ssh-ed25519"},
		{"host-raspbian", "192.0.2.13", "9.2p1", "Raspbian", "SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u5\nKey type: ssh-ed25519"},
	} {
		w.device(h.id)
		w.bind(h.id, h.ip)
		w.serveSSH(h.ip, h.ver, h.os, h.banner)
	}
	w.drain()

	// Before distro feeds, every host has all 7 CVEs as possible.
	for _, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		got := w.lines(`SELECT count(*) FROM vuln_matches WHERE ip = $1::text::inet AND confidence = 'possible'`, ip)
		w.want("before distro feeds "+ip, got, "7")
	}

	// First load of Ubuntu and Debian feeds: Bulk=true, so newly-likely matches go to digest (no alert flood).
	w.step(time.Hour)
	ubuOut, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{
		Distro: catalog.Ubuntu, Version: `"v1"`, AsOf: w.now, License: feed.UbuntuLicense,
		Entries: []feed.DistroFix{
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0001", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.3"},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0002", Status: feed.DistroNotAffected},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0003", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.8"},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0004", Status: feed.DistroOpen},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0005", Status: feed.DistroIgnored},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0006", Status: feed.DistroOpen},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ubuOut.Bulk {
		t.Errorf("first Ubuntu load Bulk = false, want true")
	}
	debOut, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{
		Distro: catalog.Debian, Version: `"v1"`, AsOf: w.now,
		Entries: []feed.DistroFix{
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0001", Status: feed.DistroFixed, FixedVersion: "1:9.2p1-2+deb12u3"},
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0002", Status: feed.DistroNotAffected},
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0003", Status: feed.DistroFixed, FixedVersion: "1:9.2p1-2+deb12u10"},
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0004", Status: feed.DistroOpen},
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0005", Status: feed.DistroIgnored},
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0006", Status: feed.DistroOpen},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !debOut.Bulk {
		t.Errorf("first Debian load Bulk = false, want true")
	}

	evs := w.drain()
	// Day-1: no loud alerts; every vuln.new event must be marked new_data (baseline).
	for _, ev := range evs {
		if !strings.Contains(ev, "new_data") {
			t.Errorf("day-1 event should be new_data (digest), got %q", ev)
		}
	}
	if len(evs) != 2 {
		t.Errorf("expected 2 digest events (noble + bookworm), got %q", evs)
	}

	// Verify exact matches on noble and bookworm: 0001 & 0002 gone; 0003 & 0004 likely; 0005, 0006, 0099 possible.
	wantMatches := []string{
		"CVE-2999-0003 likely []",
		"CVE-2999-0004 likely []",
		"CVE-2999-0005 possible [packaged]",
		"CVE-2999-0006 possible [packaged]",
		"CVE-2999-0099 possible [packaged]",
	}
	for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		got := w.lines(`SELECT cve_id, confidence, caveats FROM vuln_matches WHERE ip = $1::text::inet ORDER BY cve_id`, ip)
		w.want("after distro feeds "+ip, got, wantMatches...)
	}
	// Release-day and Raspbian stay untouched (all 7 possible).
	for _, ip := range []string{"192.0.2.12", "192.0.2.13"} {
		got := w.lines(`SELECT count(*) FROM vuln_matches WHERE ip = $1::text::inet AND confidence = 'possible'`, ip)
		w.want("ambiguous host stays possible "+ip, got, "7")
	}

	// Subsequent daily update: shrinking feed is refused, old snapshot stays intact.
	w.step(24 * time.Hour)
	if _, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{
		Distro: catalog.Ubuntu, Version: `"v2"`, AsOf: w.now, License: feed.UbuntuLicense,
		Entries: []feed.DistroFix{
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0001", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.3"},
		},
	}); !errors.Is(err, catalog.ErrRefused) {
		t.Fatalf("shrunk feed error = %v, want ErrRefused", err)
	}

	// Ten days later (stale > 7d): a new CVE missing from the stale feed is NOT dropped; repaired 0001 stays dropped.
	w.step(10 * 24 * time.Hour)
	w.load(w.sshCVE("CVE-2999-0100", "9.8", "high", false))
	w.drain()
	gotNoble := w.lines(`SELECT cve_id, confidence FROM vuln_matches WHERE ip = '192.0.2.10'::inet AND cve_id IN ('CVE-2999-0001', 'CVE-2999-0100') ORDER BY cve_id`)
	w.want("stale feed keeps repaired dropped and missing possible", gotNoble, "CVE-2999-0100 possible")

	// Next valid update adds fix for CVE-2999-0099 (13.9 > 13.5) -> promotes to likely and fires one loud alert.
	w.step(time.Hour)
	out2, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{
		Distro: catalog.Ubuntu, Version: `"v3"`, AsOf: w.now, License: feed.UbuntuLicense,
		Entries: []feed.DistroFix{
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0001", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.3"},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0002", Status: feed.DistroNotAffected},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0003", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.8"},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0004", Status: feed.DistroOpen},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0005", Status: feed.DistroIgnored},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0006", Status: feed.DistroOpen},
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0099", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.9"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out2.Bulk {
		t.Errorf("small daily update Bulk = true, want false")
	}
	loudEvs := w.drain()
	if len(loudEvs) != 1 || strings.Contains(loudEvs[0], "new_data") || !strings.Contains(loudEvs[0], "CVE-2999-0099") {
		t.Errorf("daily update events = %q, want one loud vuln.new for CVE-2999-0099", loudEvs)
	}
}

// BenchmarkIntegrationDistroRecount500k measures how long a full recount takes on made-up data
// with 500,000 existing matches (5,000 devices x 100 OpenSSH CVEs) when distro fixes arrive.
func BenchmarkIntegrationDistroRecount500k(b *testing.B) {
	w := worldOn(b, dbtest.New(b))
	const (
		numCVEs    = 100
		numDevices = 5000 // 5,000 * 100 = 500,000 matches
	)
	// Load 100 invented OpenSSH CVEs.
	cves := make([]feed.CVE, numCVEs)
	for i := range numCVEs {
		cves[i] = w.sshCVE(fmt.Sprintf("CVE-2999-%04d", i+1), "9.8", "high", false)
	}
	w.load(cves...)

	// Bulk-seed 5,000 devices, bindings, active_services, vuln_device_products, and 500,000 vuln_matches.
	tx, err := w.pool.Begin(w.ctx)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = tx.Rollback(w.ctx) }()
	devRows := make([][]any, numDevices)
	addrRows := make([][]any, numDevices)
	bindRows := make([][]any, numDevices)
	enrRows := make([][]any, numDevices)
	svcRows := make([][]any, numDevices)
	prodRows := make([][]any, numDevices)
	banners := []string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u5",
	}
	osNames := []string{"Ubuntu", "Debian"}
	vers := []string{"9.6p1", "9.2p1"}
	cpes := [][]string{
		{"cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"},
		{"cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*"},
	}
	for i := range numDevices {
		id := fmt.Sprintf("bench-%05d", i)
		ip := fmt.Sprintf("10.200.%d.%d", (i/250)+1, (i%250)+1)
		k := i % 2
		devRows[i] = []any{"acme", id, int64(1), "mac", "active", w.now, false, w.now, w.now, w.now}
		addrRows[i] = []any{"acme", "lan", ip, int64(1)}
		bindRows[i] = []any{"acme", id + "-1", "lan", ip, id, int64(1), w.now, w.now, 30 * time.Minute}
		enrRows[i] = []any{"acme", "lan", ip, int64(1), w.long(), w.long(), w.long()}
		svcRows[i] = []any{"acme", "lan", ip, "tcp", 22, int64(1), id, "ssh", "OpenSSH", vers[k], osNames[k], cpes[k], banners[k], []byte{}, "w1", w.now, w.now, w.now}
		prodRows[i] = []any{"acme", id, "openbsd", "openssh"}
	}
	copyAll := func(table string, cols []string, rows [][]any) {
		if _, err := tx.CopyFrom(w.ctx, pgx.Identifier{table}, cols, pgx.CopyFromRows(rows)); err != nil {
			b.Fatalf("copy %s: %v", table, err)
		}
	}
	copyAll("devices", []string{"org_id", "device_id", "version", "kind", "status", "status_at", "randomized", "first_seen", "last_seen", "indexed_last_seen"}, devRows)
	copyAll("addresses", []string{"org_id", "address_space_id", "ip", "generation"}, addrRows)
	copyAll("bindings", []string{"org_id", "binding_id", "address_space_id", "ip", "device_id", "generation", "opened_at", "last_observed", "source_interval"}, bindRows)
	copyAll("enriched_addresses", []string{"org_id", "address_space_id", "ip", "generation", "job_issued_at", "first_looked_at", "looked_at"}, enrRows)
	copyAll("active_services", []string{"org_id", "address_space_id", "ip", "transport", "port", "generation", "device_id", "protocol", "product", "version", "os", "cpes", "data", "service", "worker_id", "first_seen", "since", "last_seen"}, svcRows)
	copyAll("vuln_device_products", []string{"org_id", "device_id", "vendor", "product"}, prodRows)
	if _, err := tx.Exec(w.ctx, `INSERT INTO vuln_rules (org_id, rules) VALUES ('acme', $1) ON CONFLICT (org_id) DO UPDATE SET rules = EXCLUDED.rules`, match.Rules); err != nil {
		b.Fatal(err)
	}
	// Seed 500,000 existing possible matches (5,000 services x 100 CVEs).
	if _, err := tx.Exec(w.ctx, `
		INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		SELECT s.org_id, s.address_space_id, s.ip, s.transport, s.port, c.cve_id, 'possible', '{packaged}', '', s.cpes[1], '{}', $1, 'nvd'
		FROM active_services s CROSS JOIN vuln_cves c`, w.now); err != nil {
		b.Fatal(err)
	}
	if _, err := tx.Exec(w.ctx, `DELETE FROM vuln_queue; DELETE FROM vuln_news; DELETE FROM outbox`); err != nil {
		b.Fatal(err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		b.Fatal(err)
	}

	var beforeMatches int
	if err := w.pool.QueryRow(w.ctx, `SELECT count(*) FROM vuln_matches`).Scan(&beforeMatches); err != nil {
		b.Fatal(err)
	}
	if beforeMatches != 500_000 {
		b.Fatalf("seeded %d matches, want 500000", beforeMatches)
	}

	// Build distro fixes: 80% repaired, 15% unpatched (likely), 5% ignored (possible).
	ubuEntries := make([]feed.DistroFix, numCVEs)
	debEntries := make([]feed.DistroFix, numCVEs)
	for i := range numCVEs {
		id := fmt.Sprintf("CVE-2999-%04d", i+1)
		switch {
		case i < 80:
			ubuEntries[i] = feed.DistroFix{Release: "noble", Package: "openssh", CVE: id, Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.3"}
			debEntries[i] = feed.DistroFix{Release: "bookworm", Package: "openssh", CVE: id, Status: feed.DistroFixed, FixedVersion: "1:9.2p1-2+deb12u3"}
		case i < 95:
			ubuEntries[i] = feed.DistroFix{Release: "noble", Package: "openssh", CVE: id, Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.8"}
			debEntries[i] = feed.DistroFix{Release: "bookworm", Package: "openssh", CVE: id, Status: feed.DistroFixed, FixedVersion: "1:9.2p1-2+deb12u10"}
		default:
			ubuEntries[i] = feed.DistroFix{Release: "noble", Package: "openssh", CVE: id, Status: feed.DistroIgnored}
			debEntries[i] = feed.DistroFix{Release: "bookworm", Package: "openssh", CVE: id, Status: feed.DistroIgnored}
		}
	}

	b.ResetTimer()
	start := time.Now()
	w.step(time.Hour)
	if _, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{Distro: catalog.Ubuntu, Version: `"v1"`, AsOf: w.now, License: feed.UbuntuLicense, Entries: ubuEntries}); err != nil {
		b.Fatal(err)
	}
	if _, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{Distro: catalog.Debian, Version: `"v1"`, AsOf: w.now, Entries: debEntries}); err != nil {
		b.Fatal(err)
	}
	appliedAt := time.Since(start)
	processed := 0
	for {
		n, err := w.e.Step(w.ctx, 50)
		if err != nil {
			b.Fatal(err)
		}
		processed += n
		if n == 0 {
			break
		}
	}
	total := time.Since(start)
	b.StopTimer()

	var afterLikely, afterPossible int
	if err := w.pool.QueryRow(w.ctx, `SELECT count(*) FILTER (WHERE confidence = 'likely'), count(*) FILTER (WHERE confidence = 'possible') FROM vuln_matches`).Scan(&afterLikely, &afterPossible); err != nil {
		b.Fatal(err)
	}
	b.Logf("500k recount: apply=%s total=%s devices=%d matches_before=%d likely_after=%d possible_after=%d",
		appliedAt.Round(time.Millisecond), total.Round(time.Millisecond), processed, beforeMatches, afterLikely, afterPossible)
	if afterLikely != 75_000 || afterPossible != 25_000 {
		b.Fatalf("after recount: likely=%d possible=%d, want 75000 and 25000", afterLikely, afterPossible)
	}
}
