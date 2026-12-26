//go:build integration

package indexer

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// TestIntegrationLastKnownIndexerMeasureScale measures EXPLAIN (ANALYZE, BUFFERS) on one 250-device
// page and compares Page + Project at 5,000 vs 10,000 devices with 30 CVEs/device, merged aliases,
// and suppressions to verify linear scaling (not O(N^2)).
func TestIntegrationLastKnownIndexerMeasureScale(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") != "1" {
		t.Skip("set PANOPTES_MEASURE=1 to run")
	}
	dur5k := measureIndexerScale(t, 5000, 30, true)
	dur10k := measureIndexerScale(t, 10000, 30, false)
	ratio := float64(dur10k) / float64(max(dur5k, time.Millisecond))
	t.Logf("MEASURE_SCALE_30CVE: 5000=%s 10000=%s ratio=%.2fx", dur5k.Round(time.Millisecond), dur10k.Round(time.Millisecond), ratio)
	if ratio > 3.0 {
		t.Errorf("expected linear scaling from 5,000 to 10,000 devices, got %.2fx (%s -> %s)", ratio, dur5k, dur10k)
	}
}

func measureIndexerScale(t *testing.T, nDevices, nCVEs int, logExplain bool) time.Duration {
	t.Helper()
	d := dbtest.New(t)
	// The page before Analyze should see the same empty statistics on every run. A background
	// analyze halfway through loading the fixture can otherwise mask a scan of the whole inventory.
	if logExplain {
		for _, table := range []string{"devices", "bindings", "device_aliases", "device_last_scans", "active_services"} {
			if _, err := d.Owner(t).Exec(t.Context(), `ALTER TABLE `+table+` SET (autovacuum_enabled = false)`); err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	pub := d.Vulndata(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pub.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'u1', 'admin', '$argon2id$x')`)
	exec(`INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		SELECT 'CVE-2026-' || lpad(c::text, 4, '0'), $1, $1, 'Analyzed', 'Sample CVE', '3.1',
			CASE WHEN c = 1 THEN 9.8 ELSE 7.5 END, 'v', CASE WHEN c = 1 THEN 'critical' ELSE 'high' END,
			'{}', '{}', '[]', ''
		FROM generate_series(1, $2) c`, now, nCVEs)
	exec(`INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2026-0001', 'Example', '2026-05-06', 'Update', true)`)

	half := nDevices / 2
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', CASE WHEN i <= $2 THEN 'active' ELSE 'stale' END, $1, false, $1, $1, $1
		FROM generate_series(1, $3) i`, now, half, nDevices)
	// Seed 5% merged aliases so alias lookups are exercised realistically.
	nAliases := nDevices / 20
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
		SELECT 'acme', 'a' || i, 1, 'provisional', 'merged', $1, false, $1, $1, $1, 'd' || i
		FROM generate_series(1, $2) i`, now, nAliases)
	exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at)
		SELECT 'acme', 'a' || i, 'd' || i, $1 FROM generate_series(1, $2) i`, now, nAliases)
	exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation)
		SELECT 'acme', 'lan', ('198.18.0.0'::inet + i), 1 FROM generate_series(1, $1) i`, half)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', 'b' || i, 'lan', ('198.18.0.0'::inet + i), 'd' || i, 1, $1::timestamptz - interval '1 hour', $1, '30 minutes'
		FROM generate_series(1, $2) i`, now, half)
	exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		SELECT 'acme', 'd' || i, 'lan', 4, $1, false, ARRAY[('198.18.0.0'::inet + i)], true
		FROM generate_series(1, $2) i`, now, nDevices)
	exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os, data, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', ('198.18.0.0'::inet + i), 'tcp', p.port, 1, 'd' || i, p.proto, p.prod, p.ver, '{}', '', '', '', 'w1', $1, $1, $1
		FROM generate_series(1, $2) i
		CROSS JOIN (VALUES (22, 'ssh', 'openssh', '9.6'), (443, 'http', 'nginx', '1.24.0')) AS p (port, proto, prod, ver)`, now, half)
	exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		SELECT 'acme', 'lan', ('198.18.0.0'::inet + i), 'tcp', CASE WHEN c % 2 = 1 THEN 22 ELSE 443 END,
			'CVE-2026-' || lpad(c::text, 4, '0'), 'likely', '{}', '', '', '{}', $1, 'nvd'
		FROM generate_series(1, $2) i, generate_series(1, $3) c`, now, half, nCVEs)
	exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, address_space_id, ip, transport, port, product, version, evidence, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		SELECT 'acme', 'd' || i,
			'lan ' || host('198.18.0.0'::inet + i) || ' tcp ' || CASE WHEN c % 2 = 1 THEN '22' ELSE '443' END,
			'CVE-2026-' || lpad(c::text, 4, '0'), 'last_service', 'lan', ('198.18.0.0'::inet + i), 'tcp',
			CASE WHEN c % 2 = 1 THEN 22 ELSE 443 END,
			CASE WHEN c % 2 = 1 THEN 'openssh' ELSE 'nginx' END, '9.6', '', 'scan', 'likely', '{}', '', '', '{}', $1, 'nvd'
		FROM generate_series(1, $2) i, generate_series(1, $3) c`, now, nDevices, nCVEs)
	// Seed suppressions on 10% of devices.
	exec(`INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, port, reason, note, created_by, created_at)
		SELECT 'acme', 'sup-' || i, 'd' || i, 'CVE-2026-0002', 443, 'accepted', '', 'u1', $1
		FROM generate_series(1, $2) i WHERE i % 10 = 0`, now, nDevices)

	if logExplain {
		orgs, ids := make([]string, 250), make([]string, 250)
		for i := range 250 {
			orgs[i] = "acme"
			ids[i] = fmt.Sprintf("d%d", half+1+i)
		}
		// Before the first statistics arrive, the planner can read every device for every key on the page.
		// Even with 30 matches per device, the work for this page should be well below one full scan per key.
		work := dbtest.Work(t, d.App, unlimited(deviceVulnsSQL), orgs, ids)
		t.Logf("MEASURE_PAGE_WORK: %d rows across all plan steps", work)
		if work > len(ids)*nDevices/2 {
			t.Errorf("one page touched %d rows across the plan for %d keys in %d devices", work, len(ids), nDevices)
		}
		rows, err := d.App.Query(t.Context(), "EXPLAIN (ANALYZE, BUFFERS) "+unlimited(deviceVulnsSQL), orgs, ids)
		if err != nil {
			t.Fatalf("EXPLAIN deviceVulnsSQL: %v", err)
		}
		var plan []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, line)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		t.Logf("EXPLAIN_DEVICE_VULNS_PAGE_250:\n%s", strings.Join(plan, "\n"))
	}

	// Compare both inventory sizes with up-to-date statistics.
	d.Analyze(t)
	t0 := time.Now()
	var counting int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM device_last_scans_now WHERE org_id = 'acme' AND in_use`).Scan(&counting); err != nil {
		t.Fatal(err)
	}
	t.Logf("MEASURE_INDEXER_%d: which of them count=%s (%d)", nDevices, time.Since(t0).Round(time.Millisecond), counting)

	t0 = time.Now()
	src := NewPostgres(d.App)
	var after Key
	projected, maxNestedSeen, totalVulns, suppressed := 0, 0, 0, 0
	for {
		devs, err := src.Page(t.Context(), after, 250)
		if err != nil {
			t.Fatal(err)
		}
		if len(devs) == 0 {
			break
		}
		for _, dev := range devs {
			if strings.HasPrefix(dev.DeviceID, "a") {
				continue
			}
			doc := Project(dev)
			projected++
			n := len(doc.Bindings) + len(doc.Locations) + len(doc.Services) + len(doc.Vulns)
			for _, s := range doc.Services {
				n += len(s.Vulns)
			}
			maxNestedSeen = max(maxNestedSeen, n)
			totalVulns += len(doc.Vulns)
			for _, v := range doc.Vulns {
				if v.Suppressed {
					suppressed++
				}
			}
		}
		after = devs[len(devs)-1].Key
	}
	indexDur := time.Since(t0)
	if suppressed != nDevices/10 {
		t.Fatalf("suppressed %d, want %d", suppressed, nDevices/10)
	}
	if projected != nDevices || totalVulns != nDevices*nCVEs {
		t.Fatalf("n=%d: projected=%d (want %d), totalVulns=%d (want %d)", nDevices, projected, nDevices, totalVulns, nDevices*nCVEs)
	}
	movedDevs, err := src.Devices(t.Context(), []Key{{OrgID: "acme", DeviceID: fmt.Sprintf("d%d", half+10)}})
	if err != nil || len(movedDevs) != 1 {
		t.Fatalf("load moved: %v %d", err, len(movedDevs))
	}
	movedDoc := Project(movedDevs[0])
	if !movedDoc.HasVuln || movedDoc.WorstVuln == nil || movedDoc.WorstVuln.ID != "CVE-2026-0001" || len(movedDoc.Vulns) != nCVEs || len(movedDoc.Services) != 0 {
		t.Fatalf("moved doc: has_vuln=%v worst=%+v vulns=%d services=%d", movedDoc.HasVuln, movedDoc.WorstVuln, len(movedDoc.Vulns), len(movedDoc.Services))
	}
	activeDevs, err := src.Devices(t.Context(), []Key{{OrgID: "acme", DeviceID: "d1"}})
	if err != nil || len(activeDevs) != 1 {
		t.Fatalf("load d1: %v %d", err, len(activeDevs))
	}
	activeDoc := Project(activeDevs[0])
	if len(activeDoc.Vulns) != nCVEs {
		t.Fatalf("active doc d1 top-level vulns=%d want %d", len(activeDoc.Vulns), nCVEs)
	}
	if !slices.ContainsFunc(activeDoc.Vulns, func(v Vulnerability) bool { return v.ID == "CVE-2026-0001" && v.KEV }) {
		t.Fatalf("active doc d1 missing CVE-2026-0001 KEV")
	}
	t.Logf("MEASURE_INDEXER_%d_%dCVE: index_page_project=%s max_nested=%d projected=%d", nDevices, nCVEs, indexDur.Round(time.Millisecond), maxNestedSeen, projected)
	return indexDur
}
