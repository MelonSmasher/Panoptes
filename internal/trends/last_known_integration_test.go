//go:build integration

package trends

import (
	"testing"
	"time"
)

func TestIntegrationTrendsLastKnownVulns(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.vulns.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		VALUES ('CVE-2026-0001', $1, $1, 'Analyzed', 'Critical KEV', '3.1', 9.8, 'v', 'critical', '{}', '{}', '[]', ''),
		       ('CVE-2026-0002', $1, $1, 'Analyzed', 'Medium', '3.1', 5.0, 'v', 'medium', '{}', '{}', '[]', '')`, w.now); err != nil {
		t.Fatal(err)
	}
	if _, err := w.vulns.Exec(t.Context(), `INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2026-0001', 'Example', '2026-05-06', 'Update', true)`); err != nil {
		t.Fatal(err)
	}

	// Device "moved" has BOTH active_services/vuln_matches AND active_device_vulns (carryOver, in_use=true),
	// verifying no double-counting, plus a service that was only found the next day and must NOT leak onto w.day.
	// All matches are from after that day, as they are when a day is counted again after an upgrade.
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'moved', 1, 'mac', 'active', $1, false, $1, $1, $1)`, w.now.Add(-time.Hour))
	w.exec(`INSERT INTO device_days (org_id, device_id, day) VALUES ('acme', 'moved', $1::date)`, w.day.Start())
	w.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', '192.0.2.10', 1)`)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', 'b1', 'lan', '192.0.2.10', 'moved', 1, $1, $1, '30 minutes')`, w.now)
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os, data, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 1, 'moved', 'ssh', 'OpenSSH', '9.6', '{}', '', '', '', 'w1', $1, $1, $1)`, w.now.Add(-time.Hour))
	w.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 22, 'CVE-2026-0001', 'likely', '{}', '', '', '{}', $1, 'nvd')`, w.now)
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ('acme', 'moved', 'lan', 4, $1, false, ARRAY['192.0.2.10'::inet], true)`, w.now.Add(-2*time.Hour))
	w.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, first_seen, since, last_seen)
		VALUES ('acme', 'moved', 'lan', 4, '192.0.2.10', 'tcp', 22, $1, $1, $1), ('acme', 'moved', 'lan', 4, '192.0.2.10', 'tcp', 80, $2, $2, $2)`, w.now.Add(-2*time.Hour), (w.day + 1).Start().Add(time.Hour))
	w.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, address_space_id, ip, transport, port, product, version, evidence, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'moved', 'lan 192.0.2.10 tcp 22', 'CVE-2026-0001', 'last_service', 'lan', '192.0.2.10', 'tcp', 22, 'OpenSSH', '9.6', 'SSH-2.0-OpenSSH_9.6', 'scan', 'likely', '{}', '', 'cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*', '{}', $1, 'nvd'),
		       ('acme', 'moved', 'lan 192.0.2.10 tcp 80', 'CVE-2026-0002', 'last_service', 'lan', '192.0.2.10', 'tcp', 80, 'nginx', '1.24', '', 'scan', 'likely', '{}', '', '', '{}', $1, 'nvd')`,
		(w.day + 1).Start().Add(2*time.Hour))

	got, err := countInventory(t.Context(), w.pool, "acme", w.day, (w.day + 2).Start())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int64{}
	for _, c := range got["vulnerability"].list {
		seen[c.Value] = c.Devices
	}
	if seen["critical"] != 1 || seen["kev"] != 1 {
		t.Errorf("trends vulnerability critical/kev = %v, want critical=1 kev=1", seen)
	}
	if seen["medium"] != 0 {
		t.Errorf("trends back-counting leaked next-day last_service match: medium=%d", seen["medium"])
	}
}
