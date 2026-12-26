//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

func TestIntegrationLastKnownVulnsConsumers(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	public := d.Vulndata(t)
	write := func(sql string, args ...any) {
		t.Helper()
		if _, err := public.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	write(`INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		VALUES ('CVE-2026-0001', $1, $1, 'Analyzed', 'Critical KEV', '3.1', 9.8, 'v', 'critical', '{CWE-79}', '{https://example.com/}', '[]', ''),
		       ('CVE-2026-0002', $1, $1, 'Analyzed', 'High', '3.1', 7.5, 'v', 'high', '{CWE-79}', '{https://example.com/}', '[]', '')`, noon)
	write(`INSERT INTO vuln_kev (cve_id, name, added_on, due_on, action, ransomware) VALUES ('CVE-2026-0001', 'Example', '2026-05-06', NULL, 'Update', true)`)
	write(`INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('example', 'openssh', 'CVE-2026-0001'), ('example', 'nginx', 'CVE-2026-0002')`)

	// Device "moved" has NO active_services (old IP 192.0.2.10 reused), an open unscanned IPv4 binding at
	// 192.0.2.20 AND an open clean IPv6 binding at 2001:db8::20 in 'lan', plus an IPv4 last_service KEV match.
	f.device("acme", "moved", "active")
	f.bind("acme", "moved", "lan", "192.0.2.20", noon, "", time.Time{})
	f.bind("acme", "moved", "lan", "2001:db8::20", noon, "", time.Time{})
	f.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ('acme', 'moved', 'lan', 4, $1, false, ARRAY['192.0.2.10'::inet], true)`, noon.Add(-time.Hour))
	f.exec(`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'moved', 'lan', 4, '192.0.2.10', 'tcp', 22, 'ssh', 'OpenSSH', '9.6', ARRAY['cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*'], '', 'SSH-2.0-OpenSSH_9.6', 'w1', $1, $1, $1)`, noon.Add(-time.Hour))
	f.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, address_space_id, ip, transport, port, product, version, evidence, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'moved', 'lan 192.0.2.10 tcp 22', 'CVE-2026-0001', 'last_service', 'lan', '192.0.2.10', 'tcp', 22, 'OpenSSH', '9.6', 'SSH-2.0-OpenSSH_9.6', 'scan', 'likely', '{}', '', 'cpe:2.3:a:example:openssh:9.6:*:*:*:*:*:*:*', '{"vulnerable": true, "criteria": "cpe:2.3:a:example:openssh:*:*:*:*:*:*:*:*"}', $1, 'nvd')`, noon)

	// Device "both" exercises mutual exclusion with BOTH vuln_matches and vuln_device_matches populated
	// (carryOver: returned at 192.0.2.30 with opened_at > scanned_at, so in_use=true must hide vuln_matches).
	f.device("acme", "both", "active")
	f.bind("acme", "both", "lan", "192.0.2.30", noon, "", time.Time{})
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.30', 'tcp', 443, 1, 'both', 'nginx', '1.24.0', '', 'w1', $1, $1, $1)`, noon.Add(-2*time.Hour))
	f.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'lan', '192.0.2.30', 'tcp', 443, 'CVE-2026-0002', 'likely', '{}', '', 'cpe:2.3:a:example:nginx:1.24.0:*:*:*:*:*:*:*', '{}', $1, 'nvd')`, noon)
	f.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ('acme', 'both', 'lan', 4, $1, false, ARRAY['192.0.2.30'::inet], true)`, noon.Add(-time.Hour))
	f.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, address_space_id, ip, transport, port, product, version, evidence, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
		VALUES ('acme', 'both', 'lan 192.0.2.30 tcp 443', 'CVE-2026-0002', 'last_service', 'lan', '192.0.2.30', 'tcp', 443, 'nginx', '1.24.0', 'nginx/1.24.0', 'scan', 'likely', '{}', '', 'cpe:2.3:a:example:nginx:1.24.0:*:*:*:*:*:*:*', '{"vulnerable": true, "criteria": "cpe:2.3:a:example:nginx:*:*:*:*:*:*:*:*"}', $1, 'nvd')`, noon)

	admin := f.as("acme-admin")

	// 1. GetVulnerabilityOverview counts moved once for KEV/critical, and does not double-count both.
	ov, err := admin.vulnerabilities().GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if ov.Msg.GetDevicesWithKev() != 1 || ov.Msg.GetDevicesWithCritical() != 1 {
		t.Fatalf("overview: kev=%d critical=%d, want 1 and 1", ov.Msg.GetDevicesWithKev(), ov.Msg.GetDevicesWithCritical())
	}

	// 2. ListDeviceVulnerabilities shows moved's match with evidence, and counts both's CVE once (no double-count).
	list, err := admin.vulnerabilities().ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "moved"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := sum(list.Msg); got != "CVE-2026-0001 22" {
		t.Fatalf("ListDeviceVulnerabilities(moved) = %q, want %q", got, "CVE-2026-0001 22")
	}
	if !slices.Equal(list.Msg.GetExploitedPorts(), []uint32{22}) {
		t.Fatalf("ExploitedPorts = %v, want [22]", list.Msg.GetExploitedPorts())
	}
	m := list.Msg.GetVulnerabilities()[0].GetMatches()[0]
	if m.GetProduct() != "OpenSSH" || m.GetVersion() != "9.6" || m.GetEvidence() != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("match details = %+v", m)
	}
	// What to update is asked of the same matches, and there are none of a live service here.
	if r := list.Msg.GetRepairs(); len(r) != 1 || r[0].GetProduct() != "OpenSSH" || r[0].GetVersion() != "9.6" || r[0].GetVulnerabilities() != 1 || r[0].GetExploited() != 1 || !slices.Equal(r[0].GetPorts(), []uint32{22}) {
		t.Fatalf("what to update on a device that has moved = %+v", r)
	}
	bothList, err := admin.vulnerabilities().ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "both"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(bothList.Msg.GetVulnerabilities()) != 1 || len(bothList.Msg.GetVulnerabilities()[0].GetMatches()) != 1 {
		t.Fatalf("carryOver device 'both' double-counted matches: %+v", bothList.Msg.GetVulnerabilities())
	}
	if r := bothList.Msg.GetRepairs(); len(r) != 1 || r[0].GetProduct() != "nginx" || r[0].GetVulnerabilities() != 1 {
		t.Fatalf("what to update on 'both' = %+v", r)
	}

	// 3. askedHits returns the device-level match for moved, and counts both once (Likely == 1, not 2).
	hits := []*apiv1.Hit{{DeviceId: "moved"}, {DeviceId: "both"}}
	if err := f.srv.askedHits(t.Context(), "acme", query.Parse("vuln:CVE-2026-0001,CVE-2026-0002", query.Options{Phase: 7}), hits); err != nil {
		t.Fatal(err)
	}
	if len(hits[0].GetAskedVulnerabilities()) != 1 || hits[0].GetAskedVulnerabilities()[0].GetLikely() != 1 {
		t.Fatalf("askedHits(moved) = %+v", hits[0].GetAskedVulnerabilities())
	}
	if len(hits[1].GetAskedVulnerabilities()) != 1 || hits[1].GetAskedVulnerabilities()[0].GetLikely() != 1 {
		t.Fatalf("askedHits(both) double-counted = %+v", hits[1].GetAskedVulnerabilities())
	}

	// 4. addressVulns includes moved in 'lan' IPv4, isolates 'lab', AND isolates 'lan' IPv6 (no cross-family leak).
	lanVulns, err := f.srv.addressVulns(t.Context(), "acme", []holder{{request: 0, space: indexer.Ref{ID: "lan"}, deviceID: "moved", generation: 1}}, []string{"192.0.2.20"})
	if err != nil {
		t.Fatal(err)
	}
	if len(lanVulns) != 1 || len(lanVulns[0]) != 1 || lanVulns[0][0].ID != "CVE-2026-0001" || !slices.Equal(lanVulns[0][0].Ports, []int{22}) {
		t.Fatalf("addressVulns(lan v4) = %+v", lanVulns)
	}
	v6Vulns, err := f.srv.addressVulns(t.Context(), "acme", []holder{{request: 0, space: indexer.Ref{ID: "lan"}, deviceID: "moved", generation: 1}}, []string{"2001:db8::20"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v6Vulns[0]) != 0 {
		t.Fatalf("addressVulns(lan v6) leaked IPv4 last_service vuln: %+v", v6Vulns[0])
	}
	labVulns, err := f.srv.addressVulns(t.Context(), "acme", []holder{{request: 0, space: indexer.Ref{ID: "lab"}, deviceID: "moved", generation: 1}}, []string{"198.51.100.20"})
	if err != nil {
		t.Fatal(err)
	}
	if len(labVulns[0]) != 0 {
		t.Fatalf("addressVulns(lab) leaked lan last_service vuln: %+v", labVulns[0])
	}

	// 5. indexer.Postgres DevicesWithin isolates space, and DevicesWithoutVulns returns zero DeviceVulns.
	pg := indexer.NewPostgres(d.App)
	inLab, err := pg.DevicesWithin(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "moved"}}, []string{"lab"})
	if err != nil || len(inLab) != 1 || len(inLab[0].DeviceVulns) != 0 {
		t.Fatalf("DevicesWithin(lab) = %+v err=%v", inLab, err)
	}
	noVulns, err := pg.DevicesWithoutVulns(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "moved"}})
	if err != nil || len(noVulns) != 1 || len(noVulns[0].DeviceVulns) != 0 {
		t.Fatalf("DevicesWithoutVulns = %+v err=%v", noVulns, err)
	}

	// 6. occupancySQL marks IPv4 range wrong (1) via active_device_vulns and leaves IPv6 range clean (0).
	f.ranged("acme", "r4", "lan", "192.0.2.0/24", "eth0")
	f.ranged("acme", "r6", "lan", "2001:db8::/64", "eth0")
	occResp := admin.occupancy()
	wrongByRange := map[string]uint32{}
	for _, r := range occResp.GetRanges() {
		wrongByRange[r.GetRangeId()] = r.GetWrong()
	}
	if wrongByRange["r4"] != 1 || wrongByRange["r6"] != 0 {
		t.Fatalf("occupancy wrong counts = %v, want r4=1 r6=0", wrongByRange)
	}

	// 7. Export keeps "vulns" in notInResults while notInHits omits it; scriptKey hides "vulns" when !vulns
	//    and exposes device-level Vulnerabilities on scriptedHost when vulns=true.
	if slices.Contains(notInResults, "vulns") {
		t.Error("notInResults must keep 'vulns' for exports")
	}
	if !slices.Contains(notInHits, "vulns") {
		t.Error("notInHits must exclude 'vulns' from search hit cards")
	}
	if !slices.Contains((scriptKey{vulns: false}).hidden(), "vulns") {
		t.Error("scriptKey.hidden() without vulns must exclude 'vulns'")
	}
	doc := indexer.Document{
		DeviceID: "moved", Status: "stale", HasVuln: true,
		Vulns: []indexer.Vulnerability{
			{ID: "CVE-2026-0001", Severity: "critical", Confidence: "likely", KEV: true, Suppressed: false},
			{ID: "CVE-2026-0002", Severity: "high", Confidence: "likely", Suppressed: true},
		},
	}
	withVulns := (scriptKey{vulns: true}).describe(doc, "moved")
	if withVulns.Vulnerabilities == nil || len(*withVulns.Vulnerabilities) != 1 || (*withVulns.Vulnerabilities)[0].ID != "CVE-2026-0001" {
		t.Fatalf("scriptKey{vulns:true}.describe Vulnerabilities = %+v", withVulns.Vulnerabilities)
	}
	withoutVulns := (scriptKey{vulns: false}).describe(doc, "moved")
	if withoutVulns.Vulnerabilities != nil {
		t.Fatalf("scriptKey{vulns:false}.describe leaked Vulnerabilities = %+v", withoutVulns.Vulnerabilities)
	}
}
