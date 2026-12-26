//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// What a device runs itself has vulnerabilities without an address and a port. The page says how that's known.
func TestIntegrationVulnerabilitiesOfTheSystem(t *testing.T) {
	t.Parallel()
	f, _ := vulnerable(t)
	f.device("acme", "switch", "active")
	f.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, product, version, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at)
		VALUES ('acme', 'switch', 'system', 'CVE-2024-0002', 'system', 'ExtremeXOS', '30.7.1.1', 'snmp', 'likely', '{}', '', 'cpe:2.3:o:extremenetworks:exos:30.7.1.1:*:*:*:*:*:*:*',
			'{"vulnerable": true, "criteria": "cpe:2.3:o:extremenetworks:exos:*:*:*:*:*:*:*:*", "versionEndExcluding": "30.7.2"}', $1)`, noon)
	api := f.as("acme-admin").vulnerabilities()
	list := func() *apiv1.ListDeviceVulnerabilitiesResponse {
		t.Helper()
		resp, err := api.ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "switch"}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	got := list()
	if sum(got) != "CVE-2024-0002 0" || got.GetCounts().GetLikely() != 1 || len(got.GetExploitedPorts()) != 0 || len(got.GetVulnerabilities()[0].GetOpenPorts()) != 0 {
		t.Fatalf("the switch has %v", got)
	}
	m := got.GetVulnerabilities()[0].GetMatches()[0]
	if m.GetSystemSource() != "snmp" || m.GetProduct() != "ExtremeXOS" || m.GetVersion() != "30.7.1.1" || m.GetIp() != "" || m.GetTransport() != "" || m.GetEvidence() != "" || m.GetCriterion() != "before 30.7.2" {
		t.Errorf("its match is %v", m)
	}
	if m.GetNotice() != nil {
		t.Errorf("nobody has read a notice about it, and it has %v", m.GetNotice())
	}
	overview, err := api.GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
	if err != nil || overview.Msg.GetDevicesWithKev() != 2 {
		t.Errorf("%d devices have an exploited one, want d1 and the switch; %v", overview.Msg.GetDevicesWithKev(), err)
	}
	if _, err := api.SuppressVulnerability(t.Context(), connect.NewRequest(&apiv1.SuppressVulnerabilityRequest{DeviceId: "switch", CveId: "CVE-2024-0002", Reason: apiv1.SuppressionReason_SUPPRESSION_REASON_ACCEPTED})); err != nil {
		t.Fatal(err)
	}
	if got := list(); sum(got) != "CVE-2024-0002 0-" || got.GetCounts().GetSuppressed() != 1 {
		t.Errorf("once it's suppressed, it has %v", got)
	}

	resp, err := api.ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range resp.Msg.GetVulnerabilities() {
		for _, m := range v.GetMatches() {
			if m.GetSystemSource() != "" {
				t.Errorf("a service counts as the system: %v", m)
			}
		}
	}
}

// QNAP has stopped with a branch, so nothing is known about its last build. That's no good news, and the answer says so.
func TestIntegrationABranchThatHasEnded(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	f.device("acme", "nas", "active")
	for n := range 12 {
		cve := fmt.Sprintf("CVE-2025-1%03d", n)
		affected := fmt.Sprintf(`[{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:o:qnap:qts:*:*:*:*:*:*:*:*", "versionStartIncluding": "9.2", "versionEndExcluding": "9.2.1.%d"}]}]}]`, 7700+n)
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, vendor_configurations, match_hash)
			SELECT $1, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, '[]', $2, '' FROM vuln_cves WHERE cve_id = 'CVE-2024-0002'`, cve, affected); err != nil {
			t.Fatal(err)
		}
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('qnap', 'qts', $1)`, cve); err != nil {
			t.Fatal(err)
		}
	}
	for version, want := range map[string]string{"9.1.9.7654": "QTS 9.1.9.7654: 0 likely, from 9.2 on", "9.2.1.7711": ""} {
		f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, version, confidence, probably, clue, rule, reasons) VALUES ('acme', 'nas', 'os', 'qts', $1, 0.95, false, 'units', '', '[]')
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET version = EXCLUDED.version`, version)
		resp, err := f.as("acme-admin").vulnerabilities().ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "nas"}))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, r := range resp.Msg.GetRepairs() {
			got += fmt.Sprintf("%s %s: %d likely, from %s on", r.GetProduct(), r.GetVersion(), r.GetVulnerabilities(), r.GetOldestCounted())
		}
		if got != want {
			t.Errorf("with %s, the answer says %q, want %q", version, got, want)
		}
	}
}

// Extreme's notices say which versions are vulnerable, and about others that they're repaired, if FIPS mode is on. Nobody may read the
// limits of those as vulnerable versions, and update instead of turning it on.
func TestIntegrationWhatAMakersNoticeSays(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	f.device("acme", "switch", "active")
	const version = "16.2.5.4-patch1-20"
	const name = "cpe:2.3:o:extremenetworks:exos:" + version + ":*:*:*:*:*:*:*"
	const before227 = `[{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:o:extremenetworks:exos:*:*:*:*:*:*:*:*", "versionEndExcluding": "22.7"}]}]}]`
	s := match.New(match.Service{CPEs: []string{name}})
	has := func(cve, cpe string, by match.Software) {
		t.Helper()
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
			SELECT $1, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, $2, '' FROM vuln_cves WHERE cve_id = 'CVE-2024-0002'`, cve, before227); err != nil {
			t.Fatal(err)
		}
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('extremenetworks', 'exos', $1)`, cve); err != nil {
			t.Fatal(err)
		}
		var nvd []match.Configuration
		if err := json.Unmarshal([]byte(before227), &nvd); err != nil {
			t.Fatal(err)
		}
		m, ok := by.Consider(cve, nvd, nil)
		caveats := []string{}
		for _, c := range m.Caveats {
			caveats = append(caveats, string(c))
		}
		criterion, err := json.Marshal(m.Criterion)
		if !ok || err != nil {
			t.Fatalf("%s: %+v, %v", cve, m, err)
		}
		f.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, product, version, source_clue, confidence, caveats, platform, cpe, criterion, source, first_matched_at)
			VALUES ('acme', 'switch', 'system', $1, 'system', 'ExtremeXOS', $2, 'snmp', $3, $4, '', $5, $6, $7, $8)`, cve, version, string(m.Confidence), caveats, cpe, criterion, string(m.Source), noon)
	}
	has("CVE-2017-14327", name, s) // the notes of 16.2.5: "You must enable FIPS for this fix to take effect."
	has("CVE-2023-43118", name, s) // only repaired from 22.7.5.1-patch1-6 on, and not a word about 16.2
	const newer = "cpe:2.3:o:extremenetworks:exos:22.7.1.2:*:*:*:*:*:*:*"
	has("CVE-2023-43119", newer, match.New(match.Service{CPEs: []string{newer}}))

	resp, err := f.as("acme-admin").vulnerabilities().ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "switch"}))
	if err != nil {
		t.Fatal(err)
	}
	// The one that's likely is repaired where the notice says so, and not in 22.7, as the NVD has it.
	if r := resp.Msg.GetRepairs(); len(r) != 1 || r[0].GetProduct() != "ExtremeXOS" || r[0].GetAtLeast() != "22.7.5.1-patch1-6" || r[0].GetLater() || r[0].GetVulnerabilities() != 1 || len(r[0].GetPorts()) != 0 {
		t.Errorf("what to update is %v", r)
	}
	got := map[string]string{}
	for _, v := range resp.Msg.GetVulnerabilities() {
		m := v.GetMatches()[0]
		if n := m.GetNotice(); n.GetBy() != "Extreme" || n.GetUrl() == "" {
			t.Errorf("%s has no notice: %v", v.GetCveId(), m)
		}
		got[v.GetCveId()] = m.GetNotice().GetVersions()
		if v.GetCveId() == "CVE-2017-14327" && (len(m.GetCaveats()) != 1 || m.GetCaveats()[0] != caveatText(match.FIPS)) {
			t.Errorf("it says nothing about FIPS mode: %q", m.GetCaveats())
		}
	}
	for cve, want := range map[string]string{"CVE-2017-14327": "", "CVE-2023-43118": "", "CVE-2023-43119": "from 22.7 before 22.7.5.1-patch1-6"} {
		if is, ok := got[cve]; !ok || is != want {
			t.Errorf("%s is vulnerable %q by the notice, want %q (%t)", cve, is, want, ok)
		}
	}
}

// The NVD had the repaired versions of Grafana as the affected ones. As long as it does, the page says that it goes by Grafana's notice, and
// once the NVD has put that right, it doesn't any more.
func TestIntegrationANoticeThatHasServed(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	f.device("acme", "dashboards", "active")
	const cve, name = "CVE-2026-27880", "cpe:2.3:a:grafana:grafana:12.2.1:*:*:*:*:*:*:*"
	ranges := func(ends ...string) (criteria []match.Criterion) {
		for i := 0; i < len(ends); i += 2 {
			criteria = append(criteria, match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", StartIncluding: ends[i], EndExcluding: ends[i+1]})
		}
		return criteria
	}
	says := func(criteria []match.Criterion) string {
		b, err := json.Marshal([]match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: criteria}}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		SELECT $1, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, $2, '' FROM vuln_cves WHERE cve_id = 'CVE-2024-0002'`,
		cve, says(ranges("12.1.10", "12.2.0", "12.2.8", "12.3.0", "12.3.6", "12.4.0"))); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, product, version, source_clue, confidence, caveats, platform, cpe, criterion, source, first_matched_at)
		VALUES ('acme', 'dashboards', 'system', $1, 'system', 'Grafana', '12.2.1', 'snmp', 'likely', '{}', '', $2, '{"vulnerable": true}', 'vendor', $3)`, cve, name, noon)
	link := func() string {
		t.Helper()
		resp, err := f.as("acme-admin").vulnerabilities().ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "dashboards"}))
		if err != nil || len(resp.Msg.GetVulnerabilities()) != 1 {
			t.Fatalf("it has %v (%v), want one", resp, err)
		}
		return resp.Msg.GetVulnerabilities()[0].GetMatches()[0].GetNotice().GetUrl()
	}
	if got := link(); got != "https://grafana.com/security/security-advisories/cve-2026-27880/" {
		t.Errorf("the notice is at %q", got)
	}
	if _, err := public.Exec(t.Context(), `UPDATE vuln_cves SET configurations = $2 WHERE cve_id = $1`, cve, says(ranges("12.1.0", "12.1.10", "12.2.0", "12.2.8", "12.3.0", "12.3.6", "12.4.0", "12.4.2"))); err != nil {
		t.Fatal(err)
	}
	if got := link(); got != "" {
		t.Errorf("the NVD has put it right, and the notice is still at %q", got)
	}
}
