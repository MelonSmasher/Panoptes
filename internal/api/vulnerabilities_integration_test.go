//go:build integration

package api

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

const (
	accepted      = apiv1.SuppressionReason_SUPPRESSION_REASON_ACCEPTED
	falsePositive = apiv1.SuppressionReason_SUPPRESSION_REASON_FALSE_POSITIVE
)

func (b *browser) vulnerabilities() apiv1connect.VulnerabilityServiceClient {
	return apiv1connect.NewVulnerabilityServiceClient(b, b.f.web.URL)
}

// vulnerable returns an API with two devices that have vulnerabilities. d1 has a web server on two
// ports of 192.0.2.1, and d2 an SSH server on 192.0.2.2. CVE-2024-0001 is critical, and
// CVE-2024-0002 is only medium, but exploited. CVE-2024-0003 is only possible.
func vulnerable(t *testing.T) (*fixture, *pgxpool.Pool) {
	t.Helper()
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
	for i, severity := range []string{"critical", "medium", "high"} {
		write(`INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
			VALUES ($1, $2, $2, 'Analyzed', repeat('x', 2000), '3.1', $3, 'v', $4, '{CWE-79}', '{https://example.com/}', '[]', '')`,
			fmt.Sprintf("CVE-2024-000%d", i+1), noon, 9.8-float32(i), severity)
	}
	write(`INSERT INTO vuln_kev (cve_id, name, added_on, due_on, action, ransomware) VALUES ('CVE-2024-0002', 'Example', '2024-05-06', NULL, 'Update it', true),
		('CVE-2024-9999', 'Unknown to the NVD', '2024-05-06', '2024-05-20', 'Update it', false)`)
	write(`INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('example', 'server', 'CVE-2024-0002')`)
	write(`INSERT INTO vuln_epss (cve_id, score, percentile) VALUES ('CVE-2024-0002', 0.25, 0.75)`)
	write(`UPDATE vuln_sources SET as_of = $1, records = 3, applied_at = $1, tried_at = $1, error = 'busy' WHERE source = 'nvd'`, noon)

	service := func(device, ip string, port int, product, version string) {
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', $1::text::inet, 'tcp', $2, 1, $3, $4, $5, '', 'w1', $6, $6, $6)`, ip, port, device, product, version, noon)
	}
	match := func(ip string, port, cve int, confidence, caveats, platform string) {
		f.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at)
			VALUES ('acme', 'lan', $1::text::inet, 'tcp', $2, $3, $4, $5::text::text[], $6, 'cpe:2.3:a:example:server:1.4:*:*:*:*:*:*:*',
				'{"vulnerable": true, "criteria": "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}', $7)`,
			ip, port, fmt.Sprintf("CVE-2024-000%d", cve), confidence, caveats, platform, noon)
	}
	f.device("acme", "d1", "active")
	f.device("acme", "d2", "active")
	f.merged("acme", "part", "d1")
	f.bind("acme", "d1", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	f.bind("acme", "d2", "lan", "192.0.2.2", noon.Add(-time.Hour), "", time.Time{})
	service("part", "192.0.2.1", 80, "Web", "1.4") // from before the merge
	service("d1", "192.0.2.1", 443, "Web", "1.4")
	service("d2", "192.0.2.2", 22, "SSH", "1.4")
	match("192.0.2.1", 80, 1, "likely", "{}", "")
	match("192.0.2.1", 443, 1, "likely", "{}", "unconfirmed")
	match("192.0.2.1", 443, 2, "likely", "{}", "confirmed")
	match("192.0.2.2", 22, 3, "possible", "{packaged}", "")
	return f, public
}

// sum says what a device has: each CVE, with the ports, and a minus for those that are suppressed.
func sum(r *apiv1.ListDeviceVulnerabilitiesResponse) string {
	var out []string
	for _, v := range r.GetVulnerabilities() {
		s := v.GetCveId()
		for _, m := range v.GetMatches() {
			s += fmt.Sprintf(" %d", m.GetPort())
			if m.GetSuppressionId() != "" {
				s += "-"
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestIntegrationDeviceVulnerabilities(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	api := f.as("acme-member").vulnerabilities()
	list := func(device string) *apiv1.ListDeviceVulnerabilitiesResponse {
		t.Helper()
		resp, err := api.ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: device}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	for _, id := range []string{"d1", "part"} {
		if got, want := sum(list(id)), "CVE-2024-0002 443, CVE-2024-0001 80 443"; got != want { // the exploited one first
			t.Errorf("%s has %q, want %q", id, got, want)
		}
	}
	v := list("d1").GetVulnerabilities()[0]
	if x := v.GetExploited(); x.GetAddedOn() != "2024-05-06" || x.GetDueOn() != "" || !x.GetRansomware() || v.GetEpss() != 0.25 || v.GetCvss().GetVersion() != "3.1" ||
		len(v.GetDescription()) != maxAbout || !slices.Equal(v.GetLinks(), []string{"https://example.com/"}) {
		t.Errorf("the exploited one is %v", v)
	}
	m := v.GetMatches()[0]
	if m.GetConfidence() != apiv1.VulnerabilityConfidence_VULNERABILITY_CONFIDENCE_LIKELY || m.GetPlatform() != apiv1.VulnerabilityPlatform_VULNERABILITY_PLATFORM_CONFIRMED ||
		m.GetCriterion() != "from 1.0 before 2.0" || m.GetIp() != "192.0.2.1" || m.GetAddressSpace().GetId() != "lan" || m.GetProduct() != "Web" {
		t.Errorf("its match is %v", m)
	}
	possible := list("d2").GetVulnerabilities()[0].GetMatches()[0]
	if possible.GetConfidence() != apiv1.VulnerabilityConfidence_VULNERABILITY_CONFIDENCE_POSSIBLE || len(possible.GetCaveats()) != 1 || !strings.Contains(possible.GetCaveats()[0], "comes with the system") {
		t.Errorf("the one of a package is %v", possible)
	}

	// The page quotes what the service says now. Nothing is compared again if only that changes.
	quote := func(port uint32) string {
		t.Helper()
		for _, m := range list("d1").GetVulnerabilities()[1].GetMatches() {
			if m.GetPort() == port {
				return m.GetEvidence()
			}
		}
		return "nothing"
	}
	if got := quote(443); got != "Web 1.4" {
		t.Errorf("without a banner, the evidence is %q", got)
	}
	for _, line := range []string{"Server: x/1.4", "Server: x/1.4 (Example)"} {
		f.exec(`UPDATE active_services SET data = E'HTTP/1.1 200 OK\n' || $1 || E'\nVia: 1.1' WHERE port = 443`, line)
		if got := quote(443); got != line {
			t.Errorf("the service says %q, and the evidence is %q", line, got)
		}
	}
	if got := quote(80); got != "Web 1.4" {
		t.Errorf("the evidence for the other port is %q", got)
	}

	// They don't agree, so both are shown.
	ranges := func(version, end string) string {
		return `[{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:server:` + version + `:*:*:*:*:*:*:*", "versionEndExcluding": "` + end + `"},
			{"vulnerable": true, "criteria": "cpe:2.3:a:example:other:*:*:*:*:*:*:*:*"}]}]}]`
	}
	if _, err := public.Exec(t.Context(), `UPDATE vuln_cves SET configurations = $1, vendor_configurations = $2 WHERE cve_id = 'CVE-2024-0002'`, ranges("*", "2.0"), ranges("1.2", "")); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE vuln_matches SET source = 'nvd', confidence = 'possible', caveats = '{disputed}' WHERE cve_id = 'CVE-2024-0002'`)
	m = list("d1").GetVulnerabilities()[0].GetMatches()[0]
	if !slices.Equal(m.GetNvdVersions(), []string{"before 2.0"}) || !slices.Equal(m.GetVendorVersions(), []string{"1.2"}) ||
		m.GetWitness() != apiv1.VulnerabilityWitness_VULNERABILITY_WITNESS_NVD || !strings.Contains(strings.Join(m.GetCaveats(), ""), "don't agree") {
		t.Errorf("the disputed one is %v", m)
	}

	// It only matters on one system. The page names it, as the NVD has it, and says so once.
	on := func(system string) string {
		return `[{"operator": "AND", "nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}]},
			{"cpeMatch": [{"vulnerable": false, "criteria": "cpe:2.3:o:` + system + `:*:*:*:*:*:*:*:*"}]}]}]`
	}
	if _, err := public.Exec(t.Context(), `UPDATE vuln_cves SET configurations = $1, vendor_configurations = $2 WHERE cve_id = 'CVE-2024-0002'`,
		on("alpinelinux:alpine_linux"), on("linux:linux_kernel")); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE vuln_matches SET source = 'both', confidence = 'possible', caveats = '{packaged,system}', platform = 'unconfirmed' WHERE cve_id = 'CVE-2024-0002'`)
	m = list("d1").GetVulnerabilities()[0].GetMatches()[0]
	if c := m.GetCaveats(); len(c) != 2 || c[1] != "It only matters on Alpine Linux, and Panoptes doesn't know this device's system." || m.GetPlatform() != apiv1.VulnerabilityPlatform_VULNERABILITY_PLATFORM_UNSPECIFIED {
		t.Errorf("the one for another system is %v", m)
	}
	if len(list("d1").GetAttributions()) == 0 {
		t.Error("the sources aren't mentioned, though they ask for it")
	}
	refused(t, "an unknown device", api.ListDeviceVulnerabilities, &apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "nobody"}, connect.CodeNotFound, "")
	refused(t, "somebody else's device", f.as("other-admin").vulnerabilities().ListDeviceVulnerabilities, &apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}, connect.CodeNotFound, "")
}

// Nobody repairs one vulnerability after the other. The answer says which version ends all of them.
func TestIntegrationWhatToUpdate(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	api := f.as("acme-member").vulnerabilities()
	ask := func(r *apiv1.ListDeviceVulnerabilitiesRequest) string {
		t.Helper()
		var out []string
		for _, x := range call(t, api.ListDeviceVulnerabilities, r).GetRepairs() {
			out = append(out, fmt.Sprintf("%s %s: %q %t, has %d with %d and %d on %v, counts from %q, and %d stay", x.GetProduct(), x.GetVersion(), x.GetAtLeast(), x.GetLater(),
				x.GetVulnerabilities(), x.GetExploited(), x.GetCritical(), x.GetPorts(), x.GetOldestCounted(), x.GetUnrepaired()))
		}
		return strings.Join(out, "; ")
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	d1 := &apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}
	want("nobody has named a repair", ask(d1), `Web 1.4: "" false, has 2 with 1 and 1 on [80 443], counts from "", and 0 stay`)

	ends := func(before, last string) {
		t.Helper()
		for cve, end := range map[string]string{"CVE-2024-0001": `"versionEndExcluding": "` + before + `"`, "CVE-2024-0002": `"versionEndIncluding": "` + last + `"`} {
			if _, err := public.Exec(t.Context(), `UPDATE vuln_cves SET description = 'Server 1.x through 1.4.11 stores a token.', configurations = $2 WHERE cve_id = $1`, cve,
				`[{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*", `+end+`}]}]}]`); err != nil {
				t.Fatal(err)
			}
		}
	}
	ends("1.6", "1.9")
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('example', 'server', 'CVE-2024-0001') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	want("both", ask(d1), `Web 1.4: "1.9" true, has 2 with 1 and 1 on [80 443], counts from "", and 0 stay`)
	ends("1.4.11", "1.4.10")
	want("the text says that 1.4.11 has it, too", ask(d1), `Web 1.4: "" false, has 2 with 1 and 1 on [80 443], counts from "", and 0 stay`)
	ends("1.4.12", "1.4.10")
	want("and somebody has named a later one", ask(d1), `Web 1.4: "1.4.12" false, has 2 with 1 and 1 on [80 443], counts from "", and 0 stay`)
	ends("1.6", "1.9")

	// One that only Macs have doesn't count for what to install, unless it's a Mac.
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		VALUES ('CVE-2026-106588', $1, $1, 'Analyzed', '', '3.1', 5, 'v', 'medium', '{}', '{}', '[{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*", "versionEndIncluding": "2.5"}]}]}]', '')`, noon); err != nil {
		t.Fatal(err)
	}
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cve_products (vendor, product, cve_id) VALUES ('example', 'server', 'CVE-2026-106588')`); err != nil {
		t.Fatal(err)
	}
	want("one that only Macs have", ask(d1), `Web 1.4: "1.9" true, has 2 with 1 and 1 on [80 443], counts from "", and 0 stay`)
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'd1', 'maker', 'Apple', 1, false, 'mdns', '', '[]')`)
	want("on a Mac", ask(d1), `Web 1.4: "2.5" true, has 2 with 1 and 1 on [80 443], counts from "", and 0 stay`)
	f.exec(`DELETE FROM device_facts`)
	want("what's only possible", ask(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d2"}), "")
	want("a request for one", ask(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1", CveId: "CVE-2024-0001"}), "")

	f.exec(`UPDATE vuln_matches SET caveats = '{unrepaired}' WHERE cve_id = 'CVE-2024-0002'`)
	want("nobody has repaired the exploited one", ask(d1), `Web 1.4: "1.9" true, has 2 with 1 and 1 on [80 443], counts from "", and 1 stay`)
	f.exec(`UPDATE vuln_matches SET caveats = '{}' WHERE cve_id = 'CVE-2024-0002'`)

	call(t, api.SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{DeviceId: "d1", CveId: "CVE-2024-0002", Reason: accepted})
	want("one is suppressed", ask(d1), `Web 1.4: "1.9" true, has 1 with 0 and 1 on [80 443], counts from "", and 0 stay`)
	call(t, api.SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{DeviceId: "d1", CveId: "CVE-2024-0001", Reason: accepted})
	want("all are", ask(d1), "")
}

// On a server whose package is known, the repair is the distribution's own one, and never its makers' next version.
func TestIntegrationWhatToUpdateFromTheDistribution(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	api := f.as("acme-member").vulnerabilities()
	ssh := func(port int, says string) {
		t.Helper()
		version := says[len("SSH-2.0-OpenSSH_"):strings.Index(says, "p1 ")]
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, os, data, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', '192.0.2.2', 'tcp', $1, 1, 'd2', 'ssh', 'OpenSSH', '9.6p1', CASE WHEN $2 LIKE '%Debian%' THEN 'Debian' ELSE 'Ubuntu' END, $2, '', 'w1', $3, $3, $3)
			ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET protocol = 'ssh', product = 'OpenSSH', version = '9.6p1', os = EXCLUDED.os, data = EXCLUDED.data`, port, says, noon)
		f.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at)
			SELECT 'acme', 'lan', '192.0.2.2', 'tcp', $1, id, 'likely', '{}', '', 'cpe:2.3:a:openbsd:openssh:' || $3 || ':p1:*:*:*:*:*:*', '{}', $2 FROM unnest('{CVE-2024-0001,CVE-2024-0003}'::text[]) id
			ON CONFLICT (org_id, address_space_id, ip, transport, port, cve_id) DO UPDATE SET confidence = 'likely', caveats = '{}', cpe = EXCLUDED.cpe`, port, noon, version)
	}
	want := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, x := range call(t, api.ListDeviceVulnerabilities, &apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d2"}).GetRepairs() {
			got = append(got, fmt.Sprintf("%v: %s %s from %s, later %t, %d stay of %d", x.GetPorts(), x.GetPackage(), x.GetAtLeast(), x.GetDistribution(), x.GetLater(), x.GetUnrepaired(), x.GetVulnerabilities()))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	ssh(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.2\nKey type: ssh-ed25519")
	want("nobody has said what's repaired", "[22]:   from , later false, 0 stay of 2")
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_distro_fixes (distro, release, package, cve_id, status, fixed_version) VALUES
		('ubuntu', 'noble', 'openssh', 'CVE-2024-0001', 'fixed', '1:9.6p1-3ubuntu13.9'), ('ubuntu', 'noble', 'openssh', 'CVE-2024-0003', 'ignored', ''),
		('ubuntu', 'jammy', 'openssh', 'CVE-2024-0003', 'fixed', '1:8.9p1-3ubuntu0.99')`); err != nil {
		t.Fatal(err)
	}
	want("one of them is", "[22]: openssh 1:9.6p1-3ubuntu13.9 from Ubuntu, later false, 1 stay of 2")
	if _, err := public.Exec(t.Context(), `UPDATE vuln_distro_fixes SET status = 'fixed', fixed_version = '1:9.6p1-3ubuntu13.10' WHERE release = 'noble' AND cve_id = 'CVE-2024-0003'`); err != nil {
		t.Fatal(err)
	}
	// Whoever names its package has packages, whatever kind of device it is.
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'd2', 'WAP', 1, 'x', '[]', 1, now())`)
	want("on an access point", "[22]: openssh 1:9.6p1-3ubuntu13.10 from Ubuntu, later false, 0 stay of 2")
	f.exec(`DELETE FROM device_types`)
	ssh(2222, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.9")
	want("both, and another port is further", "[22]: openssh 1:9.6p1-3ubuntu13.10 from Ubuntu, later false, 0 stay of 2", "[2222]: openssh 1:9.6p1-3ubuntu13.10 from Ubuntu, later false, 1 stay of 2")

	// If nobody can tell which package it is, it's still the distribution that repairs it, for as long as it does.
	ssh(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4+Fips1")
	ssh(2222, "SSH-2.0-OpenSSH_6.7p1 Debian-5")
	want("a package that nobody knows, and one without support", "[2222]:   from , later false, 0 stay of 2", "[22]: openssh  from Ubuntu, later false, 0 stay of 2")
}

// Nobody can install the next version of a web server on a camera. On storage somebody may be able to.
func TestIntegrationComesWithItsFirmware(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	api := f.as("acme-member").vulnerabilities()
	if _, err := public.Exec(t.Context(), `UPDATE vuln_cves SET configurations = '[{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.6"},
		{"vulnerable": true, "criteria": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", "versionEndExcluding": "11.2"}]}]}]'`); err != nil {
		t.Fatal(err)
	}
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cve_products (vendor, product, cve_id) SELECT v, p, id FROM (VALUES ('example', 'server'), ('grafana', 'grafana')) x (v, p), unnest('{CVE-2024-0001,CVE-2024-0002}'::text[]) id ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	want := func(what, want string) {
		t.Helper()
		var got []string
		for _, x := range call(t, api.ListDeviceVulnerabilities, &apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}).GetRepairs() {
			got = append(got, fmt.Sprintf("%v %q of %d", x.GetFirmware(), x.GetAtLeast(), x.GetVulnerabilities()))
		}
		if got := strings.ReplaceAll(strings.Join(got, "; "), "VULNERABILITY_FIRMWARE_", ""); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	is := func(typ, maker, system string) {
		t.Helper()
		f.exec(`DELETE FROM device_types`)
		f.exec(`DELETE FROM device_facts`)
		f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'd1', $1, 1, 'x', '[]', 1, now())`, typ)
		f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons)
			SELECT 'acme', 'd1', fact, value, 0.9, fact = 'maker', 'mac', '', '[]' FROM (VALUES ('maker', $1), ('os', $2)) x (fact, value) WHERE value <> ''`, maker, system)
	}
	want("nobody knows what it is", `UNSPECIFIED "1.6" of 2`)
	is("webcam", "", "")
	want("a camera", `YES "" of 2`)
	is("webcam", "", "debian")
	want("a camera with Debian", `UNSPECIFIED "1.6" of 2`)
	is("", "Extreme Networks", "")
	want("whoever has probably made it makes no computers", `YES "" of 2`)
	is("general purpose", "Extreme Networks", "")
	want("a computer, and somebody has only probably made it", `UNSPECIFIED "1.6" of 2`)
	is("WAP", "Extreme Networks", "openwrt")
	want("an access point with OpenWrt", `UNSPECIFIED "1.6" of 2`)
	is("storage-misc", "Synology", "dsm")
	want("storage", `MAYBE "1.6" of 2`)
	is("general purpose", "Dell", "")
	want("a computer", `UNSPECIFIED "1.6" of 2`)

	// Grafana comes with no firmware, wherever it is.
	f.exec(`UPDATE vuln_matches SET cpe = 'cpe:2.3:a:grafana:grafana:11.0.0:*:*:*:*:*:*:*'`)
	is("storage-misc", "Synology", "dsm")
	want("Grafana on storage", `UNSPECIFIED "11.2" of 2`)
}

// A device can have more than anybody wants in one answer. The first one says how many there are, and the others can
// be asked for.
func TestIntegrationDeviceWithManyVulnerabilities(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f, public := newFixtureOn(t, d.App), d.Vulndata(t)
	f.networks()
	f.device("acme", "d1", "active")
	f.bind("acme", "d1", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	const cves, ports = 230, 25
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss_version, cvss, cvss_vector, severity, cwes, links, configurations, match_hash)
		SELECT 'CVE-2024-' || 1000 + n, $1, $1, 'Analyzed', '', '3.1', 5, 'v', CASE WHEN n <= 150 THEN 'medium' ELSE 'high' END, '{}', '{}', '[]', '' FROM generate_series(1, $2::integer) n`, noon, cves); err != nil {
		t.Fatal(err)
	}
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2024-1001', '', '2024-05-06', '', false), ('CVE-2024-1002', '', '2024-05-06', '', false)`); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '192.0.2.1', 'tcp', p, 1, 'd1', 'Web', '1.4', '', 'w1', $1, $1, $1 FROM generate_series(1, $2::integer) p`, noon, ports)
	// Everything is likely, but those from 1151 on are only possible on all ports, and the first is on ports over 20.
	f.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at)
		SELECT 'acme', 'lan', '192.0.2.1', 'tcp', p, 'CVE-2024-' || 1000 + n, c, CASE c WHEN 'likely' THEN '{}' ELSE '{packaged}' END::text[], '', 'cpe:2.3:a:example:server:1.4:*:*:*:*:*:*:*', '{}', $1
		FROM generate_series(1, $2::integer) n, generate_series(1, $3::integer) p, LATERAL (SELECT CASE WHEN n > 150 OR n = 1 AND p > 20 THEN 'possible' ELSE 'likely' END) x (c)`, noon, cves, ports)
	api := f.as("acme-member").vulnerabilities()
	ask := func(r *apiv1.ListDeviceVulnerabilitiesRequest) *apiv1.ListDeviceVulnerabilitiesResponse {
		t.Helper()
		r.DeviceId = "d1"
		return call(t, api.ListDeviceVulnerabilities, r)
	}
	suppress := func(cve string, port uint32) {
		t.Helper()
		call(t, api.SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{DeviceId: "d1", CveId: cve, Port: port, Reason: accepted})
	}
	suppress("CVE-2024-1001", 3)
	suppress("CVE-2024-1002", 0)
	suppress("CVE-2024-1200", 0)
	counts := func(c *apiv1.VulnerabilityCounts) string {
		return fmt.Sprintf("%d likely, %d possible, %d suppressed", c.GetLikely(), c.GetPossible(), c.GetSuppressed())
	}

	var got []string
	r := &apiv1.ListDeviceVulnerabilitiesRequest{}
	for n := 1; ; n++ {
		resp := ask(r)
		if c := counts(resp.GetCounts()); c != "149 likely, 79 possible, 2 suppressed" {
			t.Errorf("answer %d says that there are %s", n, c)
		}
		if want := map[int]int{1: 100, 2: 100, 3: 30}[n]; len(resp.GetVulnerabilities()) != want {
			t.Errorf("answer %d has %d, want %d", n, len(resp.GetVulnerabilities()), want)
		}
		for _, v := range resp.GetVulnerabilities() {
			if c := v.GetMatchCounts(); len(v.GetMatches()) != 10 || c.GetLikely()+c.GetPossible()+c.GetSuppressed() != ports {
				t.Errorf("%s comes with %d matches, and says that there are %s", v.GetCveId(), len(v.GetMatches()), counts(c))
			}
			got = append(got, v.GetCveId())
		}
		if n == 1 {
			first := resp.GetVulnerabilities()[0]
			if first.GetCveId() != "CVE-2024-1001" || counts(first.GetMatchCounts()) != "19 likely, 5 possible, 1 suppressed" || len(first.GetOpenPorts()) != ports-1 || slices.Contains(first.GetOpenPorts(), 3) {
				t.Errorf("the first one is %s with %s, open on %v", first.GetCveId(), counts(first.GetMatchCounts()), first.GetOpenPorts())
			}
			for _, m := range first.GetMatches() {
				if m.GetSuppressionId() != "" || m.GetConfidence() != apiv1.VulnerabilityConfidence_VULNERABILITY_CONFIDENCE_LIKELY {
					t.Errorf("port %d is among the matches, and there are others that matter more", m.GetPort())
				}
			}
			// Nobody has suppressed it on these, and it's likely there.
			want := []uint32{1, 2}
			for p := uint32(4); p <= 20; p++ {
				want = append(want, p)
			}
			if !slices.Equal(resp.GetExploitedPorts(), want) {
				t.Errorf("something exploited is on the ports %v, want %v", resp.GetExploitedPorts(), want)
			}
		}
		if r.Cursor = resp.GetNextCursor(); r.GetCursor() == "" {
			break
		}
	}
	if n := len(slices.Compact(slices.Sorted(slices.Values(got)))); len(got) != cves || n != cves {
		t.Errorf("there are %d vulnerabilities, and %d different ones; want %d", len(got), n, cves)
	}
	if last := got[len(got)-2:]; !slices.Equal(last, []string{"CVE-2024-1002", "CVE-2024-1200"}) {
		t.Errorf("the last ones are %q, want those that are suppressed", last)
	}

	one := ask(&apiv1.ListDeviceVulnerabilitiesRequest{CveId: "CVE-2024-1001"})
	if len(one.GetVulnerabilities()) != 1 || len(one.GetVulnerabilities()[0].GetMatches()) != ports || one.GetNextCursor() != "" || one.GetCounts().GetLikely() != 149 {
		t.Errorf("asked for one, there are %d with %s", len(one.GetVulnerabilities()), counts(one.GetCounts()))
	}
	if none := ask(&apiv1.ListDeviceVulnerabilitiesRequest{CveId: "CVE-2024-9999"}); len(none.GetVulnerabilities()) != 0 || none.GetCounts().GetLikely() != 149 {
		t.Errorf("asked for one that it hasn't got, there's %v", none)
	}
	refused(t, "a cursor that isn't one", api.ListDeviceVulnerabilities, &apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1", Cursor: "x"}, connect.CodeInvalidArgument, "cursor")
}

// What nobody can tell has a call of its own, and changes nothing else.
func TestIntegrationVulnerabilitiesByName(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	api := f.as("acme-member").vulnerabilities()
	ask := func(device string) []*apiv1.VulnerabilitiesByName {
		t.Helper()
		resp, err := api.ListVulnerabilitiesByName(t.Context(), connect.NewRequest(&apiv1.ListVulnerabilitiesByNameRequest{DeviceId: device}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetSoftware()
	}
	matches := func() *apiv1.ListDeviceVulnerabilitiesResponse {
		t.Helper()
		resp, err := api.ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	before := matches()
	if got := ask("d1"); len(got) != 0 {
		t.Errorf("there's something by name already: %v", got)
	}
	f.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:example:server:1.4:*:*:*:*:*:*:*}' WHERE port = 443`)
	f.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:example:server:*:*:*:*:*:*:*:*}', version = '' WHERE port = 80`)
	for id, says := range map[string]string{"CVE-2024-0002": "before build 7", "CVE-2024-0003": ""} {
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cve_named (vendor, product, cve_id, says) VALUES ('example', 'server', $1, $2)`, id, says); err != nil {
			t.Fatal(err)
		}
	}
	got := ask("part")
	var said []string
	for _, s := range got {
		said = append(said, fmt.Sprintf("%s %q %v %d %d", s.GetProduct(), s.GetVersion(), s.GetPorts(), s.GetTotal(), s.GetExploited()))
	}
	if want := []string{`Web "1.4" [443] 2 1`, `Web "" [80] 2 1`}; !slices.Equal(said, want) {
		t.Fatalf("by name there's %q, want %q", said, want)
	}
	v := got[0].GetVulnerabilities()[0]
	if v.GetCveId() != "CVE-2024-0002" || v.GetSeverity() != "medium" || v.GetCvss().GetVersion() != "3.1" || v.GetEpss() != 0.25 || v.GetVendorSays() != "before build 7" || !slices.Equal(v.GetOpenPorts(), []uint32{443}) ||
		v.GetExploited().GetAddedOn() != "2024-05-06" || v.GetExploited().GetDueOn() != "" || !v.GetExploited().GetRansomware() || len(v.GetDescription()) != 500 || !v.GetPublishedAt().AsTime().Equal(noon) {
		t.Errorf("the worst one is %v", v)
	}
	if after := matches(); sum(after) != sum(before) || after.GetCounts().String() != before.GetCounts().String() || !slices.Equal(after.GetExploitedPorts(), before.GetExploitedPorts()) {
		t.Errorf("something else has changed: %s with %v, and before it was %s with %v", sum(after), after.GetCounts(), sum(before), before.GetCounts())
	}
	if other := ask("d2"); len(other) != 0 {
		t.Errorf("the other device has %v", other)
	}
	refused(t, "a device that isn't there", api.ListVulnerabilitiesByName, &apiv1.ListVulnerabilitiesByNameRequest{DeviceId: "nobody"}, connect.CodeNotFound, "")
}

// Pages go by whether the source has something newer, as the doctor does, and not by the date of the data alone.
func TestIntegrationWhetherTheDataIsOld(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	for source, of := range map[string]struct{ data, tried time.Duration }{
		"kev": {4 * 24 * time.Hour, time.Hour}, "epss": {4 * 24 * time.Hour, 48 * time.Hour}, "nvd": {31 * 24 * time.Hour, time.Hour},
	} {
		if _, err := public.Exec(t.Context(), `UPDATE vuln_sources SET as_of = $2, applied_at = $3, tried_at = $4, error = '' WHERE source = $1`,
			source, noon.Add(-of.data), noon.Add(-of.tried-time.Second), noon.Add(-of.tried)); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string][2]bool{}
	for _, s := range call(t, f.as("acme-member").vulnerabilities().GetVulnerabilityOverview, &apiv1.GetVulnerabilityOverviewRequest{}).GetSources() {
		got[s.GetName()] = [2]bool{s.GetOld(), s.GetQuiet()}
	}
	if want := (map[string][2]bool{"kev": {}, "epss": {true, false}, "nvd": {false, true}}); !maps.Equal(got, want) {
		t.Errorf("old and quiet are %v, want %v", got, want)
	}
}

func TestIntegrationSuppressing(t *testing.T) {
	t.Parallel()
	f, _ := vulnerable(t)
	api := f.as("acme-member").vulnerabilities()
	device := func() string {
		t.Helper()
		resp, err := api.ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}))
		if err != nil {
			t.Fatal(err)
		}
		return sum(resp.Msg)
	}
	overview := func() [2]uint32 {
		t.Helper()
		resp, err := api.GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return [2]uint32{resp.Msg.GetDevicesWithKev(), resp.Msg.GetDevicesWithCritical()}
	}
	f.exec(`DELETE FROM vuln_queue`)
	if got := overview(); got != [2]uint32{1, 1} {
		t.Errorf("before anything is suppressed, there are %v devices", got)
	}

	resp, err := api.SuppressVulnerability(t.Context(), connect.NewRequest(&apiv1.SuppressVulnerabilityRequest{
		DeviceId: "part", CveId: "CVE-2024-0001", Port: 80, Reason: falsePositive, Note: " It's a honeypot.\r\nReally. ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	x := resp.Msg.GetSuppression()
	if x.GetNote() != "It's a honeypot.\nReally." || x.GetPort() != 80 || x.GetReason() != falsePositive || x.GetBy().GetName() != "acme-member" || x.GetExpiresAt() != nil {
		t.Errorf("the suppression is %v", x)
	}
	if got, want := device(), "CVE-2024-0002 443, CVE-2024-0001 80- 443"; got != want {
		t.Errorf("after suppressing one port: %q, want %q", got, want)
	}
	if got := overview(); got != [2]uint32{1, 1} {
		t.Errorf("one port is still critical, but there are %v devices", got)
	}
	if _, err := api.SuppressVulnerability(t.Context(), connect.NewRequest(&apiv1.SuppressVulnerabilityRequest{
		DeviceId: "d1", CveId: "CVE-2024-0001", Reason: accepted, ExpiresAt: timestamppb.New(noon.Add(time.Hour)),
	})); err != nil {
		t.Fatal(err)
	}
	if got, want := device(), "CVE-2024-0002 443, CVE-2024-0001 80- 443-"; got != want {
		t.Errorf("after suppressing every port: %q, want %q", got, want)
	}
	if got := overview(); got != [2]uint32{1, 0} {
		t.Errorf("nothing is critical any more, but there are %v devices", got)
	}
	var queued string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(device_id || ' ' || rematch, ', ') FROM vuln_queue`).Scan(&queued); err != nil || queued != "d1 false" {
		t.Errorf("the queue has %q (%v), want d1 to be shown again", queued, err)
	}

	for what, r := range map[string]*apiv1.SuppressVulnerabilityRequest{
		"no reason":          {DeviceId: "d1", CveId: "CVE-2024-0002"},
		"a time in the past": {DeviceId: "d1", CveId: "CVE-2024-0002", Reason: accepted, ExpiresAt: timestamppb.New(noon.Add(-time.Hour))},
		"no such port":       {DeviceId: "d1", CveId: "CVE-2024-0002", Reason: accepted, Port: 70000},
		"a very long note":   {DeviceId: "d1", CveId: "CVE-2024-0002", Reason: accepted, Note: strings.Repeat("x", 1001)},
	} {
		refused(t, what, api.SuppressVulnerability, r, connect.CodeInvalidArgument, "")
	}
	refused(t, "the same once more", api.SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{DeviceId: "d1", CveId: "CVE-2024-0001", Reason: accepted}, connect.CodeAlreadyExists, "")
	refused(t, "an unknown CVE", api.SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{DeviceId: "d1", CveId: "CVE-2024-7777", Reason: accepted}, connect.CodeNotFound, "")
	refused(t, "an unknown device", api.SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{DeviceId: "d9", CveId: "CVE-2024-0001", Reason: accepted}, connect.CodeNotFound, "")
	undo := &apiv1.UnsuppressVulnerabilityRequest{SuppressionId: x.GetSuppressionId()}
	refused(t, "somebody else's suppression", f.as("other-admin").vulnerabilities().UnsuppressVulnerability, undo, connect.CodeNotFound, "")

	f.clock.advance(time.Hour) // the second one runs out
	if got, want := device(), "CVE-2024-0002 443, CVE-2024-0001 80- 443"; got != want {
		t.Errorf("after one has run out: %q, want %q", got, want)
	}
	if _, err := api.UnsuppressVulnerability(t.Context(), connect.NewRequest(undo)); err != nil {
		t.Fatal(err)
	}
	if got, want := device(), "CVE-2024-0002 443, CVE-2024-0001 80 443"; got != want {
		t.Errorf("after taking the other one back: %q, want %q", got, want)
	}
	refused(t, "taking it back twice", api.UnsuppressVulnerability, undo, connect.CodeNotFound, "")
}

func TestIntegrationVulnerabilityOverview(t *testing.T) {
	t.Parallel()
	f, _ := vulnerable(t)
	for user, want := range map[string]uint32{"acme-member": 1, "other-member": 0} {
		resp, err := f.as(user).vulnerabilities().GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		r := resp.Msg
		if r.GetDevicesWithKev() != want || r.GetDevicesWithCritical() != want || r.GetKevWithoutCriteria() != 1 {
			t.Errorf("%s sees %d devices with something exploited, %d with something critical, and %d that nobody has said more about; want %d, %d and 1",
				user, r.GetDevicesWithKev(), r.GetDevicesWithCritical(), r.GetKevWithoutCriteria(), want, want)
		}
		if len(r.GetSources()) != 3 || r.GetSources()[0].GetName() != "nvd" || r.GetSources()[0].GetProblem() != "busy" || r.GetSources()[1].GetAsOf() != nil || len(r.GetAttributions()) == 0 {
			t.Errorf("%s sees the sources %v, and %q", user, r.GetSources(), r.GetAttributions())
		}
	}
}

// Searches leave visitors out, and so does the overview.
func TestIntegrationOverviewWithoutVisitors(t *testing.T) {
	t.Parallel()
	f, _ := vulnerable(t)
	f.exec(`UPDATE devices SET visitor_since = $1 WHERE org_id = 'acme'`, noon)
	if r := call(t, f.as("acme-member").vulnerabilities().GetVulnerabilityOverview, &apiv1.GetVulnerabilityOverviewRequest{}); r.GetDevicesWithKev() != 0 || r.GetDevicesWithCritical() != 0 {
		t.Errorf("%d devices with something exploited, and %d with something critical, but they're visitors", r.GetDevicesWithKev(), r.GetDevicesWithCritical())
	}
}

// The overview counts the devices that a search for the same finds, and their pages have the same ones.
func TestIntegrationWhoCountsInTheOverview(t *testing.T) {
	t.Parallel()
	f, public := vulnerable(t)
	check := func(what string, want uint32) {
		t.Helper()
		resp, err := f.as("acme-member").vulnerabilities().GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		if r := resp.Msg; r.GetDevicesWithKev() != want || r.GetDevicesWithCritical() != want {
			t.Errorf("%s: %d devices with something exploited, and %d with something critical, want %d", what, r.GetDevicesWithKev(), r.GetDevicesWithCritical(), want)
		}
		page, err := f.as("acme-member").vulnerabilities().ListDeviceVulnerabilities(t.Context(), connect.NewRequest(&apiv1.ListDeviceVulnerabilitiesRequest{DeviceId: "d1"}))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(page.Msg.GetVulnerabilities()) > 0; got != (want > 0) {
			t.Errorf("%s: the device's page has %q", what, sum(page.Msg))
		}
	}
	check("a device", 1)
	f.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.1'`)
	check("another one uses its address too", 0)
	f.exec(`UPDATE bindings SET contested = false, closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE ip = '192.0.2.1'`, noon)
	check("it doesn't have the address any more", 0)
	f.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'd1'`)
	check("it hasn't been seen for long, and that was its last address", 1)
	f.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'd1'`)
	check("it's out of the inventory", 0)

	if _, err := public.Exec(t.Context(), `UPDATE vuln_sources SET unread = '{CVE-2024-0004,CVE-2024-0005}' WHERE source = 'nvd'`); err != nil {
		t.Fatal(err)
	}
	resp, err := f.as("acme-member").vulnerabilities().GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
	if err != nil || resp.Msg.GetSources()[0].GetUnread() != 2 || resp.Msg.GetSources()[1].GetUnread() != 0 {
		t.Errorf("the sources are %v (%v), and the NVD has two records that can't be read", resp.Msg.GetSources(), err)
	}
}

func TestIntegrationLookupVulnerabilities(t *testing.T) {
	t.Parallel()
	f, _ := vulnerable(t)
	keys := f.as("acme-admin").keys()
	create := func(groups ...apiv1.LookupGroup) string {
		t.Helper()
		resp, err := keys.CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: "siem", AddressSpaceIds: []string{"lan"}, Groups: groups}))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(resp.Msg.GetKey().GetGroups(), groups) {
			t.Errorf("a key for %v is for %v", groups, resp.Msg.GetKey().GetGroups())
		}
		return resp.Msg.GetSecret()
	}
	with, without := create(apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES), create()

	got := f.ask(without, "/192.0.2.1", "", nil)
	if strings.Contains(got.raw, "vulns") || strings.Contains(got.raw, "CVE") || got.header.Get("Cache-Control") != "private, no-cache" || got.header.Get("ETag") == "" {
		t.Errorf("a key that isn't for vulnerabilities gets %v\n%s", got.header, got.raw)
	}
	show := func(r lookedUp) string {
		t.Helper()
		if len(r.body.Results) != 1 || r.body.Results[0].Vulns == nil {
			t.Fatalf("there are no vulnerabilities in %s", r.raw)
		}
		return fmt.Sprint(*r.body.Results[0].Vulns)
	}
	got = f.ask(with, "/192.0.2.1", "", nil)
	if want := "[{CVE-2024-0002 true medium likely [443]} {CVE-2024-0001 false critical likely [80 443]}]"; show(got) != want {
		t.Errorf("192.0.2.1 has %s, want %s", show(got), want)
	}
	if got.header.Get("Cache-Control") != "no-store" || got.header.Get("ETag") != "" {
		t.Errorf("an answer with vulnerabilities can be kept: %v", got.header)
	}
	if got := f.ask(with, "/192.0.2.1", "", http.Header{"If-None-Match": {"*"}}); got.status != http.StatusOK {
		t.Errorf("asking whether it has changed: %d", got.status)
	}
	if got, want := show(f.ask(with, "/192.0.2.2", "", nil)), "[{CVE-2024-0003 false high possible [22]}]"; got != want {
		t.Errorf("192.0.2.2 has %s, want %s", got, want)
	}

	// Without what's suppressed.
	if _, err := f.as("acme-member").vulnerabilities().SuppressVulnerability(t.Context(), connect.NewRequest(&apiv1.SuppressVulnerabilityRequest{
		DeviceId: "d1", CveId: "CVE-2024-0001", Port: 80, Reason: accepted,
	})); err != nil {
		t.Fatal(err)
	}
	if got, want := show(f.ask(with, "/192.0.2.1", "", nil)), "[{CVE-2024-0002 true medium likely [443]} {CVE-2024-0001 false critical likely [443]}]"; got != want {
		t.Errorf("after suppressing one port, 192.0.2.1 has %s, want %s", got, want)
	}
	// Whoever has the address next doesn't inherit them.
	f.bind("acme", "d2", "lan", "192.0.2.3", noon.Add(-time.Minute), "", time.Time{})
	f.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'taken', relevant_until = $1 WHERE ip = '192.0.2.1'`, noon)
	f.bind("acme", "d2", "lan", "192.0.2.1", noon, "", time.Time{})
	f.exec(`UPDATE bindings SET generation = 2 WHERE ip = '192.0.2.1' AND device_id = 'd2'`)
	many := f.ask(with, "", `{"ips": ["192.0.2.1", "192.0.2.3", "192.0.2.99"]}`, nil)
	if many.header.Get("Cache-Control") != "no-store" {
		t.Errorf("many answers with vulnerabilities can be kept: %v", many.header)
	}
	for i, results := range []int{1, 1, 0} {
		a := many.body.Lookups[i]
		if len(a.Results) != results || results == 1 && (a.Results[0].Vulns == nil || len(*a.Results[0].Vulns) != 0) {
			t.Errorf("%s has %+v, want no vulnerabilities", a.IP, a.Results)
		}
	}

	refused(t, "a key for a group that nobody knows", keys.CreateLookupKey,
		&apiv1.CreateLookupKeyRequest{Name: "x", AddressSpaceIds: []string{"lan"}, Groups: []apiv1.LookupGroup{99}}, connect.CodeInvalidArgument, "")
	list, err := keys.ListLookupKeys(t.Context(), connect.NewRequest(&apiv1.ListLookupKeysRequest{}))
	if err != nil || len(list.Msg.GetKeys()) != 2 {
		t.Fatalf("listing the keys: %v, %v", list, err)
	}
	groups := 0
	for _, k := range list.Msg.GetKeys() {
		groups += len(k.GetGroups())
	}
	if groups != 1 {
		t.Errorf("the keys have %d groups altogether, want 1", groups)
	}
}
