//go:build integration

package vulns

import (
	"fmt"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// says is what a worker has found on a port once it has asked the device for its version.
func (w *world) says(rule, name, version, server string) *enrichv1.Service {
	return &enrichv1.Service{
		Protocol: "http", Data: "HTTP/1.1 404 Not Found\nServer: " + server, Http: &enrichv1.Http{Status: 404, Server: &server},
		About: []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Rule: rule, Revision: 1, Name: name, Version: version, ObservedAt: timestamppb.New(w.now)}},
		Asked: []*enrichv1.Asked{{Rule: rule, Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED}},
	}
}

// classified has package classify work out what the devices are.
func (w *world) classified(d *dbtest.DB) {
	w.t.Helper()
	for e := devices.NewEngine(d.App, slog.New(slog.DiscardHandler)); ; {
		if n, err := e.Step(w.ctx, 100); err != nil {
			w.t.Fatal(err)
		} else if n == 0 {
			return
		}
	}
}

// known has package classify look at devices that are new. Nobody asks one that it hasn't seen yet: it could be a machine.
func (w *world) known(d *dbtest.DB, ids ...string) {
	w.t.Helper()
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) SELECT 'acme', unnest($1::text[]), true ON CONFLICT DO NOTHING`, ids)
	w.classified(d)
}

// From the answer over WinRM to what people hear: support has ended. Its build says no more than that, so no CVE of Windows is compared.
func TestIntegrationWindowsSaysThatItsOld(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	scan := scans(t, w, d)
	c := w.record("CVE-2026-0001", "", "", "critical")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
		Vulnerable: true, Criteria: "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:x64:*", EndExcluding: "10.0.22631.9876",
	}}}}}}
	w.load(c)
	over, on := "2025-01-02", "2028-10-12"
	if _, err := w.c.ApplySupport(w.ctx, &feed.Support{Generated: w.now, Version: "1.2.1", License: feed.SupportLicense, Cycles: []feed.Cycle{
		{Product: "windows", Name: "11-23h2-w", EOL: &over}, {Product: "windows", Name: "11-23h2-e", EOL: &over},
		{Product: "windows", Name: "11-25h2-w", EOL: &on}, {Product: "windows", Name: "11-25h2-e", EOL: &on}, {Product: "windows", Name: "10-22h2", EOL: &over, Extended: &on},
	}}); err != nil {
		t.Fatal(err)
	}
	w.device("old")
	w.device("new")
	w.device("server")
	w.bind("old", "192.0.2.10")
	w.bind("new", "192.0.2.11")
	w.bind("server", "192.0.2.12")
	w.step(16 * time.Minute)
	w.known(d, "old", "new", "server")
	scan("old", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 5985, w.says("winrm", "Windows", "10.0.22631", "Microsoft-HTTPAPI/2.0"))
	scan("new", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 5985, w.says("winrm", "Windows", "10.0.26200", "Microsoft-HTTPAPI/2.0"))
	scan("server", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 5985, w.says("winrm", "Windows", "10.0.20348", "Microsoft-HTTPAPI/2.0")) // no PC has this build
	w.classified(d)
	w.want("what they run", w.lines(`SELECT device_id, value, version, probably FROM device_facts WHERE fact = 'os' ORDER BY 1`), "new windows 11 25H2 false", "old windows 11 23H2 false", "server windows Server 2022 false")
	w.want("until when that's repaired", w.lines(`SELECT device_id, ends::text FROM device_support WHERE NOT probable ORDER BY 1`), "new "+on, "old "+over, "server 2031-10-14")
	w.want("whose support has ended", w.lines(`SELECT device_id, ends::text FROM device_support WHERE NOT probable AND ends < $1::date ORDER BY 1`, w.now), "old "+over)
	w.drain()
	w.want("the matches", w.lines(`SELECT device_id, cve_id FROM active_device_vulns`))
}

// From the answer of a host with ESXi to what people hear: its build decides which of VMware's CVEs it has, and which version repairs them.
func TestIntegrationESXiSaysItsBuild(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	scan := scans(t, w, d)
	const esxi = "cpe:2.3:o:vmware:esxi:"
	about := func(id, severity string, says ...vendor.Version) feed.CVE {
		c := w.record(id, "", "", severity)
		c.Status = "Awaiting Analysis"
		c.Statements = []vendor.Statement{{Vendor: "VMware", Product: "VMware ESX", DefaultStatus: "unaffected", Versions: says}}
		c.Vendor = vendor.Read(c.Statements)
		return c
	}
	before := func(release, build string) vendor.Version {
		return vendor.Version{Version: release, LessThan: build, Status: "affected", Type: "custom"}
	}
	listed := w.record("CVE-2026-0003", "", "", "medium") // the NVD has looked into this one, and VMware's own words can't be read
	listed.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{
		{Vulnerable: true, Criteria: esxi + "8.0:update_2:*:*:*:*:*:*"}, {Vulnerable: true, Criteria: esxi + "8.0:update_2b:*:*:*:*:*:*"},
	}}}}}
	w.load(listed, about("CVE-2026-0001", "critical", before("8.0", "ESXi80U3d-24585383"), before("8.0", "ESXi80U2d-24585300")), about("CVE-2026-0002", "high", before("8.0", "ESXi80U3se-24659227")))
	for i, id := range []string{"old", "later", "newest", "silent"} {
		w.device(id)
		w.bind(id, fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.drain()
	w.step(16 * time.Minute)
	w.known(d, "old", "later", "newest", "silent")
	for id, version := range map[string]string{"old": "8.0.2-build-22380479", "later": "8.0.2-build-24789317", "newest": "8.0.3-build-24784735"} {
		scan(id, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 443, w.says("esxi", "VMware ESXi", version, "envoy"))
	}
	w.events() // that a port is open is news of its own
	w.want("nobody knows yet what they run", w.drain())
	w.classified(d)
	w.want("what they run", w.lines(`SELECT device_id, value, version, probably FROM device_facts WHERE fact = 'os' ORDER BY 1`),
		"later esxi 8.0.2-build-24789317 false", "newest esxi 8.0.3-build-24784735 false", "old esxi 8.0.2-build-22380479 false")
	const old, later, newest = "VMware ESXi 8.0.2-22380479", "VMware ESXi 8.0.2-24789317", "VMware ESXi 8.0.3-24784735"
	w.want("what goes into the digest", w.drain(), "old vuln.new new_data CVE-2026-0001 in "+old+",CVE-2026-0002 in "+old+",CVE-2026-0003 in "+old)
	w.want("the matches", w.lines(ownMatches), "later CVE-2026-0002 system possible "+later+" port",
		"old CVE-2026-0001 system likely "+old+" port", "old CVE-2026-0002 system likely "+old+" port", "old CVE-2026-0003 system likely "+old+" port")

	// VMware tells of a new one, and people hear of it at once.
	w.step(time.Hour)
	w.load(about("CVE-2026-0004", "critical", before("8.0", "ESXi80U3m-25926933")))
	w.want("a new one", w.drain(), "later vuln.new false CVE-2026-0004 in "+later, "newest vuln.new false CVE-2026-0004 in "+newest, "old vuln.new false CVE-2026-0004 in "+old)

	// Somebody updates the old one, and the next scan sees that.
	w.step(2 * time.Hour)
	scan("old", enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, 443, w.says("esxi", "VMware ESXi", "8.0.3-build-24784735", "envoy"))
	w.classified(d)
	w.want("nothing to hear", w.drain())
	w.want("what's left", w.lines(ownMatches), "later CVE-2026-0002 system possible "+later+" port", "later CVE-2026-0004 system likely "+later+" port",
		"newest CVE-2026-0004 system likely "+newest+" port", "old CVE-2026-0004 system likely "+newest+" port")
}
