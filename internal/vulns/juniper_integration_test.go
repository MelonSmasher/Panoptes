//go:build integration

package vulns

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// Attackers use two vulnerabilities of Junos: one is in switches, and one in firewalls. In the digest, each device only has its own. Where
// nobody knows what it is, that's only on its page, until its model comes.
func TestIntegrationExploitedInASeries(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	raw, err := os.ReadFile(filepath.Join("match", "testdata", "juniper.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records map[string]struct {
		Configurations []match.Configuration `json:"configurations"`
		Affected       []vendor.Statement    `json:"affected"`
	}
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	ex, srx := w.record("CVE-2023-36844", "", "", "medium"), w.record("CVE-2023-36846", "", "", "medium")
	ex.Configurations, ex.Vendor = records[ex.ID].Configurations, vendor.Read(records[ex.ID].Affected)
	srx.Configurations, srx.Vendor = records[srx.ID].Configurations, vendor.Read(records[srx.ID].Affected)
	w.load(ex, srx)
	fact := func(device, fact, value string, probably bool, several ...string) {
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, $2, $3, $4, 0.95, $5, 'units', '', '[]')`,
			device, fact, value, append([]string{}, several...), probably)
	}
	for _, device := range []string{"firewall", "mute", "probable", "stack", "switch"} {
		w.device(device)
		w.runs(device, "junos", "22.4R2.8")
		fact(device, "firmware", "22.4R2.8", false)
	}
	fact("firewall", "model", "SRX345", false)
	fact("probable", "model", "EX3400-48P", true)
	fact("stack", "model", "", false, "EX4300-48T", "QFX5100-48S")
	fact("switch", "model", "EX3400-48P", false)
	w.want("nobody uses them yet", w.drain())
	const both = " system possible Junos OS 22.4R2.8 snmp"
	w.want("what the pages have", w.lines(ownMatches), "firewall CVE-2023-36846"+both, "mute CVE-2023-36844"+both, "mute CVE-2023-36846"+both,
		"probable CVE-2023-36844"+both, "probable CVE-2023-36846"+both, "stack CVE-2023-36844"+both, "switch CVE-2023-36844"+both)

	w.step(time.Hour)
	w.kev("CVE-2023-36844", "CVE-2023-36846")
	w.want("attackers use both", w.drain(), "firewall vuln.named only_possible CVE-2023-36846 in Junos OS 22.4R2.8", "probable vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8",
		"stack vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8", "switch vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8")

	w.step(time.Hour)
	fact("mute", "model", "EX2300-24T", false)
	w.want("now it says its model", w.drain(), "mute vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8")
	w.want("what its page has", w.lines(`SELECT cve_id FROM active_device_vulns WHERE device_id = 'mute'`), "CVE-2023-36844")
}
