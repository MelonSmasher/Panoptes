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
// nobody knows what it is, that's only on its page, until its model comes. For Arista's switches, the NVD lists the models.
func TestIntegrationExploitedInASeries(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	var records map[string]struct {
		Configurations []match.Configuration `json:"configurations"`
		Affected       []vendor.Statement    `json:"affected"`
	}
	for _, file := range []string{"juniper.json", "arista.json"} {
		raw, err := os.ReadFile(filepath.Join("match", "testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &records); err != nil {
			t.Fatal(err)
		}
	}
	ex, srx := w.record("CVE-2023-36844", "", "", "medium"), w.record("CVE-2023-36846", "", "", "medium")
	ex.Configurations, ex.Vendor = records[ex.ID].Configurations, vendor.Read(records[ex.ID].Affected)
	srx.Configurations, srx.Vendor = records[srx.ID].Configurations, vendor.Read(records[srx.ID].Affected)
	eos := w.record("CVE-2026-7473", "", "", "medium")
	eos.Configurations, eos.Vendor = records[eos.ID].Configurations, vendor.Read(records[eos.ID].Affected)
	w.load(ex, srx, eos)
	fact := func(device, fact, value string, probably bool, several ...string) {
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, $2, $3, $4, 0.95, $5, 'units', '', '[]')`,
			device, fact, value, append([]string{}, several...), probably)
	}
	for _, device := range []string{"firewall", "mute", "probable", "stack", "switch"} {
		w.device(device)
		w.runs(device, "junos", "22.4R2.8")
		fact(device, "firmware", "22.4R2.8", false)
	}
	for device, model := range map[string]string{"arista": "DCS-7280SR3-48YC8-F", "arista-unlisted": "DCS-7050TX-64-F"} {
		w.device(device)
		w.runs(device, "eos", "4.33.1F")
		fact(device, "firmware", "4.33.1F", false)
		fact(device, "model", model, false)
	}
	fact("firewall", "model", "SRX345", false)
	fact("probable", "model", "EX3400-48P", true)
	fact("stack", "model", "", false, "EX4300-48T", "QFX5100-48S")
	fact("switch", "model", "EX3400-48P", false)
	w.want("nobody uses them yet", w.drain())
	const both = " system possible Junos OS 22.4R2.8 snmp"
	const arista = " CVE-2026-7473 system possible Arista EOS 4.33.1F snmp"
	w.want("what the pages have", w.lines(ownMatches), "arista"+arista, "arista-unlisted"+arista, "firewall CVE-2023-36846"+both, "mute CVE-2023-36844"+both, "mute CVE-2023-36846"+both,
		"probable CVE-2023-36844"+both, "probable CVE-2023-36846"+both, "stack CVE-2023-36844"+both, "switch CVE-2023-36844"+both)

	w.step(time.Hour)
	w.kev("CVE-2023-36844", "CVE-2023-36846", "CVE-2026-7473")
	w.want("attackers use them", w.drain(), "arista vuln.named only_possible CVE-2026-7473 in Arista EOS 4.33.1F", "firewall vuln.named only_possible CVE-2023-36846 in Junos OS 22.4R2.8", "probable vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8",
		"stack vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8", "switch vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8")

	w.step(time.Hour)
	fact("mute", "model", "EX2300-24T", false)
	w.want("now it says its model", w.drain(), "mute vuln.named only_possible CVE-2023-36844 in Junos OS 22.4R2.8")
	w.want("what its page has", w.lines(`SELECT cve_id FROM active_device_vulns WHERE device_id = 'mute'`), "CVE-2023-36844")
}
