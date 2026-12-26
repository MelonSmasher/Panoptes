//go:build integration

package vulns

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// A firewall of Palo Alto Networks only says its version as that of the machine, and not of the system. Nothing about it is surer than
// possible, so nobody is told, also if attackers use it.
func TestIntegrationAFirewallsVersion(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.record("CVE-2024-3393", "", "", "high")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
		Vulnerable: true, Criteria: "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*", StartIncluding: "98.7.0", EndExcluding: "98.7.6",
	}}}}}}
	w.load(c)
	for device, version := range map[string]string{"open": "98.7.5-h9", "repaired": "98.7.6", "mute": ""} {
		w.device(device)
		w.runs(device, "pan-os", "")
		if version == "" {
			continue // nobody can log in there
		}
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, 'firmware', $2, 0.95, false, 'units', '', '[]')`, device, version)
	}
	w.want("nobody is told", w.drain())
	w.want("what they have", w.lines(ownMatches), "open CVE-2024-3393 system possible PAN-OS 98.7.5-h9 units")
	w.step(time.Hour)
	w.kev("CVE-2024-3393")
	w.want("attackers use it", w.drain())
}
