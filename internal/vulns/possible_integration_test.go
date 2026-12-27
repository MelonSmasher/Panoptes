//go:build integration

package vulns

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Attackers use what's only possible. If its maker names this version, that goes into a digest, once. Nobody hears of it if only the NVD
// says so, or if it isn't clear that the version is meant.
func TestIntegrationPossibleAndExploited(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	about := func(id string, caveat match.Caveat, byNVD bool) feed.CVE {
		c := w.record(id, "", "", "high")
		says := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*", StartIncluding: "98.7.0", EndExcluding: "98.7.6", Caveat: caveat,
		}}}}}}
		if c.Configurations, c.Vendor = nil, says; byNVD {
			c.Configurations, c.Vendor = says, nil
		}
		return c
	}
	named, nvdOnly, older, onlyNew := about("CVE-2024-0001", match.Conditional, false), about("CVE-2024-0002", "", true), about("CVE-2024-0003", match.Branches, false), about("CVE-2024-0004", match.Conditional, false)
	w.load(named, nvdOnly, older, onlyNew)
	firmware := func(device, version string) {
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, 'firmware', $2, 0.95, false, 'units', '', '[]')
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value`, device, version)
	}
	for device, version := range map[string]string{"open": "98.7.5", "repaired": "98.7.6"} {
		w.device(device)
		w.runs(device, "pan-os", "")
		firmware(device, version)
	}
	w.want("nobody uses it yet", w.drain())
	w.step(time.Hour)
	w.kev("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003")
	w.want("attackers use three of them", w.drain(), "open vuln.named only_possible CVE-2024-0001 in PAN-OS 98.7.5")
	w.step(time.Hour)
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'open', true, false)`)
	w.want("the next time that it's compared", w.drain())
	firmware("open", "98.7.6")
	w.want("it's repaired", w.drain())
	w.want("what's left", w.lines(ownMatches))
}

// byMaker is a CVE before 2.0 of the server by its maker's word. With match.Conditional, it's only possible.
func (w *world) byMaker(caveat match.Caveat) feed.CVE {
	c := vendorSays(w.record("CVE-2024-0001", "", "", "high"), "server", "2.0", false)
	c.Vendor[0].Nodes[0].Criteria[0].Caveat = caveat
	return c
}

// If it turns out to be sure later on, that's news like any other. Whoever was only told that it's possible has to hear of it then, also if
// they knew of the vulnerability before anybody used it.
func TestIntegrationPossibleThenSure(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]bool{"possible from the start": false, "sure before": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			sure := []string{"d1 vuln.kev false CVE-2024-0001", "d1 vuln.new false CVE-2024-0001"}
			if before {
				w.load(w.byMaker(""))
			} else {
				w.load(w.byMaker(match.Conditional))
			}
			w.device("d1")
			w.bind("d1", "192.0.2.1")
			w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
			if before {
				w.want("nobody uses it yet", w.drain(), "d1 vuln.new false CVE-2024-0001")
				sure = sure[:1]
				w.step(time.Hour)
				w.load(w.byMaker(match.Conditional))
			}
			w.want("it's only possible", w.drain())
			w.step(time.Hour)
			w.kev("CVE-2024-0001")
			w.want("attackers use it", w.drain(), "d1 vuln.named only_possible CVE-2024-0001")
			w.step(time.Hour)
			w.load(w.byMaker(""))
			w.want("now it's sure", w.drain(), sure...)
			w.step(time.Hour)
			w.load(w.byMaker(match.Conditional))
			w.want("possible again", w.drain())
			w.step(time.Hour)
			w.load(w.byMaker(""))
			w.want("and sure again", w.drain())
		})
	}
}

// People knew that one device surely had it, before anybody used it. Of the other one, they heard that it's possible. Now both are one, and
// it's sure.
func TestIntegrationPossibleInAMergedDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.byMaker(""))
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("the first one has it", w.drain(), "d1 vuln.new false CVE-2024-0001")
	w.serve("192.0.2.1", 80, w.long(), "", "server:2.0")
	w.want("it's repaired", w.drain())

	w.step(time.Hour)
	w.load(w.byMaker(match.Conditional))
	w.device("d2")
	w.bind("d2", "192.0.2.2")
	w.serve("192.0.2.2", 80, w.long(), "", "server:1.4")
	w.want("the second one may have it", w.drain())
	w.step(time.Hour)
	w.kev("CVE-2024-0001")
	w.want("attackers use it", w.drain(), "d2 vuln.named only_possible CVE-2024-0001")

	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd1' WHERE device_id = 'd2'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd2', 'd1', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'd1' WHERE device_id = 'd2'`)
	w.want("both are one", w.drain())
	w.want("what people know", w.lines(`SELECT device_id, told_new, told_kev, told_possible FROM vuln_device_cves`), "d1 true false true")
	w.step(time.Hour)
	w.load(w.byMaker(""))
	w.want("now it's sure", w.drain(), "d1 vuln.kev false CVE-2024-0001")

	// And back. Whoever gets a device back knows what was said about both.
	w.device("d3")
	if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error { return Parted(w.ctx, tx, "acme", "d1", "d3", w.now) }); err != nil {
		t.Fatal(err)
	}
	w.want("what people know of a part", w.lines(`SELECT told_new, told_kev, told_possible FROM vuln_device_cves WHERE device_id = 'd3'`), "true true true")
}

// The NVD can say less than the maker: only that a firewall has it, in some version. If the maker's range names this one, people still hear
// of it.
func TestIntegrationPossibleWhereTheNVDIsVague(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.record("CVE-2024-3393", "", "", "high")
	of := func(version, from, before string) []match.Configuration {
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:o:paloaltonetworks:pan-os:" + version + ":*:*:*:*:*:*:*", StartIncluding: from, EndExcluding: before}}}}}}
	}
	c.Configurations, c.Vendor = of("-", "", ""), of("*", "98.7.0", "98.7.6")
	w.load(c)
	w.device("open")
	w.runs("open", "pan-os", "")
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'open', 'firmware', '98.7.5', 0.95, false, 'units', '', '[]')`)
	w.want("nobody uses it yet", w.drain())
	w.step(time.Hour)
	w.kev("CVE-2024-3393")
	w.want("attackers use it", w.drain(), "open vuln.named only_possible CVE-2024-3393 in PAN-OS 98.7.5")
}
