//go:build integration

package vulns

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// onSystem makes a CVE about versions of EXOS before one.
func (w *world) onSystem(id, before, severity string) feed.CVE {
	c := w.record(id, "", "", severity)
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
		Vulnerable: true, Criteria: "cpe:2.3:o:extremenetworks:extremexos:*:*:*:*:*:*:*:*", EndExcluding: before,
	}}}}}}
	return c
}

// runs writes down what a device runs itself, the way package classify does.
func (w *world) runs(device, system, version string) {
	w.t.Helper()
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, version, clue, rule, reasons) VALUES ('acme', $1, 'os', $2, 0.95, false, $3, 'snmp', '', '[]')
		ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, version = EXCLUDED.version, probably = false`, device, system, version)
}

const ownMatches = `SELECT device_id, cve_id, kind, confidence, product, version, source_clue FROM active_device_vulns ORDER BY 1, 2, 3`

// A CVE can name the system without versions that anybody can compare. If attackers use it, people hear of it once, as for a
// service, and the device's page has it.
func TestIntegrationSystemByName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.kev("CVE-2024-9999") // the first list is a quiet baseline, the next one is news
	for id, version := range map[string]string{"switch": "30.7.1.1", "unsure": "30.7.1.1", "unread": "lab-build"} {
		w.device(id)
		w.runs(id, "exos", version)
	}
	w.exec(`UPDATE device_facts SET probably = true WHERE device_id = 'unsure'`)
	w.device("other")
	w.runs("other", "windows", "11 23H2")
	named := func(id string) feed.CVE {
		c := w.record(id, "", "", "high")
		c.Status, c.Named = "Received", []vendor.Named{{Vendor: "extremenetworks", Product: "exos", Says: "before the newest"}}
		return c
	}
	w.load(named("CVE-2024-0001"), named("CVE-2024-0002"))
	w.want("nobody uses any", w.drain())
	w.want("on its page", w.byName("switch"), `ExtremeXOS "30.7.1.1" on []: 2, 0 exploited: 0002 0001`)
	for _, id := range []string{"unsure", "unread", "other"} {
		w.want("on the page of "+id, w.byName(id))
	}
	w.want("the matches", w.lines(ownMatches))

	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001")
	w.want("attackers use one", w.drain(), "switch vuln.named false CVE-2024-0001 in ExtremeXOS 30.7.1.1")
	w.want("with one that's exploited", w.byName("switch"), `ExtremeXOS "30.7.1.1" on []: 2, 1 exploited: 0001! 0002`)
	w.step(time.Hour)
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'switch', true, false)`)
	w.want("once more", w.drain())

	if _, err := w.suppress(Suppression{DeviceID: "switch", CVE: "CVE-2024-0002"}); err != nil {
		t.Fatal(err)
	}
	w.want("suppressed", w.byName("switch"), `ExtremeXOS "30.7.1.1" on []: 1, 1 exploited: 0001!`)
	w.step(time.Hour)
	w.kev("CVE-2024-9999", "CVE-2024-0001", "CVE-2024-0002")
	w.want("nobody hears of what's suppressed", w.drain())

	// The versions come, and this one is among them.
	w.step(time.Hour)
	w.load(w.onSystem("CVE-2024-0001", "30.7.2", "high"))
	w.want("it turns out to be true", w.drain())
	w.want("the match", w.lines(ownMatches), "switch CVE-2024-0001 system likely ExtremeXOS 30.7.1.1 snmp")
	w.want("it's no name any more", w.byName("switch"))
}

func TestIntegrationWhatADeviceRunsItself(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	w.load(w.onSystem("CVE-2026-0001", "30.7.2", "high"), w.onSystem("CVE-2026-0002", "30.2", "critical"), w.record("CVE-2026-0003", "server", "2.0", "low"))
	w.kev("CVE-2026-0002")
	w.device("switch") // it has no address, and nobody has scanned it
	w.device("other")
	w.drain()

	w.runs("other", "windows", "11 23H2")
	w.runs("switch", "exos", "30.7.1.1-patch1-2")
	w.want("that its version is known now is no news", w.drain(), "switch vuln.new new_data CVE-2026-0001 in ExtremeXOS 30.7.1.1-patch1-2")
	w.want("the match", w.lines(ownMatches), "switch CVE-2026-0001 system likely ExtremeXOS 30.7.1.1-patch1-2 snmp")
	w.want("its software", w.lines(`SELECT device_id, vendor, product FROM vuln_device_products ORDER BY 1, 2, 3`), "switch extremenetworks exos", "switch extremenetworks extremexos")

	w.exec(`UPDATE device_facts SET reasons = '[{}]', confidence = 0.99 WHERE device_id = 'switch'`)
	w.want("nothing to do if only the reasons change", w.lines(`SELECT device_id FROM vuln_queue`))

	// Somebody goes back to an older version. That's news, and attackers use what comes with it.
	w.runs("switch", "exos", "30.1.1.4")
	w.want("another version is news", w.drain(), "switch vuln.kev false CVE-2026-0002 in ExtremeXOS 30.1.1.4", "switch vuln.new false CVE-2026-0002 in ExtremeXOS 30.1.1.4")
	w.runs("switch", "exos", "30.7.2.1")
	w.want("repaired", w.drain())
	w.want("the match is gone", w.lines(ownMatches))
	w.runs("switch", "exos", "30.7.1.1")
	w.want("people have heard of it", w.drain())

	// A service and a new CVE, next to that.
	w.bind("switch", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.want("a service is news of its own", w.drain(), "switch vuln.new false CVE-2026-0003")
	w.want("both are there", w.lines(`SELECT cve_id FROM active_device_vulns UNION ALL SELECT cve_id FROM vuln_matches ORDER BY 1`), "CVE-2026-0001", "CVE-2026-0003")
	w.step(time.Hour)
	w.load(w.onSystem("CVE-2026-0004", "31", "medium"))
	if got := w.drain(); len(got) != 1 || got[0] != "switch vuln.new false CVE-2026-0004 in ExtremeXOS 30.7.1.1" {
		t.Errorf("a new CVE about its system: %q", got)
	}

	// What isn't certain, or what somebody says is wrong, isn't compared.
	is := func(what string, want ...string) {
		t.Helper()
		w.drain()
		w.want(what, w.lines(`SELECT cve_id FROM active_device_vulns ORDER BY 1`), want...)
	}
	w.exec(`UPDATE device_facts SET probably = true WHERE device_id = 'switch'`)
	is("probably that version")
	w.exec(`UPDATE device_facts SET probably = false WHERE device_id = 'switch'`)
	is("certain again", "CVE-2026-0001", "CVE-2026-0004")
	w.exec(`INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'switch', 'os', 'junos', 'u1', $1)`, w.now)
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'switch', true, true) ON CONFLICT DO NOTHING`)
	is("somebody says that it's another one, and the facts aren't worked out again yet")
	w.runs("switch", "junos", "")
	is("and once they are")
	w.exec(`UPDATE device_fact_choices SET value = 'exos'`)
	w.runs("switch", "exos", "30.7.1.1")
	w.exec(`UPDATE device_facts SET clue = 'user' WHERE device_id = 'switch'`)
	is("somebody confirms it", "CVE-2026-0001", "CVE-2026-0004")
	w.runs("switch", "exos", "lab-build")
	is("a version that nobody can read")
	w.runs("switch", "exos", "30.7.1.1")
	is("one that can be", "CVE-2026-0001", "CVE-2026-0004")

	// It's switched off for good, and comes back. Nothing is read again before that.
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'switch'`)
	is("retired")
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'switch'`)
	is("back", "CVE-2026-0001", "CVE-2026-0004")

	deletiontest.Allow(t, d.App, "acme")
	deletiontest.Delete(t, d.App, "acme", "switch")
	deletiontest.NothingLeft(t, d.App, d.OwnerURL, "acme", "switch")
}

// Before these rules, nobody compared what a device runs itself. Then it isn't in any table of matches, and still has to have
// a turn. A process with the rules of before leaves it alone.
func TestIntegrationSystemsAfterAnUpgrade(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.onSystem("CVE-2026-0001", "30.7.2", "high"))
	w.device("switch")
	w.device("nas")
	w.bind("nas", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	w.runs("switch", "exos", "30.7.1.1")
	w.exec(`DELETE FROM vuln_queue WHERE device_id = 'switch'`)
	w.exec(`DELETE FROM vuln_news`)
	w.drain()
	w.want("nobody has looked", w.lines(ownMatches))
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if n, err := w.e.Renew(w.ctx); err != nil || n != 2 {
		t.Errorf("%d devices are compared again, %v; want 2", n, err)
	}
	w.want("by the new rules", w.drain(), "switch vuln.new new_rules CVE-2026-0001 in ExtremeXOS 30.7.1.1")
}

// What somebody has suppressed for the system was about both parts, so it also counts for the one that gets the switch.
func TestIntegrationSuppressedForTheSystemOfAPart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.onSystem("CVE-2026-0001", "30.7.2", "high"), w.onSystem("CVE-2026-0002", "30.7.2", "high"), w.record("CVE-2026-0003", "server", "2.0", "low"))
	w.device("both")
	w.runs("both", "exos", "30.7.1.1")
	w.drain()
	for _, s := range []Suppression{
		{DeviceID: "both", CVE: "CVE-2026-0001"},
		{DeviceID: "both", CVE: "CVE-2026-0003"}, // it isn't the system's, and nothing else has it either
	} {
		if _, err := w.suppress(s); err != nil {
			t.Fatal(err)
		}
	}
	w.device("part")
	part := func(since time.Time) {
		t.Helper()
		if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error { return Parted(w.ctx, tx, "acme", "both", "part", since) }); err != nil {
			t.Fatal(err)
		}
	}
	const open = `SELECT cve_id FROM vuln_suppressions WHERE device_id = 'part' AND ended_at IS NULL ORDER BY 1`
	part(w.now.Add(time.Hour))
	w.want("what was suppressed before they were merged is the other one's", w.lines(open))
	part(time.Time{})
	w.want("suppressed for the part, too", w.lines(open), "CVE-2026-0001")

	w.exec(`DELETE FROM device_facts`)
	w.runs("part", "exos", "30.7.1.1")
	w.drain()
	w.want("the part has them now", w.lines(`SELECT device_id, cve_id FROM active_device_vulns ORDER BY 1, 2`), "part CVE-2026-0001", "part CVE-2026-0002")
}

// Remote Login on a Mac doesn't say what it runs on, and what the Mac announces does. A hole that only Macs have is likely there.
func TestIntegrationFromAMacsOwnWords(t *testing.T) {
	t.Parallel()
	const only = "CVE-2026-106588"
	d := dbtest.New(t)
	w := worldOn(t, d)
	c := w.record(only, "", "", "high")
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", EndIncluding: "10.6"}}}}}}
	w.load(c)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'office', 'Office', 'lan')`)
	for i, id := range []string{"mac", "other"} {
		ip, mac := fmt.Sprintf("192.0.2.%d", i+1), identity.MAC{0x02, 0, 0x5e, 0, 0, byte(i + 1)}
		w.device(id)
		w.bind(id, ip)
		w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, $2, '')`, mac.String(), id)
		w.exec(`UPDATE bindings SET mac = $1::text::macaddr WHERE device_id = $2`, mac.String(), id)
		w.ssh(ip, "10.0", nil)
		if id == "mac" {
			said := devices.Announcement{Space: "lan", MAC: mac, Kind: "mdns", Name: "Desk", At: time.Now(), Said: devices.Said{Service: "_airplay._tcp", Label: "Desk", Text: map[string]string{"model": "Mac10,1", "osvers": "98.7"}}}
			if err := pgx.BeginFunc(w.ctx, d.App, func(tx pgx.Tx) error { return devices.Note(w.ctx, tx, "acme", []devices.Announcement{said}) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	const why = `SELECT host(ip), cve_id, confidence, platform, caveats::text FROM vuln_matches ORDER BY ip`
	w.drain()
	w.want("before anybody has asked what they are", w.lines(why), "192.0.2.1 "+only+" possible unconfirmed {system}", "192.0.2.2 "+only+" possible unconfirmed {system}")
	classifier := devices.NewEngine(d.App, slog.New(slog.DiscardHandler))
	for n := 1; n > 0; {
		var err error
		if n, err = classifier.Step(w.ctx, 100); err != nil {
			t.Fatal(err)
		}
	}
	w.want("who has made them", w.lines(`SELECT device_id, value, probably FROM device_facts WHERE fact = 'maker'`), "mac Apple false")
	told := slices.DeleteFunc(w.drain(), func(e string) bool { return !strings.Contains(e, " vuln.") })
	w.want("people read of it later", told, "mac vuln.new new_data "+only)
	w.want("the Mac's is likely", w.lines(why), "192.0.2.1 "+only+" likely  {}", "192.0.2.2 "+only+" possible unconfirmed {system}")
}

// What the rules read into the same words is no news. See package classify's devices.
func TestIntegrationACorrectedSystem(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("switch")
	w.runs("switch", "exos", "30.7.1.1")
	w.drain()
	w.exec(`DELETE FROM vuln_news`)
	corrected := func(version, to string) {
		t.Helper()
		if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(w.ctx, `SELECT set_config('panoptes.correction', $1, true)`, to); err != nil {
				return err
			}
			_, err := tx.Exec(w.ctx, `UPDATE device_facts SET version = $1 WHERE device_id = 'switch'`, version)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	const queued = `SELECT device_id, rematch, baseline FROM vuln_queue`
	corrected("30.7.1.1-patch1-2", "on")
	w.want("no news", w.lines(`SELECT what FROM vuln_news`))
	w.want("compared again", w.lines(queued), "switch true true")
	w.drain()
	corrected("30.7.1.1-patch1-3", "")
	w.want("news", w.lines(`SELECT what FROM vuln_news`), "system")
	w.want("and compared as that", w.lines(queued), "switch true false")

	// The same for a firmware.
	w.drain()
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'switch', 'firmware', '2503000_000001', 0.95, false, 'port', '', '[]')`)
	w.drain()
	firmware := func(value, to string) {
		t.Helper()
		if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(w.ctx, `SELECT set_config('panoptes.correction', $1, true)`, to); err != nil {
				return err
			}
			_, err := tx.Exec(w.ctx, `UPDATE device_facts SET value = $1 WHERE fact = 'firmware'`, value)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	w.exec(`DELETE FROM vuln_news`)
	firmware("2503000_000002", "on")
	w.want("no news of its firmware", w.lines(`SELECT what FROM vuln_news`))
	w.want("compared again by it", w.lines(queued), "switch true true")
	w.drain()
	firmware("2503000_000003", "")
	w.want("news of its firmware", w.lines(`SELECT what FROM vuln_news`), "firmware")
}

// Storage says its version over mDNS, and once somebody has entered a login also over SNMP, maybe in another way. Nobody has installed
// anything then, so what that shows goes into the digest. An update after that is news.
func TestIntegrationTheFirstAnswerIsNoNews(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	before := func(id, from, version string) feed.CVE {
		c := w.record(id, "", "", "high")
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*", StartIncluding: from, EndExcluding: version,
		}}}}}}
		return c
	}
	qts := func(id, from, version string) feed.CVE {
		c := w.record(id, "", "", "high")
		c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:o:qnap:qts:*:*:*:*:*:*:*:*", StartIncluding: from, EndExcluding: version,
		}}}}}}
		return c
	}
	w.load(qts("CVE-2026-0005", "9.1.0", "9.1.3.7578"), qts("CVE-2026-0006", "9.2.0", "9.2.0.7737"), before("CVE-2026-0001", "7.2.1", "7.2.1-69057-2"), before("CVE-2026-0002", "7.2.2", "7.2.2-72806-3"), before("CVE-2026-0003", "7.3", "7.3-81180-1"), w.onSystem("CVE-2026-0004", "30.7.2", "high"))
	w.device("files")
	says := func(clue, version string) { // both facts at once, as package classify writes them
		t.Helper()
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, version, confidence, probably, clue, rule, reasons)
			VALUES ('acme', 'files', 'maker', 'Synology', '', 0.95, false, $1, '', '[]'), ('acme', 'files', 'firmware', $2, '', 0.95, false, $1, '', '[]'), ('acme', 'files', 'os', 'dsm', $2, 0.95, false, $1, '', '[]')
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, version = EXCLUDED.version, clue = EXCLUDED.clue`, clue, version)
	}
	w.drain()
	const matches = `SELECT cve_id, confidence, version, source_clue FROM active_device_vulns ORDER BY 1`
	says("mdns", "7.2-69057")
	w.want("announced, and nobody knows which update it has", w.drain())
	w.want("so that's only possible", w.lines(matches), "CVE-2026-0001 possible 7.2.1-69057 mdns")
	says("units", "7.2.1-69057-1")
	w.want("nothing to hear of at once", w.lines(`SELECT what FROM vuln_news`))
	w.want("read over SNMP", w.drain(), "files vuln.new new_data CVE-2026-0001 in Synology DSM 7.2.1-69057-1")
	w.want("it's sure now", w.lines(matches), "CVE-2026-0001 likely 7.2.1-69057-1 units")
	says("units", "7.2.2-72806-1")
	w.want("updated", w.drain(), "files vuln.new false CVE-2026-0002 in Synology DSM 7.2.2-72806-1")
	says("mdns", "7.3-81180")
	w.want("the login is gone, and it's announced again", w.drain())

	// A QNAP only announces its release and a day. Which of its two systems that is and which build, it says over SNMP.
	w.device("nas")
	nas := func(clue, firmware, system, version string) {
		t.Helper()
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, version, confidence, probably, clue, rule, reasons)
			SELECT 'acme', 'nas', x.fact, x.value, x.version, 0.95, false, $1, '', '[]' FROM (VALUES ('maker', 'QNAP', ''), ('firmware', $2, ''), ('os', $3, $4)) AS x (fact, value, version) WHERE x.value <> ''
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, version = EXCLUDED.version, clue = EXCLUDED.clue`, clue, firmware, system, version)
	}
	nas("mdns", "9.1.2-20200926", "", "")
	w.want("a QNAP is announced", w.drain())
	nas("units", "9.1.2.7533", "qts", "9.1.2.7533")
	w.want("and says over SNMP what it runs", w.drain(), "nas vuln.new new_data CVE-2026-0005 in QTS 9.1.2.7533")
	nas("units", "9.2.0.7700", "qts", "9.2.0.7700")
	w.want("somebody updates it", w.drain(), "nas vuln.new false CVE-2026-0006 in QTS 9.2.0.7700")

	// A firmware is only news for what goes by it. This switch goes by its system.
	w.device("switch")
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'switch', 'firmware', '1.0', 0.95, false, 'units', '', '[]')`)
	w.drain()
	w.exec(`UPDATE device_facts SET value = '1.1' WHERE device_id = 'switch' AND fact = 'firmware'`)
	w.runs("switch", "exos", "30.7.1.1")
	w.want("its version is known for the first time", w.drain(), "switch vuln.new new_data CVE-2026-0004 in ExtremeXOS 30.7.1.1")
}

// Whoever goes back in the database itself loses these matches. Nothing would find them again: the rules are the same, and no
// system changes.
func TestIntegrationSystemsAfterDownAndUp(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	w.load(w.onSystem("CVE-2026-0001", "30.7.2", "high"))
	for _, id := range []string{"switch", "unsure", "computer", "printer", "plug"} {
		w.device(id)
	}
	w.runs("switch", "exos", "30.7.1.1")
	w.runs("unsure", "exos", "30.7.1.1")
	w.exec(`UPDATE device_facts SET probably = true WHERE device_id = 'unsure'`)
	w.runs("computer", "linux", "")
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons)
		SELECT 'acme', x.id, x.fact, x.value, 0.95, false, 'port', '', '[]' FROM (VALUES ('printer', 'firmware', '2503000_000001'), ('plug', 'maker', 'Example')) AS x (id, fact, value)`)
	w.drain()
	const match = "switch CVE-2026-0001 system likely ExtremeXOS 30.7.1.1 snmp"
	w.want("before", w.lines(ownMatches), match)

	sqlDB := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(w.ctx, beforeMigration(t, "_vulns_own_system.sql")); err != nil {
		t.Fatal(err)
	}
	w.want("after going back", w.lines(ownMatches))
	w.exec(`DELETE FROM vuln_queue`)
	if _, err := p.Up(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("only what can be compared is", w.lines(`SELECT device_id, rematch, baseline FROM vuln_queue ORDER BY 1`), "printer true true", "switch true true")
	w.want("nobody hears of it again", w.drain())
	w.want("after going forth again", w.lines(ownMatches), match)
}

// Nothing about a server changes with the upgrade if its release was known before. Search still has to get its date.
func TestIntegrationSupportOfServersAfterAnUpgrade(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	for id, version := range map[string]string{"server": "Server 2022", "gone": "Server 2022", "guess": "Server 2022", "pc": "11 23H2", "either": "11 24H2 or Server 2025"} {
		w.device(id)
		w.runs(id, "windows", version)
	}
	w.exec(`UPDATE device_facts SET probably = true WHERE device_id = 'guess'`)
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'gone'`)
	sqlDB := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(w.ctx, beforeMigration(t, "_vulns_support_for_servers.sql")); err != nil {
		t.Fatal(err)
	}
	w.want("before", w.lines(`SELECT device_id FROM device_support`))
	w.exec(`DELETE FROM vuln_queue`)
	if _, err := p.UpByOne(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("who's written again", w.lines(`SELECT device_id, rematch, reindex, baseline FROM vuln_queue`), "server false true false")
	if _, err := p.Up(w.ctx); err != nil { // the engine is today's, and needs what came later
		t.Fatal(err)
	}
	w.want("nobody hears of it", w.drain())
}

// That somebody has found out which Windows it is doesn't mean that it's another one now.
func TestIntegrationTheSameWindows(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("server")
	w.runs("server", "windows", "10 1607 or Server 2016")
	for _, tt := range []struct {
		version string
		news    bool
	}{
		{"Server 2016 Standard", false}, {"Server 2016", false}, {"10 1607 or Server 2016", false}, {"10 1607", false},
		{"10 1809 or Server 2019", true}, {"Server 2019 Datacenter", false}, {"Server 2022 Datacenter", true},
		{"Server 2012", true}, {"Server 2012 R2 Standard", true}, {"8.1 or Server 2012 R2", false}, {"11 24H2 or Server 2025", true}, {"11 25H2", true}, {"10", true}, {"10 1607", true},
		{"11 24H2, 11 25H2, 11 26H2 or Server 2025", true}, {"11 25H2", false}, {"11 26H2", true}, {"11 24H2, 11 25H2, 11 26H2 or Server 2025", false}, {"Server 2025 Standard", false}, {"11 22H2 or 11 23H2", true}, {"11 23H2", false},
		{"11 23H2 Enterprise", false}, {"11 23H2", false}, {"11 25H2 Enterprise", true}, {"11 24H2, 11 25H2, 11 26H2 or Server 2025", false}, {"10", true}, {"10 22H2 Pro", true}, {"10 22H2", false},
	} {
		w.exec(`DELETE FROM vuln_news`)
		w.runs("server", "windows", tt.version)
		if got := len(w.lines(`SELECT what FROM vuln_news`)) > 0; got != tt.news {
			t.Errorf("that it's %s now is news: %t", tt.version, got)
		}
	}
}

// A printer says its firmware, and nothing about a system. Who made it and which model it is decide what that means.
func TestIntegrationTheFirmwareOfAPrinter(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	record := func(id, before string, numbers ...string) feed.CVE {
		c := w.record(id, "", "", "high")
		on := match.Node{Operator: "OR"}
		for _, n := range numbers {
			on.Criteria = append(on.Criteria, match.Criterion{Criteria: "cpe:2.3:h:hp:" + n + ":-:*:*:*:*:*:*:*"})
		}
		c.Configurations = []match.Configuration{{Operator: "AND", Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:o:hp:futuresmart_5:*:*:*:*:*:*:*:*", EndExcluding: before,
		}}}, on}}}
		return c
	}
	all := []string{"1ps54a", "1ps55a", "1pv49a", "1pv64a", "1pv65a", "1pv66a", "1pv67a"}                                                                                                                                   // every M528
	w.load(record("CVE-2026-0001", "2508402_000075", all...), record("CVE-2026-0002", "2508402_000075", all[:2]...), record("CVE-2026-0003", "2508402_000075", "b5l46a", "b5l47a", "b5l48a", "b5l49a", "b5l50a", "b5l54a")) // and every M577
	w.device("printer")
	w.device("plug")
	fact := func(device, name, value string, probably bool) {
		t.Helper()
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, $2, $3, 0.95, $4, 'port', '', '[]')
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, probably = EXCLUDED.probably`, device, name, value, probably)
	}
	w.drain()
	fact("plug", "maker", "Example", false)
	fact("plug", "model", "P1", false)
	w.want("without a firmware there's nothing to do", w.lines(`SELECT device_id FROM vuln_queue`))

	is := func(what string, events []string, want ...string) {
		t.Helper()
		w.want(what+": events", w.drain(), events...)
		w.want(what, w.lines(`SELECT cve_id, confidence, caveats::text, product, version, source_clue FROM active_device_vulns ORDER BY 1`), want...)
	}
	fact("printer", "firmware", "2503000_000001", false)
	is("nobody knows who made it", nil)
	fact("printer", "maker", "HP", false)
	const itself = " HP FutureSmart 5 2503000_000001 port"
	is("nor which one it is", nil, "CVE-2026-0001 possible {system}"+itself, "CVE-2026-0002 possible {system}"+itself, "CVE-2026-0003 possible {system}"+itself)
	fact("printer", "model", "LaserJet MFP M528", true)
	is("only probably", nil, "CVE-2026-0001 possible {system}"+itself, "CVE-2026-0002 possible {system}"+itself, "CVE-2026-0003 possible {system}"+itself)
	fact("printer", "model", "LaserJet MFP M528", false)
	is("the model is known", []string{"printer vuln.new new_data CVE-2026-0001 in HP FutureSmart 5 2503000_000001"},
		"CVE-2026-0001 likely {}"+itself, "CVE-2026-0002 possible {model}"+itself)
	fact("printer", "firmware", "2508402_000075", false)
	is("it's updated", nil)
	fact("printer", "firmware", "2503000_000001", false)
	is("and back, which people have heard of", nil, "CVE-2026-0001 likely {}"+itself, "CVE-2026-0002 possible {model}"+itself)
	fact("printer", "model", "Color LaserJet MFP M577", false)
	is("it was another model", []string{"printer vuln.new new_data CVE-2026-0003 in HP FutureSmart 5 2503000_000001"}, "CVE-2026-0003 likely {}"+itself)
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'printer'`)
	is("retired", nil)
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'printer'`)
	is("and back", nil, "CVE-2026-0003 likely {}"+itself)

	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if n, err := w.e.Renew(w.ctx); err != nil || n != 1 {
		t.Errorf("%d devices are compared again, %v; want the printer", n, err)
	}
	is("by other rules", nil, "CVE-2026-0003 likely {}"+itself)
	deletiontest.Allow(t, d.App, "acme")
	deletiontest.Delete(t, d.App, "acme", "printer")
	deletiontest.NothingLeft(t, d.App, d.OwnerURL, "acme", "printer")
}

// The controllers in servers. For an iDRAC9, the type of the device counts too, because other things by Dell have such versions. An
// iLO is the same in every server, whichever ones the CVE names.
func TestIntegrationTheControllersOfServers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	record := func(id, software, before, machine string) feed.CVE {
		c := w.record(id, "", "", "high")
		c.Configurations = []match.Configuration{{Operator: "AND", Nodes: []match.Node{
			{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:o:" + software + ":*:*:*:*:*:*:*:*", EndExcluding: before}}},
			{Operator: "OR", Criteria: []match.Criterion{{Criteria: "cpe:2.3:h:" + machine + ":-:*:*:*:*:*:*:*"}}},
		}}}
		return c
	}
	w.load(record("CVE-2026-0001", "dell:idrac9_firmware", "7.00.00.181", "dell:idrac9"), record("CVE-2026-0002", "hp:integrated_lights-out_5_firmware", "2.44", "hpe:example_server"))
	for id, facts := range map[string]map[string]string{
		"idrac":        {"maker": "Dell", "firmware": "7.00.00.171"},
		"another-dell": {"maker": "Dell", "firmware": "7.00.00.171"},
		"ilo":          {"maker": "HP", "model": "iLO 5", "firmware": "2.43"},
	} {
		w.device(id)
		if id != "another-dell" {
			w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, 'remote management', 1, 'x', '[]', 1, now())`, id)
		}
		for name, value := range facts {
			w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, $2, $3, 0.95, false, 'port', '', '[]')`, id, name, value)
		}
	}
	w.drain()
	const has = `SELECT device_id, cve_id, confidence, caveats::text, product, version, source_clue FROM active_device_vulns ORDER BY 1, 2`
	w.want("what they have", w.lines(has), "idrac CVE-2026-0001 likely {} iDRAC9 7.00.00.171 port", "ilo CVE-2026-0002 likely {} iLO 5 2.43 port")
	w.exec(`UPDATE device_facts SET value = CASE device_id WHEN 'ilo' THEN '2.44' ELSE '7.00.00.181' END WHERE fact = 'firmware'`)
	w.drain()
	w.want("both are updated", w.lines(has))
}

// From what a switch says about itself to what it has. Newer ones only say their release if they have no patches, and that's all
// of the version then: older than the same release with any patch.
func TestIntegrationFromASwitchsOwnWords(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	w.load(w.onSystem("CVE-2026-0001", "39.8.7.6-patch1-9", "high"))
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'office', 'Office', 'lan')`)
	for id, says := range map[string]string{
		"unpatched":  "Extreme Networks Switch Engine (0000-24P-8XE-SwitchEngine) version 39.8.7.6 by release-manager on Sun Jan 5 10:00:00 AM UTC 2020",
		"stack":      "ExtremeXOS (Stack) version 39.8.7.6 by release-manager on Sun Jan 5 10:00:00 AM UTC 2020",
		"one-before": "ExtremeXOS (X000-24t) version 39.8.7.6 39.8.7.6-patch1-8 by release-manager on Sun Jan 5 10:00:00 EST 2020",
		"repaired":   "ExtremeXOS (X000-24t) version 39.8.7.6 39.8.7.6-patch1-9 by release-manager on Sun Jan 5 10:00:00 EST 2020",
		"unreadable": "ExtremeXOS (X000-24t) version 39.8.7.6 ",
	} {
		w.device(id)
		w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
			VALUES ('acme', 'i-' || $1::text, $1, ('192.0.2.' || (SELECT count(*) + 1 FROM infrastructure_devices))::inet, 'office', 'lan', $1)`, id)
		w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, description, object_id, answered_at, system_at, interfaces_at, addresses_at, neighbors_at, forwarding_at)
			VALUES ('acme', 'i-' || $1::text, $2, '1.3.6.1.4.1.1916.2.9999', now(), now(), now(), now(), now(), now())`, id, says)
	}
	classifier := devices.NewEngine(d.App, slog.New(slog.DiscardHandler))
	for {
		n, err := classifier.Step(w.ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	w.drain()
	w.want("what they have", w.lines(ownMatches),
		"one-before CVE-2026-0001 system likely ExtremeXOS 39.8.7.6-patch1-8 snmp",
		"stack CVE-2026-0001 system likely ExtremeXOS 39.8.7.6 snmp",
		"unpatched CVE-2026-0001 system likely ExtremeXOS 39.8.7.6 snmp")
}

// A firmware counts by name as well, if it says its version and who made the device.
func TestIntegrationFirmwareByName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, id := range []string{"printer", "nameless"} {
		w.device(id)
	}
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons)
		SELECT 'acme', x.id, x.fact, x.value, 0.95, false, 'port', '', '[]' FROM (VALUES
			('printer', 'firmware', '2503000_000001'), ('printer', 'maker', 'HP'), ('nameless', 'firmware', '2503000_000001')) AS x (id, fact, value)`)
	c := w.record("CVE-2024-0001", "", "", "high")
	c.Status, c.Named = "Received", []vendor.Named{{Vendor: "hp", Product: "futuresmart_5", Says: "before the newest"}}
	w.load(c)
	w.want("nobody uses it", w.drain())
	w.want("on the printer's page", w.byName("printer"), `HP FutureSmart 5 "2503000_000001" on []: 1, 0 exploited: 0001`)
	w.want("nobody knows who made the other one", w.byName("nameless"))
	w.want("the matches", w.lines(ownMatches))
}

// The NVD can have a CVE without any product. If somebody has read its maker's notice, it's compared all the same: whether the device was
// there first or the CVE, and also if the notice has only come in with newer rules.
func TestIntegrationACVEThatOnlyANoticeDescribes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	bare := func(id string) feed.CVE {
		c := w.record(id, "", "", "high")
		c.Configurations = nil
		return c
	}
	w.load(bare("CVE-2023-46273"))
	for device, version := range map[string]string{"open": "10.6r4", "repaired": "10.6r5"} {
		w.device(device)
		w.runs(device, "hiveos", version)
	}
	w.want("it's only possible, so nobody is told", w.drain())
	first := "open CVE-2023-46273 system possible HiveOS (IQ Engine) 10.6r4 snmp"
	w.want("the CVE was there first", w.lines(ownMatches), first)

	w.step(time.Hour)
	w.load(bare("CVE-2023-46272"), bare("CVE-2023-46273"), bare("CVE-2023-99999"))
	w.drain()
	both := []string{"open CVE-2023-46272 system possible HiveOS (IQ Engine) 10.6r4 snmp", first}
	w.want("the devices were there first", w.lines(ownMatches), both...)

	// As a version of Panoptes without these notices has left it.
	w.exec(`DELETE FROM vuln_cve_products WHERE product = 'iq_engine'`)
	w.exec(`DELETE FROM vuln_device_matches`)
	w.exec(`UPDATE vuln_rules SET rules = rules - 1`)
	if _, err := w.e.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.drain()
	w.want("with newer rules", w.lines(ownMatches), both...)

	w.step(time.Hour)
	rejected := bare("CVE-2023-46272")
	rejected.Status, rejected.Modified = feed.Rejected, w.now
	w.load(rejected, bare("CVE-2023-46273"), bare("CVE-2023-99999"))
	w.drain()
	w.want("once it's rejected", w.lines(ownMatches), first)
}
