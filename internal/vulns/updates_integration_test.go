//go:build integration

package vulns

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

func (w *world) needed() []Update {
	w.t.Helper()
	list, err := Updates(w.ctx, w.pool, NewRepairs(), "acme", w.now, w.now.AddDate(0, 0, -30))
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

// updates returns what to update, one line each: what, on how many devices, what it ends, what stays open, and what's there now.
func (w *world) updates() []string {
	w.t.Helper()
	var out []string
	for _, u := range w.needed() {
		what := u.Name
		switch u.Kind {
		case FirmwareUpdate:
			what = "firmware of " + u.Maker + " " + u.Type
		case PackageUpdate:
			what += " from " + u.Distribution + map[Without]string{NotYet: ", not yet", NoMore: ", no more"}[u.Without]
		case SystemUpdate:
			what += " with all of it"
		case StorageUpdate:
			what += " on storage"
		case SoftwareUpdate:
		}
		if u.AtLeast != "" {
			what += " to " + u.AtLeast + map[bool]string{true: "+"}[u.Later]
		}
		var parts []string
		for _, p := range u.Parts {
			parts = append(parts, p.Product+" "+p.Version+map[bool]string{true: " with it"}[p.Included]+map[bool]string{true: " to " + p.AtLeast}[p.AtLeast != ""]+fmt.Sprintf(" on %d", p.Devices))
		}
		out = append(out, fmt.Sprintf("%s: %d devices, %d probably, ends %d with %d critical %d high %d exploited, %d stay with %d, since %s: %s", what, u.Devices, u.Probably, u.Vulnerabilities, u.Critical, u.High, u.Exploited,
			u.Open, u.OpenExploited, u.Since.UTC().Format(time.DateOnly), strings.Join(parts, ", ")))
	}
	return out
}

// has adds a device with software on its ports from 80 on, at the next free address.
func (w *world) has(id string, software ...string) (ip string) {
	w.t.Helper()
	n := 0
	if err := w.pool.QueryRow(w.ctx, `SELECT count(*) FROM bindings`).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	ip = fmt.Sprintf("192.0.2.%d", n+1)
	w.device(id)
	w.bind(id, ip)
	for i, s := range software {
		w.serve(ip, 80+i, w.long(), "", s)
	}
	return ip
}

func (w *world) is(id, typ, maker string, probably bool) {
	w.t.Helper()
	if typ != "" {
		w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, 1, 'x', '[]', 1, $3)`, id, typ, w.now)
	}
	if maker != "" {
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, 'maker', $2, 1, $3, 'mac', '', '[]')`, id, maker, probably)
	}
}

func (w *world) exos(id string) {
	w.t.Helper()
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, version, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, 'os', 'exos', '33.5.1.6', 1, false, 'snmp', '', '[]')`, id)
}

func (w *world) hide(device, cve string, port any) {
	w.t.Helper()
	w.exec(`INSERT INTO vuln_suppressions (suppression_id, org_id, device_id, cve_id, port, reason, note, created_by, created_at) VALUES ($1 || $2, 'acme', $1, $2, $3, 'accepted', '', 'u1', $4)`, device, cve, port, w.now)
}

// naming changes what a record names.
func naming(c feed.CVE, list ...match.Criterion) feed.CVE {
	for i := range list {
		list[i].Vulnerable = true
	}
	c.Configurations = []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: list}}}}
	return c
}

const exosName, serverName = "cpe:2.3:o:extremenetworks:exos:*:*:*:*:*:*:*:*", "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*"

// One line is one thing that somebody does. Two devices are on the same one if the same person would do the same on both.
func TestIntegrationUpdates(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "critical"), w.record("CVE-2024-0002", "server", "1.8", "high"), w.record("CVE-2024-0003", "web", "3.0", "medium"),
		w.record("CVE-2024-0004", "web", "1.5", "high"), naming(w.record("CVE-2024-0005", "", "", "high"), match.Criterion{Criteria: exosName, EndExcluding: "33.6"}), w.record("CVE-2024-0006", "old", "", "medium"))
	w.kev("CVE-2024-0004", "CVE-2024-0006")
	add := func(id, typ, maker string, probably bool, software ...string) {
		t.Helper()
		w.has(id, software...)
		w.is(id, typ, maker, probably)
	}
	add("pc-1", "general purpose", "Dell", false, "server:1.4")
	w.drain()
	w.step(24 * time.Hour)
	add("pc-2", "general purpose", "", false, "server:1.5")
	add("pc-3", "", "", false, "server:1.5", "old:7")
	add("ap-1", "WAP", "Extreme Networks", false, "server:1.4")
	add("ap-2", "WAP", "Extreme Networks", true, "server:1.4", "web:2.0")
	add("ap-3", "", "Extreme Networks", false, "server:1.4")
	add("cam-1", "webcam", "Axis", false, "web:1.4", "server:1.4")
	add("cam-2", "webcam", "Axis", false, "server:1.4")
	add("pi", "webcam", "Raspberry Pi", false, "server:1.4")
	add("nas", "storage-misc", "Synology", false, "server:1.4")
	add("switch", "switch", "Extreme Networks", false, "server:1.9")
	w.exos("switch")
	add("switch-2", "switch", "Extreme Networks", false, "web:1.4")
	w.exos("switch-2")
	w.drain()
	want := []string{
		"firmware of Axis webcam: 1 devices, 0 probably, ends 4 with 1 critical 2 high 1 exploited, 0 stay with 0, since 2026-12-02: server 1.4 on 1, web 1.4 on 1",
		"firmware of Extreme Networks switch: 1 devices, 0 probably, ends 2 with 0 critical 1 high 1 exploited, 0 stay with 0, since 2026-12-02: web 1.4 on 1",
		"old: 1 devices, 0 probably, ends 1 with 0 critical 0 high 1 exploited, 0 stay with 0, since 2026-12-02: old 7 on 1",
		"server to 2.0: 4 devices, 0 probably, ends 2 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-01: server 1.4 on 2, server 1.5 on 2",
		"firmware of Extreme Networks WAP: 2 devices, 1 probably, ends 3 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-02: server 1.4 on 2, web 2.0 on 1",
		"firmware of Axis webcam: 1 devices, 0 probably, ends 2 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-02: server 1.4 on 1",
		"firmware of Extreme Networks : 1 devices, 0 probably, ends 2 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-02: server 1.4 on 1",
		"server on storage to 2.0: 1 devices, 0 probably, ends 2 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-02: server 1.4 on 1",
		// Nobody says that ExtremeXOS 33.6 repairs what's in it, too. What attackers use in it is apart.
		"ExtremeXOS with all of it to 33.6: 2 devices, 0 probably, ends 1 with 0 critical 1 high 0 exploited, 1 stay with 0, since 2026-12-02: ExtremeXOS 33.5.1.6 on 2, server 1.9 with it on 1",
	}
	w.want("all of it", w.updates(), want...)

	// Whoever hasn't been seen for a month doesn't count, and neither does what somebody has suppressed.
	w.exec(`UPDATE devices SET first_seen = $1, last_seen = $1 WHERE device_id IN ('pc-1', 'nas')`, w.now.AddDate(0, 0, -31))
	w.hide("pi", "CVE-2024-0001", 80)
	w.hide("pi", "CVE-2024-0002", nil)
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'cam-2'`)
	w.want("some are gone", w.updates(), want[0], want[1], want[2],
		"firmware of Extreme Networks WAP: 2 devices, 1 probably, ends 3 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-02: server 1.4 on 2, web 2.0 on 1",
		"server to 2.0: 2 devices, 0 probably, ends 2 with 1 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-02: server 1.5 on 2", want[6], want[8])
	w.exec(`DELETE FROM vuln_matches`)
	w.exec(`DELETE FROM vuln_device_matches`)
	w.want("nothing", w.updates())
}

// Whoever updates a server does it for all of its versions. So attackers using a hole in one of them makes it urgent for the device, and not for a version.
func TestIntegrationUpdatesAreUrgentForADevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "1.5", "high"))
	w.kev("CVE-2024-0002")
	w.has("both", "server:1.4", "server:1.5")
	w.has("newer", "server:1.5")
	w.drain()
	w.want("one line for each", w.updates(),
		"server to 2.0: 1 devices, 0 probably, ends 2 with 0 critical 2 high 1 exploited, 0 stay with 0, since 2026-12-01: server 1.4 on 1, server 1.5 on 1",
		"server to 2.0: 1 devices, 0 probably, ends 1 with 0 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-01: server 1.5 on 1")
}

// Ten devices with one critical hole each, and all of them different, aren't as bad as one with two. After that, it's how many need it.
func TestIntegrationUpdatesByTheWorstDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	list := []feed.CVE{w.record("CVE-2024-0001", "web", "3.0", "critical"), w.record("CVE-2024-0002", "web", "3.0", "critical"), w.record("CVE-2024-0003", "few", "3.0", "critical")}
	for i := range 4 {
		list = append(list, w.record(fmt.Sprintf("CVE-2024-010%d", i), "few", "3.0", "high"))
	}
	for i := range 10 {
		version := fmt.Sprintf("1.%d", i)
		list = append(list, naming(w.record(fmt.Sprintf("CVE-2024-020%d", i), "", "", "critical"), match.Criterion{Criteria: serverName, StartIncluding: version, EndExcluding: fmt.Sprintf("1.%d.5", i)},
			match.Criterion{Criteria: serverName, StartIncluding: "2.0", EndExcluding: "2.1"}))
		w.has(fmt.Sprintf("server-%d", i), "server:"+version)
	}
	w.load(list...)
	w.has("web-1", "web:2.0")
	w.has("few-1", "few:2.0")
	w.drain()
	var names []string
	for _, u := range w.needed() {
		names = append(names, fmt.Sprintf("%s on %d, %d critical", u.Name, u.Devices, u.Critical))
	}
	if len(names) == 0 || names[0] != "web on 1, 2 critical" {
		t.Errorf("the worst device doesn't come first: %q", names)
	}
	// All have one critical hole on their worst device now, and four high ones don't count for more than another device.
	w.hide("web-1", "CVE-2024-0002", nil)
	w.has("web-2", "web:2.0")
	w.drain()
	first := w.needed()[0]
	if first.Name != "web" || first.Devices != 2 {
		t.Errorf("what most devices need doesn't come first: %s on %d", first.Name, first.Devices)
	}
}

// However many ports and addresses have it, it's one device and one CVE. A port where somebody has suppressed it says nothing about the others.
func TestIntegrationUpdatesOnManyPorts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "2.0", "medium"))
	w.has("d1", "server:1.4", "server:1.4", "server:1.4")
	w.bind("d1", "192.0.2.99")
	w.serve("192.0.2.99", 443, w.long(), "", "server:1.4")
	w.drain()
	const all = "server to 2.0: 1 devices, 0 probably, ends 2 with 0 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-01: server 1.4 on 1"
	w.want("four ports", w.updates(), all)
	w.hide("d1", "CVE-2024-0001", 80)
	w.want("one is suppressed", w.updates(), all)
	for _, port := range []int{81, 82, 443} {
		w.exec(`INSERT INTO vuln_suppressions (suppression_id, org_id, device_id, cve_id, port, reason, note, created_by, created_at) VALUES ($1, 'acme', 'd1', 'CVE-2024-0001', $2, 'accepted', '', 'u1', $3)`, fmt.Sprint(port), port, w.now)
	}
	w.want("all are", w.updates(), "server to 2.0: 1 devices, 0 probably, ends 1 with 0 critical 0 high 0 exploited, 0 stay with 0, since 2026-12-01: server 1.4 on 1")

	// Nobody can fill the list with one device.
	var many []string
	var list []feed.CVE
	for i := range mostOnDevice + 5 {
		many = append(many, fmt.Sprintf("p%d:1.0", i))
		list = append(list, w.record(fmt.Sprintf("CVE-2024-10%02d", i), fmt.Sprintf("p%d", i), "2.0", "medium"))
	}
	w.load(list...)
	w.has("d2", many...)
	w.drain()
	if n := len(w.updates()); n != 1+mostOnDevice {
		t.Errorf("%d lines", n)
	}
}

// Who needs it is exactly who counts, by name.
func TestIntegrationDevicesOfAnUpdate(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "1.5", "high"), naming(w.record("CVE-2024-0005", "", "", "high"), match.Criterion{Criteria: exosName, EndExcluding: "33.6"}))
	w.kev("CVE-2024-0002")
	for i := range 4 {
		id := fmt.Sprintf("d%d", i)
		w.has(id, "server:1.8")
		if i < 3 {
			w.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'user', $2, $3, $3)`, id, []string{"web-c", "Web-a", "web-b"}[i], w.now)
		}
	}
	w.has("d4", "server:1.4", "server:1.8")
	w.has("sw", "server:1.8")
	w.is("sw", "switch", "Extreme Networks", false)
	w.exos("sw")
	w.drain()
	list := w.needed()
	want := map[string][]string{
		"server true": {"d4  192.0.2.5: server 1.4, server 1.8"}, "server false": {"d1 Web-a 192.0.2.2: server 1.8", "d2 web-b 192.0.2.3: server 1.8", "d0 web-c 192.0.2.1: server 1.8", "d3  192.0.2.4: server 1.8"},
		"ExtremeXOS false": {"sw  192.0.2.6: ExtremeXOS 33.5.1.6, server 1.8 with it"},
	}
	ids := map[string]bool{}
	for _, u := range list {
		ids[u.ID] = true
		of := func(most int) (out []string) {
			devices, err := DevicesOf(w.ctx, w.pool, "acme", u, most)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range devices {
				var parts []string
				for _, p := range d.Parts {
					parts = append(parts, p.Product+" "+p.Version+map[bool]string{true: " with it"}[p.Included])
				}
				out = append(out, d.ID+" "+d.Name+" "+d.IP+": "+strings.Join(parts, ", "))
			}
			return out
		}
		key := fmt.Sprint(u.Name, " ", u.urgent)
		w.want(key, of(100), want[key]...)
		if n := len(want[key]); n != u.Devices {
			t.Errorf("%s: %d devices, and it counts %d", key, n, u.Devices)
		}
		w.want("the first of "+key, of(1), want[key][:1]...)
	}
	if len(list) != 3 || len(ids) != 3 {
		t.Errorf("%d updates with %d IDs", len(list), len(ids))
	}
	for i, u := range w.needed() {
		if u.ID != list[i].ID {
			t.Errorf("%s has another ID the next time", u.Name)
		}
	}
}

// What a device was last known to run counts where nothing newer is known. This asks in many small questions, and the views in one: both have to
// find the same.
func TestIntegrationUpdatesSeeWhatTheViewsSee(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "1.5", "high"), w.record("CVE-2024-0003", "web", "3.0", "medium"))
	w.has("now", "server:1.4", "web:2.0")
	w.has("part", "web:2.0")
	w.has("whole", "server:1.4")
	w.has("gone", "server:1.4")
	w.has("visitor", "server:1.4")
	w.drain()
	w.hide("now", "CVE-2024-0001", 80)
	w.hide("part", "CVE-2024-0002", nil) // it goes along with the device that this is a part of
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'whole' WHERE device_id = 'part'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', $1)`, w.now)
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'visitor'`, w.now)
	w.drain()
	// Its last scan was at an address that it doesn't have any more, and had an old server there.
	w.exec(`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete) VALUES ('acme', 'gone', 'lan', 4, $1, false, '{198.51.100.7}', true)`, w.now)
	w.exec(`INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, address_space_id, ip, transport, port, product, version, evidence, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at)
		SELECT 'acme', 'gone', 'lan 198.51.100.7 tcp 8080', id, 'last_service', 'lan', '198.51.100.7', 'tcp', 8080, 'server', '1.2', '', 'scan', 'likely', '{}', '', 'cpe:2.3:a:example:server:1.2:*:*:*:*:*:*:*', '{}', $1
		FROM unnest('{CVE-2024-0001,CVE-2024-0002}'::text[]) id ON CONFLICT DO NOTHING`, w.now)
	views := func() []string {
		return w.lines(`
			SELECT DISTINCT p.device_id, p.cpe, p.cve_id FROM (
				SELECT h.device_id, m.cpe, m.cve_id, m.port FROM vuln_matches m JOIN active_services s USING (org_id, address_space_id, ip, transport, port)
				JOIN live_service_holders h USING (org_id, address_space_id, ip, generation) WHERE m.org_id = 'acme' AND m.confidence = 'likely'
				UNION ALL
				SELECT device_id, cpe, cve_id, port FROM active_device_vulns WHERE org_id = 'acme' AND confidence = 'likely') p
			JOIN devices d ON d.org_id = 'acme' AND d.device_id = p.device_id AND d.status NOT IN ('retired', 'merged') AND NOT (d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id))
			WHERE NOT `+Suppressed("'acme'", "p.device_id", "p.cve_id", "p.port", "$1::timestamptz")+` ORDER BY 1, 2, 3`, w.now)
	}
	here := func() (out []string) {
		found, err := likelyOn(w.ctx, w.pool, "acme", w.now, w.now.AddDate(0, 0, -30))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range found {
			for _, s := range d.software {
				for _, c := range s.cves {
					out = append(out, d.id+" "+s.cpe+" "+c.id)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	want := views()
	w.want("the last scan counts", here(), want...)
	if !slices.ContainsFunc(want, func(line string) bool { return strings.HasPrefix(line, "gone ") && strings.Contains(line, ":1.2:") }) {
		t.Errorf("the views don't go by the last scan, so this says nothing: %q", want)
	}
	// Visitor status applies to current and last-known software alike. A device marked known still counts.
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'gone'`, w.now)
	withoutVisitors := here()
	w.want("neither visitor counts", withoutVisitors, views()...)
	for _, line := range withoutVisitors {
		if strings.HasPrefix(line, "gone ") || strings.HasPrefix(line, "visitor ") {
			t.Errorf("a visitor was included: %s", line)
		}
	}
	w.exec(`UPDATE devices SET known = true WHERE device_id = 'gone'`)
	w.want("a known device still counts", here(), want...)
	w.exec(`UPDATE devices SET known = false, visitor_since = NULL WHERE device_id = 'gone'`)

	// The last observation and the current address belong in different fields.
	var observed Update
	for _, u := range w.needed() {
		if _, included := u.devices["gone"]; included {
			observed = u
			break
		}
	}
	checkAddress := func(current, last string) {
		t.Helper()
		devices, err := DevicesOf(w.ctx, w.pool, "acme", observed, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devices {
			if d.ID == "gone" {
				if d.IP != current || d.LastKnownIP != last {
					t.Errorf("current %q, last %q, want %q and %q", d.IP, d.LastKnownIP, current, last)
				}
				return
			}
		}
		t.Fatal("the device with an old service is missing")
	}
	checkAddress("192.0.2.4", "")
	w.exec(`UPDATE bindings SET contested = true WHERE device_id = 'gone'`)
	checkAddress("", "198.51.100.7")
	w.exec(`UPDATE bindings SET contested = false WHERE device_id = 'gone'`)
	w.exec(`UPDATE device_last_scans SET settled_ips = '{192.0.2.4}'`)
	want = views()
	w.want("what answers there now counts again", here(), want...)
	if !slices.ContainsFunc(want, func(line string) bool { return strings.HasPrefix(line, "gone ") && strings.Contains(line, ":1.4:") }) {
		t.Errorf("the views still go by the last scan: %q", want)
	}
}

// A distribution's package has another version in each release, and it's still the same thing to do. What it hasn't repaired stays open.
func TestIntegrationUpdatesOfPackages(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.sshCVE("CVE-2024-0001", "9.8", "high", false), w.sshCVE("CVE-2024-0002", "9.8", "critical", false))
	w.kev("CVE-2024-0002")
	if _, err := w.c.ApplyDistroFixes(w.ctx, &feed.DistroFixes{Distro: catalog.Ubuntu, Version: "v1", AsOf: w.now, License: feed.UbuntuLicense, Entries: []feed.DistroFix{
		{Release: "noble", Package: "openssh", CVE: "CVE-2024-0001", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.9"},
		{Release: "noble", Package: "openssh", CVE: "CVE-2024-0002", Status: feed.DistroNotAffected},
		{Release: "jammy", Package: "openssh", CVE: "CVE-2024-0001", Status: feed.DistroFixed, FixedVersion: "1:8.9p1-3ubuntu0.99"},
		{Release: "jammy", Package: "openssh", CVE: "CVE-2024-0002", Status: feed.DistroOpen},
	}}); err != nil {
		t.Fatal(err)
	}
	for i, says := range []string{"9.6p1 Ubuntu-3ubuntu13.2", "9.6p1 Ubuntu-3ubuntu13.4", "8.9p1 Ubuntu-3ubuntu0.6", "8.9p1 Ubuntu-3ubuntu0.99", "9.6p1 Ubuntu-3ubuntu13.9"} {
		ip := w.has(fmt.Sprintf("d%d", i+1))
		version, _, _ := strings.Cut(says, " ")
		w.serveSSH(ip, version, "Ubuntu", "SSH-2.0-OpenSSH_"+says)
	}
	w.serveSSH(w.has("upstream"), "9.0", "", "SSH-2.0-OpenSSH_9.0")
	w.exec(`UPDATE active_services SET protocol = 'ssh'`)
	w.drain()
	w.want("two releases", w.updates(),
		"OpenSSH to 9.8: 1 devices, 0 probably, ends 2 with 1 critical 1 high 1 exploited, 0 stay with 0, since 2026-12-01: OpenSSH 9.0 on 1",
		"openssh from Ubuntu, not yet: 1 devices, 0 probably, ends 1 with 1 critical 0 high 1 exploited, 0 stay with 0, since 2026-12-01: OpenSSH 8.9p1 on 1",
		// It has a repair for one hole, and none for the one that attackers use.
		"openssh from Ubuntu: 1 devices, 0 probably, ends 1 with 0 critical 1 high 0 exploited, 1 stay with 1, since 2026-12-01: OpenSSH 8.9p1 to 1:8.9p1-3ubuntu0.99 on 1",
		"openssh from Ubuntu: 2 devices, 0 probably, ends 1 with 0 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-01: OpenSSH 9.6p1 to 1:9.6p1-3ubuntu13.9 on 2")
}

// Two makers' next versions are two things to do, and a branch can have its own.
func TestIntegrationUpdatesByBranch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(naming(w.record("CVE-2024-0001", "", "", "high"), match.Criterion{Criteria: serverName, EndExcluding: "1.9"}, match.Criterion{Criteria: serverName, StartIncluding: "2.0", EndExcluding: "2.4"}))
	w.has("d1", "server:1.4")
	w.has("d2", "server:1.8")
	w.has("d3", "server:2.1")
	w.drain()
	w.want("two branches", w.updates(),
		"server to 1.9: 2 devices, 0 probably, ends 1 with 0 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-01: server 1.4 on 1, server 1.8 on 1",
		"server to 2.4: 1 devices, 0 probably, ends 1 with 0 critical 1 high 0 exploited, 0 stay with 0, since 2026-12-01: server 2.1 on 1")
}

// factsRead counts the devices used to look up the facts for one inventory snapshot.
type factsRead struct {
	reading bool
	rows    int64
}

func (f *factsRead) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	f.reading = strings.Contains(d.SQL, "coalesce(m.probably, false)")
	return ctx
}

func (f *factsRead) TraceQueryEnd(_ context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if f.reading {
		f.rows += d.CommandTag.RowsAffected()
	}
}

// A switch can have only its own software in the report. The other devices need no facts lookup.
func TestIntegrationUpdatesFactsOfOnlyReportDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(naming(w.record("CVE-2024-0005", "", "", "high"), match.Criterion{Criteria: exosName, EndExcluding: "33.6"}))
	w.device("switch")
	w.exos("switch")
	w.exec(`UPDATE devices SET known = true, visitor_since = $1 WHERE device_id = 'switch'`, w.now)
	w.device("unrelated")
	w.device("guest")
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'guest'`, w.now)
	w.drain()
	first := w.now.Add(-48 * time.Hour)
	w.exec(`UPDATE vuln_device_cves SET first_seen = $1 WHERE device_id = 'switch'`, first)
	facts := &factsRead{}
	cfg := w.pool.Config()
	cfg.ConnConfig.Tracer = facts
	pool, err := pgxpool.NewWithConfig(w.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	got, err := likelyOn(w.ctx, pool, "acme", w.now, w.now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if facts.rows != 1 || len(got) != 1 || got[0].id != "switch" {
		t.Fatalf("read %d fact rows, found %d devices, want the switch alone", facts.rows, len(got))
	}
	list := w.needed()
	if len(list) != 1 || list[0].devices["switch"] == nil || !list[0].Since.Equal(first) {
		t.Fatalf("want the switch since %v, got %v", first, list)
	}
}

// The inventory's shorter query must agree with the effective type and facts even
// while a person's choice is still being applied or has just been taken back.
func TestIntegrationUpdatesRespectDeviceChoices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.has("one", "server:1.4")
	w.is("one", "switch", "Extreme", true)
	w.exos("one")
	w.device("part")
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'one' WHERE device_id = 'part'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'one', $1)`, w.now)
	w.drain()
	check := func(typ, maker string, probably bool, system string) {
		t.Helper()
		list, err := likelyOn(w.ctx, w.pool, "acme", w.now, w.now.AddDate(0, 0, -30))
		if err != nil || len(list) != 1 {
			t.Fatalf("expected one device, got %d, error %v", len(list), err)
		}
		d := list[0]
		if d.id != "one" || d.typ != typ || d.maker != maker || d.probably != probably || d.system != system {
			t.Fatalf("got %q %q %q %t %q, want one %q %q %t %q", d.id, d.typ, d.maker, d.probably, d.system, typ, maker, probably, system)
		}
	}
	check("switch", "Extreme", true, "exos")
	w.exec(`UPDATE device_facts SET probably = true WHERE fact = 'os'`)
	check("switch", "Extreme", true, "")
	w.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', 'one', 'router', 'u1', $1)`, w.now)
	check("router", "Extreme", true, "")
	w.exec(`DELETE FROM device_type_choices`)
	w.exec(`INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'part', 'maker', 'Juniper', 'u1', $1)`, w.now)
	check("switch", "Juniper", false, "")
	w.exec(`UPDATE device_fact_choices SET set_aside = true`)
	check("switch", "Extreme", true, "")
	w.exec(`DELETE FROM device_fact_choices`)
	w.exec(`INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'one', 'os', 'junos', 'u1', $1)`, w.now)
	check("switch", "Extreme", true, "junos")
	w.exec(`UPDATE device_facts SET clue = 'user', probably = false`)
	w.exec(`DELETE FROM device_fact_choices`)
	check("switch", "", false, "")
}

// undoOnSuppression splits the merged device between reading its software and reading its suppressions.
type undoOnSuppression struct{ undo func() }

func (u *undoOnSuppression) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if u.undo != nil && strings.Contains(d.SQL, "FROM vuln_suppressions x") {
		u.undo()
		u.undo = nil
	}
	return ctx
}

func (*undoOnSuppression) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestIntegrationUpdatesDuringUndo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.has("whole", "server:1.4")
	w.device("part")
	w.drain()
	w.hide("part", "CVE-2024-0001", nil)
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'whole' WHERE device_id = 'part'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', $1)`, w.now)
	w.want("before undo", w.updates())
	undo := &undoOnSuppression{undo: func() {
		w.exec(`WITH apart AS (DELETE FROM device_aliases WHERE old_device_id = 'part'),
			back AS (UPDATE devices SET status = 'active', merged_into = NULL WHERE device_id = 'part')
			UPDATE bindings SET device_id = 'part' WHERE device_id = 'whole'`)
	}}
	cfg := w.pool.Config()
	cfg.ConnConfig.Tracer = undo
	pool, err := pgxpool.NewWithConfig(w.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	got, err := likelyOn(w.ctx, pool, "acme", w.now, w.now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if undo.undo != nil || len(got) != 0 {
		t.Fatalf("undo ran %v, saw %d devices during undo", undo.undo == nil, len(got))
	}
	w.want("after undo", w.updates())
}

// asking counts how often somebody reads the records about a product, and can do something right before or after that.
type asking struct {
	db.Querier
	read   *atomic.Int32
	before *atomic.Pointer[func()]
	after  *atomic.Pointer[func()]
}

func (a asking) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if !strings.Contains(sql, "c.vendor_configurations") {
		return a.Querier.Query(ctx, sql, args...)
	}
	a.read.Add(1)
	if do := a.before.Swap(nil); do != nil {
		(*do)()
	}
	rows, err := a.Querier.Query(ctx, sql, args...)
	if do := a.after.Swap(nil); do != nil {
		(*do)()
	}
	return rows, err
}

// The records are only read again once one about the product has changed.
func TestIntegrationRepairsAreRemembered(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "web", "3.0", "high"), w.record("CVE-2024-0003", "server", "1.9", "high"))
	q, r := asking{w.pool, &atomic.Int32{}, &atomic.Pointer[func()]{}, &atomic.Pointer[func()]{}}, NewRepairs()
	of := func(name string) match.Service {
		return match.Service{CPEs: []string{"cpe:2.3:a:example:" + name + ":*:*:*:*:*:*:*"}}
	}
	want := func(what string, read int32, versions ...string) {
		t.Helper()
		q.read.Store(0)
		software := []match.Service{of("server:1.4"), of("server:1.5"), of("web:1.0"), of("nobody:1.0")}
		found, err := r.For(w.ctx, q, software)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range software {
			got = append(got, found[keyOf(s)].Version)
		}
		if !slices.Equal(got, versions) || q.read.Load() != read {
			t.Errorf("%s: %q, and read %d times, want %q and %d", what, got, q.read.Load(), versions, read)
		}
	}
	want("the first time", 3, "2.0", "2.0", "3.0", "")
	want("again", 0, "2.0", "2.0", "3.0", "")
	w.step(time.Hour)
	w.load(w.record("CVE-2024-0001", "server", "2.2", "high"))
	want("one product has changed", 1, "2.2", "2.2", "3.0", "")
	gone := w.record("CVE-2024-0001", "", "", "unknown")
	gone.Status = feed.Rejected
	w.step(time.Hour)
	w.load(gone)
	want("the CVE has been withdrawn", 1, "1.9", "1.9", "3.0", "")
	want("and again", 0, "1.9", "1.9", "3.0", "")

	// A change between the initial stamp and the records must not mix the cached and uncached versions.
	mixed := []match.Service{of("server:1.4"), of("server:1.6")}
	edit := func() {
		w.exec(`UPDATE vuln_cves SET configurations = replace(configurations::text, '1.9', '1.92')::jsonb WHERE cve_id = 'CVE-2024-0003'`)
	}
	q.before.Store(&edit)
	got, err := r.For(w.ctx, q, mixed)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range mixed {
		if v := got[keyOf(s)].Version; v != "1.92" {
			t.Errorf("mixed catalog generations: %v gave %q", s, v)
		}
	}

	// A second change after the records are read should be reflected in this answer, too.
	w.exec(`UPDATE vuln_cves SET modified_at = modified_at + interval '1 second' WHERE cve_id = 'CVE-2024-0003'`)
	change := func() {
		w.exec(`UPDATE vuln_cves SET configurations = replace(configurations::text, '1.92', '1.95')::jsonb WHERE cve_id = 'CVE-2024-0003'`)
	}
	q.after.Store(&change)
	if got, err := r.For(w.ctx, q, mixed[:1]); err != nil || got[keyOf(mixed[0])].Version != "1.95" {
		t.Fatalf("changed after the read: %v, %v", got, err)
	}
	want("after a change while it was read", 1, "1.95", "1.95", "3.0", "")

	// Anybody can say that they have another version, and that pushes out one at a time, and not all.
	many := make([]match.Service, mostRemembered+1)
	for i := range many {
		many[i] = of(fmt.Sprintf("server:1.0.%d", i))
	}
	if _, err := r.For(w.ctx, q, many); err != nil {
		t.Fatal(err)
	}
	o := r.product(cpe.Product{Vendor: "example", Name: "server"})
	if n := len(o.versions.all); n != mostRemembered {
		t.Errorf("it remembers %d", n)
	}
	for range 3 {
		before := map[string]*remembered[match.Repair]{}
		for key, have := range o.versions.all {
			before[key] = have
		}
		if _, err := r.For(w.ctx, q, many); err != nil {
			t.Fatal(err)
		}
		again := 0
		for key, have := range o.versions.all {
			if before[key] != have {
				again++
			}
		}
		if again > 2 {
			t.Errorf("%d versions are worked out again, although only one is too much", again)
		}
	}
	for i := range mostProducts + 5 {
		r.product(cpe.Product{Vendor: "example", Name: fmt.Sprint(i)})
	}
	if n := len(r.of.all); n != mostProducts {
		t.Errorf("it remembers %d products", n)
	}
}
