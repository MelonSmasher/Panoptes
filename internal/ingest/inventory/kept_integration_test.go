//go:build integration

package inventory

import (
	"regexp"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Whatever people have decided about a device keeps it, also if they decided it about one that's a part of it now.
func TestIntegrationIsKept(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	seed(t, app)
	must(t, app, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	device := func(id, kind string) { must(t, app, insertDevice, "acme", id, kind, "active", "hq", nil) }
	merged := func(old, into string) {
		must(t, app, insertDevice, "acme", old, "mac", "merged", "hq", into)
		must(t, app, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, now())`, old, into)
	}
	const (
		polled = `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', $1, $1, `
		choice = `INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, 'printer', 'u1', now())`
		scans  = `INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', $1, true)`
		aside  = `INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, reason, created_by, created_at, ended_at) VALUES ('acme', $1, $1, 'CVE-2026-0001', 'accepted', 'u1', now() - interval '1 day', `
	)
	bind := func(id, ip string, closed, reason any) {
		must(t, app, insertBinding, "b-"+id, "lan", ip, id, closed, reason)
	}
	for _, c := range []struct {
		id   string
		want bool
		do   func(id string)
	}{
		{"nothing", false, func(string) {}},
		{"known", true, func(id string) { must(t, app, `UPDATE devices SET known = true WHERE device_id = $1`, id) }},
		{"noted", true, func(id string) { must(t, app, `UPDATE devices SET notes = 'spare' WHERE device_id = $1`, id) }},
		{"tagged", true, func(id string) {
			must(t, app, `INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', $1, 'lab')`, id)
		}},
		{"named", true, func(id string) {
			must(t, app, `INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen) VALUES ('acme', $1, 'user', '00:00:00:00:00:00', '', 'tank', 'u1', now(), now())`, id)
		}},
		{"says-its-name", false, func(id string) {
			must(t, app, `INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', '00:00:5e:00:53:0a', 'lan', 'tank', 'east', now(), now())`, id)
		}},
		{"by-hand", true, func(id string) {
			must(t, app, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id, by_hand) VALUES ('acme', '00:00:5e:00:53:01', '', $1, true)`, id)
		}},
		{"by-itself", false, func(id string) {
			must(t, app, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', '00:00:5e:00:53:02', '', $1)`, id)
		}},
		{"type", true, func(id string) { must(t, app, choice, id) }},
		{"maker", true, func(id string) {
			must(t, app, `INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', $1, 'maker', 'Example', 'u1', now())`, id)
		}},
		{"no-pictures", true, func(id string) {
			must(t, app, `INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at) VALUES ('acme', $1, 'camera', false, 'u1', now())`, id)
		}},
		{"part-with-a-maker", true, func(id string) {
			merged("old-maker", id)
			must(t, app, `INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'old-maker', 'maker', 'Example', 'u1', now())`)
		}},
		{"part-with-a-maker-left-to-the-rules", false, func(id string) {
			merged("aside-maker", id)
			must(t, app, `INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at, set_aside) VALUES ('acme', 'aside-maker', 'maker', 'Example', 'u1', now(), true)`)
		}},
		{"declined-a-tag", true, func(id string) {
			must(t, app, `INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, meaning) VALUES ('acme', 'r1', 'web', 'port:80', 'port:80', true, 1)`)
			must(t, app, `INSERT INTO tag_rule_exceptions (org_id, rule_id, device_id, excepted_by, excepted_at) VALUES ('acme', 'r1', $1, 'u1', now())`, id)
		}},
		{"another-one-than-nothing", false, func(id string) {
			must(t, app, `INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, decided_by, decided_at) VALUES ('acme', 'apart', 'apart', $1, 'nothing', 'u1', now())`, id)
		}},
		{"unscanned", true, func(id string) { must(t, app, scans, id) }},
		{"port-of-its-own", true, func(id string) {
			must(t, app, `INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ('acme', $1, 'tcp', 53, 'u1', now())`, id)
		}},
		{"set-aside", true, func(id string) { must(t, app, aside+`NULL)`, id) }},
		{"set-aside-before", false, func(id string) { must(t, app, aside+`now())`, id) }},
		{"in-the-settings", true, func(id string) { must(t, app, polled+`'192.0.2.50', 'hq', 'lan', $1)`, id) }},
		{"not-answered-yet", true, func(id string) {
			bind(id, "192.0.2.51", nil, nil)
			must(t, app, polled+`'192.0.2.51', 'hq', 'lan', NULL)`, id)
		}},
		{"had-the-address-before", false, func(id string) {
			bind(id, "192.0.2.52", "2026-12-02", "absent")
			must(t, app, polled+`'192.0.2.52', 'hq', 'lan', NULL)`, id)
		}},
		{"same-address-elsewhere", false, func(id string) {
			bind(id, "192.0.2.53", nil, nil)
			must(t, app, polled+`'192.0.2.53', 'hq', 'lab', NULL)`, id)
		}},
		{"part-with-type", true, func(id string) { merged("old-type", id); must(t, app, choice, "old-type") }},
		{"part-unscanned", true, func(id string) { merged("old-scan", id); must(t, app, scans, "old-scan") }},
		{"part-set-aside", true, func(id string) { merged("old-aside", id); must(t, app, aside+`NULL)`, "old-aside") }},
	} {
		device(c.id, "mac")
		c.do(c.id)
		var got bool
		if err := app.QueryRow(t.Context(), `SELECT is_kept('acme', $1)`, c.id).Scan(&got); err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.id, got, c.want)
		}
		// Whoever goes through many devices has the same answer.
		must(t, app, `UPDATE devices SET visitor_since = now() WHERE device_id = $1`, c.id)
		var visitor, asked bool
		if err := app.QueryRow(t.Context(), `SELECT `+IsVisitor+`, is_visitor(d.org_id, d.device_id) FROM devices d WHERE d.org_id = $1 AND d.device_id = $2`, "acme", c.id).Scan(&visitor, &asked); err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if visitor == c.want || visitor != asked {
			t.Errorf("%s: a visitor %v, and %v if it's asked for by itself, though it's kept %v", c.id, visitor, asked, c.want)
		}
	}
	device("switch", "infrastructure")
	var polledKept, others bool
	if err := app.QueryRow(t.Context(), `SELECT is_kept('acme', 'switch'), is_kept('other', 'known')`).Scan(&polledKept, &others); err != nil {
		t.Fatal(err)
	}
	if !polledKept || others {
		t.Errorf("a polled device: %v, another organization's: %v", polledKept, others)
	}
}

// A reason was added to is_kept, and whoever goes through many devices didn't know it.
func TestIntegrationMaybeKept(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	var body string
	if err := app.QueryRow(t.Context(), `SELECT prosrc FROM pg_proc WHERE oid = 'is_kept(text, text)'::regprocedure`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	tables := regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+(?:public\.)?(\w+)`).FindAllStringSubmatch(regexp.MustCompile(`--.*`).ReplaceAllString(body, ""), -1)
	if len(tables) < 10 {
		t.Fatalf("is_kept reads %q", tables)
	}
	for _, m := range tables {
		// The device's own row is in IsVisitor, and the rule of a tag only narrows it down.
		if table := m[1]; table != "devices" && table != "tag_rules" && !strings.Contains(maybeKept, " "+table+" ") {
			t.Errorf("is_kept reads %s, and maybeKept doesn't", table)
		}
	}
}
