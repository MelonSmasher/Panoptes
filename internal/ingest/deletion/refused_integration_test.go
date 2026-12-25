//go:build integration

package deletion

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The database looks for itself whether a device may go.
func TestIntegrationWhatTheDatabaseRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x'), ('acme', 'left', 'left', 'admin', '$argon2id$x'), ('acme', 'reader', 'reader', 'viewer', '$argon2id$x'),
		('other', 'theirs', 'theirs', 'admin', '$argon2id$x')`)
	f.exec(`UPDATE users SET disabled_at = now() WHERE user_id = 'left'`)
	old := func(id string) { f.device("acme", id, "retired", false, 900*day, nil) }
	old("old")
	age := func(id string) Order { return Order{Org: "acme", Device: id, How: ByAge} }
	if why := f.delete(age("old")); why != Off {
		t.Errorf("before anybody has set that, it says %q", why)
	}
	byHand := Order{Org: "acme", Device: "old", How: ByHand, By: "boss"}
	if why := f.delete(byHand); why != Off {
		t.Errorf("an administrator, before anybody has turned that on: %q", why)
	}
	// Each has a switch of its own.
	f.exec(`INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	if why := f.delete(byHand); why != Off {
		t.Errorf("an administrator, while only old ones are deleted: %q", why)
	}
	f.exec(`UPDATE deletion_settings SET by_age = false, by_hand = true`)
	if why := f.delete(age("old")); why != Off {
		t.Errorf("an old one, while only administrators delete: %q", why)
	}
	f.exec(`DELETE FROM deletion_settings`)
	f.settle()
	f.device("acme", "seen", "retired", false, 729*day, nil)
	f.device("acme", "phone", "retired", true, 179*day, nil)
	f.device("acme", "listed", "stale", false, 900*day, nil)
	old("tagged")
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'tagged', 'spare')`)
	old("alerted")
	f.exec(`INSERT INTO alerts (org_id, alert_id, type, created_at, content, trigger) VALUES ('acme', 'a1', 'alert', now(), '{"event": {"device": {"id": "alerted"}}}', 'new_device')`)
	old("alerted-part") // an alert is about what's a part of it now
	f.device("acme", "alerted-half", "merged", false, 900*day, "alerted-part")
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'alerted-half', 'alerted-part', now())`)
	f.exec(`INSERT INTO alerts (org_id, alert_id, type, created_at, content, trigger) VALUES ('acme', 'a2', 'alert', now(), '{"event": {"device": {"id": "alerted-half"}}}', 'new_device')`)
	old("just-hidden")
	f.exec(`UPDATE devices SET status_at = now() - interval '6 days' WHERE device_id = 'just-hidden'`)
	old("switch")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'sw', 'sw', '192.0.2.9', 'hq', 'lan', 'switch')`)
	old("whole")
	f.device("acme", "part", "merged", false, 900*day, "whole")
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', now())`)
	f.device("other", "theirs", "retired", false, 900*day, nil)
	hand := func(id, by string) Order { return Order{Org: "acme", Device: id, How: ByHand, By: by} }
	again := func(at time.Time) Order { return Order{Org: "acme", Device: "seen", How: Again, At: at} }
	f.super(`INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $2)`, now.Add(-day), now.Add(-10*day))
	for _, c := range []struct {
		about string
		order Order
		want  Refusal
	}{
		{"not old enough", age("seen"), NotOld},
		{"a phone that isn't", age("phone"), NotOld},
		{"in lists", age("listed"), NotHidden},
		{"tagged", age("tagged"), Kept},
		{"in an alert", age("alerted"), Alerted},
		{"with a part that's in an alert", age("alerted-part"), Alerted},
		{"hidden just now", age("just-hidden"), NotHidden},
		{"in the settings", age("switch"), InSettings},
		{"in the settings, by hand", hand("switch", "boss"), InSettings},
		{"a part", age("part"), Unknown},
		{"another organization's", age("theirs"), Unknown},
		{"nobody", age("nobody"), Unknown},
		{"by a viewer", hand("tagged", "reader"), NotAdmin},
		{"by somebody who left", hand("tagged", "left"), NotAdmin},
		{"by another organization's", hand("tagged", "theirs"), NotAdmin},
		{"by nobody", hand("tagged", ""), NotAdmin},
		{"again, from after the restore", again(now), NotBefore},
		{"again, from before the backup", again(now.Add(-11 * day)), NotBefore},
		{"again, without a time", again(time.Time{}), NotBefore},
		{"by hand, though it's tagged", hand("tagged", "boss"), ""},
		{"by hand, though it's here", hand("listed", "boss"), ""},
		{"again", again(now.Add(-5 * day)), ""},
		{"old", age("old"), ""},
		{"old, with a part", age("whole"), ""},
	} {
		if why := f.delete(c.order); why != c.want {
			t.Errorf("%s: %q, want %q", c.about, why, c.want)
		}
	}
	rows, _ := f.app.Query(t.Context(), `SELECT device_id FROM devices WHERE org_id = 'acme' ORDER BY 1`)
	if left, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || strings.Join(left, " ") != "alerted alerted-half alerted-part just-hidden phone switch" {
		t.Errorf("%q are left (%v)", left, err)
	}
	// The index is told about each of them, and there's a note that the application can't take back.
	var notes, triggers int
	if err := f.app.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM deleted_devices), (SELECT count(*) FROM outbox WHERE org_id = 'acme')`).Scan(&notes, &triggers); err != nil || notes != 6 || triggers != 6 {
		t.Errorf("there are %d notes and %d triggers for the index, want 6 (%v)", notes, triggers, err)
	}
}

// Somebody who has taken over the application can delete a device, one at a time and with a note. They can't take
// anything else out of the history, nor change what the function does.
func TestIntegrationTheApplicationCantDeleteHistory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "d", "retired", false, 900*day, nil)
	f.device("acme", "phone", "retired", true, 900*day, nil)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', 'da:a1:19:00:53:01', 'phone')`)
	f.settle()
	f.delete(Order{Org: "acme", Device: "phone", How: ByAge})
	for _, sql := range []string{
		`DELETE FROM events`, `UPDATE events SET event = ''`, `DELETE FROM devices`, `DELETE FROM binding_history`, `DELETE FROM device_name_history`, `DELETE FROM location_history`,
		`DELETE FROM active_service_history`, `DELETE FROM passive_service_history`, `DELETE FROM device_edits`, `DELETE FROM device_decisions`, `DELETE FROM vuln_suppressions`,
		`INSERT INTO device_stores (table_name, place, condition, changes) VALUES ('users', 0, 'true', '')`, `UPDATE device_stores SET condition = 'true'`, `DELETE FROM device_stores`,
		`DELETE FROM deleted_devices`, `UPDATE deleted_devices SET deleted_by = 'somebody else'`, `INSERT INTO deleted_devices (org_id, device_id, version, how, deleted_at) VALUES ('acme', 'x', 1, 'age', now())`,
		`SELECT * FROM deletion_keys`, `SELECT * FROM deleted_macs`, `SELECT delete_rows('acme', '{d}', '{}', '{}', '{}', now())`,
		`UPDATE deletion_settings SET kept_days = 7`, `UPDATE deletion_settings SET randomized_days = 89`,
		`CREATE TABLE public.device_stores2 (x text)`, `CREATE FUNCTION public.format(text, text) RETURNS text LANGUAGE sql AS 'SELECT $1'`,
	} {
		if _, err := f.app.Exec(t.Context(), sql); err == nil {
			t.Errorf("the application can do this: %s", sql)
		}
	}
	// It can only ask about a MAC address that it has already.
	var found int
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM deleted_among('acme', '{da:a1:19:00:53:01,da:a1:19:00:53:02}')`).Scan(&found); err != nil || found != 1 {
		t.Errorf("%d of two are found (%v)", found, err)
	}
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM deleted_among('other', '{da:a1:19:00:53:01}')`).Scan(&found); err != nil || found != 0 {
		t.Errorf("another organization finds %d (%v)", found, err)
	}
	f.super(`UPDATE deleted_macs SET deleted_at = now() - interval '7 days'`)
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM deleted_among('acme', '{da:a1:19:00:53:01}')`).Scan(&found); err != nil || found != 1 {
		t.Errorf("after a week, %d are found (%v)", found, err)
	}
}

// Whatever people may still be working on, or is on its way to them, keeps a device. It can have the ID of what's a part of
// it now.
func TestIntegrationAnAlertAboutAPart(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.loose()
	f.settle()
	about := `{"device": {"id": "part-of-%s"}}`
	for kind, tell := range map[string]func(){
		"a-rule":   func() { f.insert("alert_rule_matches", map[string]any{"device_id": "part-of-a-rule"}) },
		"a-digest": func() { f.insert("alert_digest_items", map[string]any{"content": fmt.Sprintf(about, "a-digest")}) },
		"an-alert": func() {
			f.insert("alerts", map[string]any{"created_at": now, "content": `{"event": ` + fmt.Sprintf(about, "an-alert") + `}`})
		},
		"nothing": func() {},
	} {
		f.device("acme", kind, "retired", false, 900*day, nil)
		f.device("acme", "part-of-"+kind, "merged", false, 900*day, kind)
		f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, now())`, "part-of-"+kind, kind)
		tell()
	}
	old, err := Old(t.Context(), f.app, "acme", now, 10)
	if err != nil || len(old) != 1 || old[0].Device != "nothing" {
		t.Errorf("%v are looked for (%v)", old, err)
	}
	for kind, want := range map[string]Refusal{"a-rule": Alerted, "a-digest": Alerted, "an-alert": Alerted, "nothing": ""} {
		if why := f.delete(Order{Org: "acme", Device: kind, How: ByAge}); why != want {
			t.Errorf("%s: %q, want %q", kind, why, want)
		}
	}
}

// Declining an automatic tag is a decision about a device. Matching a rule alone isn't.
func TestIntegrationKeepTagException(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	f.exec(`INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, meaning) VALUES ('acme', 'r', 'spare', 'printer', 'printer', true, 1)`)
	for _, id := range []string{"direct", "whole", "automatic"} {
		f.device("acme", id, "retired", false, 900*day, nil)
	}
	f.device("acme", "part", "merged", false, 900*day, "whole")
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', now())`)
	f.exec(`INSERT INTO tag_rule_exceptions VALUES ('acme', 'r', 'direct', 'boss', now()), ('acme', 'r', 'part', 'boss', now())`)
	f.exec(`INSERT INTO tag_rule_matches (org_id, rule_id, device_id, since) VALUES ('acme', 'r', 'automatic', now())`)
	for _, id := range []string{"direct", "whole"} {
		if why := f.delete(Order{Org: "acme", Device: id, How: ByAge}); why != Kept {
			t.Errorf("%s with an exception: got %q, want kept", id, why)
		}
	}
	if why := f.delete(Order{Org: "acme", Device: "automatic", How: ByAge}); why != "" {
		t.Errorf("only a match: got %q", why)
	}
}

// That two devices aren't one keeps neither of them.
func TestIntegrationApartAndUncovered(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	for _, id := range []string{"a", "b", "no-site", "no-network", "wrong-network", "skipped"} {
		f.device("acme", id, "retired", false, 900*day, nil)
	}
	f.exec(`INSERT INTO device_decisions(org_id,decision_id,kind,device_id,other_device_id,decided_by,decided_at) VALUES('acme','apart','apart','a','b','boss',now())`)
	f.exec(`UPDATE devices SET site_id=NULL,site_at=NULL WHERE device_id='no-site'`)
	f.super(`DELETE FROM bindings WHERE device_id='no-network'`)
	f.super(`UPDATE bindings SET ip='198.51.100.9' WHERE device_id='wrong-network'`)
	f.super(`UPDATE bindings SET ip='192.0.2.91' WHERE device_id='skipped'`)
	age := func(id string, want Refusal) {
		t.Helper()
		if got := f.delete(Order{Org: "acme", Device: id, How: ByAge}); got != want {
			t.Errorf("%s got %q want %q", id, got, want)
		}
	}
	for _, id := range []string{"no-site", "no-network", "wrong-network", "skipped"} {
		age(id, NotOld)
	}
	age("a", "")
	age("b", "")
}
