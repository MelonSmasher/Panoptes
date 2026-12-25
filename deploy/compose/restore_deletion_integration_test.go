//go:build integration

package compose

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// A restore turns off that old devices are deleted by themselves, and only that. A backup from before there was such a thing can still
// be restored.
func TestIntegrationRestoreTurnsDeletionByAgeOff(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`-c "(DO .*UPDATE deletion_settings.*)"\n`).FindSubmatch(script)
	if found == nil {
		t.Fatal("restore.sh doesn't do that")
	}
	turnOff := strings.ReplaceAll(string(found[1]), `\$`, "$") // as the shell reads it
	owner := dbtest.New(t).Owner(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO deletion_settings (org_id, by_age, by_hand, kept_days, set_at) VALUES ('acme', true, true, 400, now())`)
	exec(turnOff)
	var byAge, byHand bool
	var kept int
	if err := owner.QueryRow(t.Context(), `SELECT by_age, by_hand, kept_days FROM deletion_settings`).Scan(&byAge, &byHand, &kept); err != nil || byAge || !byHand || kept != 400 {
		t.Errorf("by age: %t, by hand: %t, after %d days (%v)", byAge, byHand, kept, err)
	}
	exec(`DROP TABLE deletion_settings`)
	exec(turnOff)
}

// After a restore, no login goes to new gear by itself until somebody presses again. What's being tried ends, and what's read stays. A
// backup from before there was such a thing can still be restored.
func TestIntegrationRestorePausesGear(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`-c "(DO .*UPDATE gear_tries.*)"\n`).FindSubmatch(script)
	if found == nil {
		t.Fatal("restore.sh doesn't do that")
	}
	pause := strings.ReplaceAll(string(found[1]), `\$`, "$") // as the shell reads it
	owner := dbtest.New(t).Owner(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`,
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, reads_since) VALUES ('acme', 'on', 'lan', '192.0.2.0/25', 'hq', '2026-12-01'), ('acme', 'off', 'lan', '192.0.2.128/25', 'hq', NULL)`,
		`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at) VALUES
			('acme', 'now', 'on', 'lan', '192.0.2.1', 'east', 'l', now(), 'e', true, 'trying', now(), NULL), ('acme', 'done', 'on', 'lan', '192.0.2.2', 'east', 'l', now(), 'f', true, 'done', now(), now())`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id, by_network) VALUES ('acme', 'sw', 'hq', 'lan', 'Core', '192.0.2.2', 'east', true)`,
	} {
		exec(sql)
	}
	exec(pause)
	var got string
	if err := owner.QueryRow(t.Context(), `SELECT concat_ws(', ', (SELECT string_agg(management_network_id || ' ' || (reads_since IS NULL) || ' ' || (widened_at IS NOT NULL), ', ' ORDER BY management_network_id) FROM management_networks),
		(SELECT string_agg(try_id || ' ' || state || ' ' || put_away, ', ' ORDER BY try_id) FROM gear_tries), (SELECT poller_eye_id || ' ' || by_network FROM infrastructure_devices))`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "off true false, on true true, done done false, now dropped false, east true"; got != want {
		t.Errorf("after a restore: %s, want %s", got, want)
	}
	exec(`DROP TABLE gear_tries`)
	exec(pause)
}

// Somebody has pressed for whoever has an address, and that can be over since the backup. A press for a MAC address stays.
func TestIntegrationRestoreEndsPressesForAnAddress(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?s)-c "(DO \\\$do\\\$ .*?END \\\$do\\\$)"`).FindSubmatch(script)
	if found == nil {
		t.Fatal("restore.sh doesn't change what's in the database")
	}
	change := strings.ReplaceAll(string(found[1]), `\$`, "$") // as the shell reads it
	owner := dbtest.New(t).Owner(t)
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'by-address', 'One', '192.0.2.1', 'hq', 'lan'), ('acme', 'by-mac', 'Two', '192.0.2.2', 'hq', 'lan')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, pressed_address_at, approved_macs) VALUES ('acme', 'by-address', 'x', 'v2c', now(), '{}'), ('acme', 'by-mac', 'x', 'v2c', NULL, '{00:00:5e:00:53:01}')`,
		change,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	var pressed, approved int
	if err := owner.QueryRow(t.Context(), `SELECT count(pressed_address_at), count(*) FILTER (WHERE approved_macs <> '{}') FROM infrastructure_snmp`).Scan(&pressed, &approved); err != nil || pressed != 0 || approved != 1 {
		t.Errorf("after a restore, %d presses for an address hold, want none, and %d for a MAC address, want 1 (%v)", pressed, approved, err)
	}
}

// Somebody can have turned off since the backup that new gear gets the community string by itself. So a restore turns it off, and what was
// found that way before is read on. A backup from before there was such a thing can still be restored.
func TestIntegrationRestoreSendsNoCommunityStringByItself(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?s)-c "(DO \\\$do\\\$ .*?END \\\$do\\\$)"`).FindSubmatch(script)
	if found == nil {
		t.Fatal("restore.sh doesn't change what's in the database")
	}
	change := strings.ReplaceAll(string(found[1]), `\$`, "$") // as the shell reads it
	owner := dbtest.New(t).Owner(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	exec(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, v2c_sent_by_itself_since) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq', now()), ('acme', 'other', 'lan', '198.51.100.0/24', 'hq', NULL)`)
	exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network) VALUES ('acme', 'found', 'One', '192.0.2.1', 'hq', 'lan', true)`)
	exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, approved_macs, sent_by_itself) VALUES ('acme', 'found', 'x', 'v2c', '{00:00:5e:00:53:01}', true)`)
	exec(change)
	var networks, sends, read int
	if err := owner.QueryRow(t.Context(), `SELECT count(*), count(v2c_sent_by_itself_since), (SELECT count(*) FROM infrastructure_snmp WHERE sent_by_itself AND stopped_by_itself = '' AND approved_macs <> '{}') FROM management_networks`).Scan(&networks, &sends, &read); err != nil || networks != 2 || sends != 0 || read != 1 {
		t.Errorf("after a restore, %d of %d networks send the community string by themselves, want none of 2, and %d devices are read on, want 1 (%v)", sends, networks, read, err)
	}
	exec(`ALTER TABLE management_networks DROP COLUMN v2c_sent_by_itself_since`)
	exec(`DELETE FROM sign_on_tries`) // the first one has left a row with the same key, if that was within a second
	exec(change)
}

// Use the actual rollback statement against the schema that the previous
// release understands. The docker stand-in cannot check either one.
func TestIntegrationRestorePreviousSchema(t *testing.T) {
	script, err := os.ReadFile("restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`-c "(INSERT INTO restores .*FROM organizations)"`).FindSubmatch(script)
	if match == nil {
		t.Fatal("no marker for the previous release")
	}
	sql := strings.NewReplacer(`\"`, `"`, "$made", "20261224T120000Z").Replace(string(match[1]))
	owner := dbtest.New(t).Owner(t)
	if _, err := owner.Exec(t.Context(), `ALTER TABLE restores DROP COLUMN replay_id,DROP COLUMN replayed_at; INSERT INTO organizations(org_id,name) VALUES('acme','Acme')`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err := owner.QueryRow(t.Context(), `SELECT backup_from='2026-12-24 12:00Z'::timestamptz FROM restores WHERE org_id='acme'`).Scan(&ok); err != nil || !ok {
		t.Fatalf("marker: %v %v", ok, err)
	}
}
