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
