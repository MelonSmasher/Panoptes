//go:build integration

package nps

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The sender has gone on since the backup, and never sends again what was in between. restore.sh writes that down, with this very statement.
func TestIntegrationRestoreNotesAGap(t *testing.T) {
	pool, ctx := setup(t), t.Context()
	script, err := os.ReadFile("../../../deploy/compose/restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	note := ""
	for _, block := range regexp.MustCompile(`(?s)"(DO \\\$do.*?END \\\$do\\\$)"`).FindAllStringSubmatch(string(script), -1) {
		if strings.Contains(block[1], "signin_gaps") {
			note = strings.ReplaceAll(block[1], `\$`, "$")
		}
	}
	if note == "" {
		t.Fatal("restore.sh doesn't note that sign-ins are missing")
	}
	backup := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	if _, err := Import(ctx, pool, "one", post(t, sample(backup)), backup); err != nil {
		t.Fatal(err)
	}
	// Nobody can report with the key of "two" any more, so nothing of it is missing.
	if _, err := pool.Exec(ctx, "UPDATE signin_servers SET key_hash = NULL WHERE server_id = 'two'"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, note); err != nil {
		t.Fatal(err)
	}
	var server string
	var since, until time.Time
	if err := pool.QueryRow(ctx, "SELECT server_id, since, until_at FROM signin_gaps").Scan(&server, &since, &until); err != nil {
		t.Fatal(err)
	}
	if server != "one" || !since.Equal(backup) || time.Since(until).Abs() > time.Minute {
		t.Errorf("the gap of %s is from %s to %s, want that of one from %s until now", server, since, until, backup)
	}
	var gaps int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM signin_gaps").Scan(&gaps); err != nil || gaps != 1 {
		t.Errorf("there are %d gaps, %v", gaps, err)
	}
}
