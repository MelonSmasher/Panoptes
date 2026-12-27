//go:build integration

package ingest

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
)

func TestIntegrationLimitsWaitForDeletionReplay(t *testing.T) {
	t.Parallel()
	const replay = "11111111-1111-1111-1111-111111111111"
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	owner, dir, ctx := d.Owner(t), t.TempDir(), t.Context()
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','a',1,'mac','active',now(),false,now(),now(),now())`)
	name := filepath.Join(dir, "acme")
	if err := (keepaway.File{Dir: dir}).Sync(ctx, owner, "acme"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name+".limits", name+".limits.selected-"+replay); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("a "+time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `CREATE FUNCTION block_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure'; END $$;
 CREATE TRIGGER block_delete BEFORE DELETE ON devices FOR EACH ROW EXECUTE FUNCTION block_delete()`); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, owner, dir, time.Now().Add(-time.Hour), replay, time.Time{}, slog.Default()); err == nil || !strings.Contains(err.Error(), "forced failure") {
		t.Fatalf("expected a failed deletion, got %v", err)
	}
	if _, err := os.Stat(name + ".limits"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("failed replay left an authoritative file: %v", err)
	}
	if _, err := os.Stat(name + ".limits.selected-" + replay); err != nil {
		t.Fatal(err)
	}

	// This time deletion succeeds, but the very last database write fails.
	// The new file has already been renamed at this point.
	if _, err := owner.Exec(ctx, `DROP TRIGGER block_delete ON devices;
		CREATE TRIGGER block_completion BEFORE UPDATE ON restores FOR EACH ROW EXECUTE FUNCTION block_delete()`); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, owner, dir, time.Now().Add(-time.Hour), replay, time.Time{}, slog.Default()); err == nil || !strings.Contains(err.Error(), "forced failure") {
		t.Fatalf("expected a failed completion marker, got %v", err)
	}
	if _, err := os.Stat(name + ".limits"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("failed completion left authoritative limits: %v", err)
	}
	w.want(t, "failed completion", `SELECT count(*) FROM restores WHERE replayed_at IS NOT NULL`, "0")
}
