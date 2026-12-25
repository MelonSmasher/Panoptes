//go:build integration

package dbtest_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Capture the failure the test pool would report for the deliberate inversion.
type lockReport struct {
	testing.TB
	errors []string
}

func (r *lockReport) Errorf(format string, args ...any) {
	if !strings.HasPrefix(format, "lock order:") {
		r.TB.Errorf(format, args...)
		return
	}
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func TestIntegrationLockOrder(t *testing.T) {
	t.Parallel()
	report := &lockReport{TB: t}
	d := dbtest.New(report)
	ctx := t.Context()
	if _, err := d.App.Exec(ctx, `INSERT INTO organizations (org_id,name) VALUES ('acme','Acme');
		INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
		VALUES ('acme','one',1,'mac','active',now(),false,now(),now(),now())`); err != nil {
		t.Fatal(err)
	}
	conn, err := d.App.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, order := range []string{"device", "picture", "device picture", "picture device picture", "save device back picture", "device save fail back picture", "save device release picture"} {
		report.errors = nil
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range strings.Fields(order) {
			switch step {
			case "save":
				_, err = tx.Exec(ctx, "SAVEPOINT a")
			case "back":
				_, err = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT a")
			case "release":
				_, err = tx.Exec(ctx, "RELEASE SAVEPOINT a")
			case "fail":
				if _, fail := tx.Exec(ctx, "SELECT 1/0"); fail == nil {
					t.Fatal("expected division by zero")
				}
			case "device":
				_, err = deletion.Held(ctx, tx, "acme", []string{"one"})
			default:
				err = inventory.LockPictures(ctx, tx, "acme")
			}
			if err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if order == "device picture" || order == "device save fail back picture" || order == "save device release picture" {
			if len(report.errors) != 1 || !strings.Contains(report.errors[0], "before pictures") {
				t.Fatalf("missed inversion: %v", report.errors)
			}
		} else if len(report.errors) != 0 {
			t.Fatalf("%s: %v", order, report.errors)
		}
	}
}
