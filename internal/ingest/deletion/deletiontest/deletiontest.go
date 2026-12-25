// Package deletiontest deletes a device in the middle of something that others do with it, for their tests.
package deletiontest

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// By is the administrator who deletes devices. Allow adds them to an organization.
const By = "deleting-admin"

// Allow has administrators delete devices in an organization, and adds one.
func Allow(t testing.TB, app *pgxpool.Pool, org string) {
	t.Helper()
	for _, sql := range []string{
		`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ($1, true, now())`,
		`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ($1, '` + By + `', '` + By + `', 'admin', '$argon2id$x')`,
	} {
		if _, err := app.Exec(t.Context(), sql, org); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
}

// Delete deletes a device by hand.
func Delete(t testing.TB, app *pgxpool.Pool, org, device string) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), app, func(tx pgx.Tx) error { return order(t, tx, org, device) }); err != nil {
		t.Fatal(err)
	}
}

func order(t testing.TB, tx pgx.Tx, org, device string) error {
	why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: org, Device: device, How: deletion.ByHand, By: By})
	if why != "" {
		t.Errorf("%s isn't deleted: %s", device, why)
	}
	return err
}

// InTheMiddleOf deletes a device, and while that isn't committed yet, does something else about it. That has to wait, and only goes
// on once the device is gone.
func InTheMiddleOf(t testing.TB, app *pgxpool.Pool, org, device string, other func() error) {
	t.Helper()
	tx, err := app.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if err := order(t, tx, org, device); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- other() }()
	for start, waits := time.Now(), false; !waits; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("it doesn't wait until the device is deleted or not (%v)", err)
		default:
		}
		if err := app.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waits); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > 30*time.Second {
			t.Fatal("it neither waits nor ends")
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// WhileWriting is the other way round: other has looked at the device already, and is about to write its first row to a table, when
// somebody deletes the device. The deletion has to wait for it, and to take along what it writes.
func WhileWriting(t testing.TB, app *pgxpool.Pool, ownerURL, org, device, table string, other func() error) {
	t.Helper()
	whileWriting(t, app, ownerURL, org, device, table, true, other)
}

// BeforeWriting is the same, but other holds nothing of the device yet. So it's gone before other writes that row, and other has to
// notice.
func BeforeWriting(t testing.TB, app *pgxpool.Pool, ownerURL, org, device, table string, other func() error) {
	t.Helper()
	whileWriting(t, app, ownerURL, org, device, table, false, other)
}

func whileWriting(t testing.TB, app *pgxpool.Pool, ownerURL, org, device, table string, waits bool, other func() error) {
	t.Helper()
	owner, err := pgx.Connect(t.Context(), ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
	deleting, err := app.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deleting.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := owner.Exec(t.Context(), `CREATE FUNCTION wait_here() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(1404); RETURN NEW; END $$;
		CREATE TRIGGER wait_here BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION wait_here()`); err != nil {
		t.Fatal(err)
	}
	// Whoever writes stops at this, until it's over.
	gate, err := owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Exec(t.Context(), `SELECT pg_advisory_xact_lock(1404)`); err != nil {
		t.Fatal(err)
	}
	until := func(what, sql string, args []any, done <-chan error) {
		t.Helper()
		for start, there := time.Now(), false; !there; time.Sleep(5 * time.Millisecond) {
			select {
			case err := <-done:
				t.Fatalf("%s, but it's over (%v)", what, err)
			default:
			}
			if err := gate.QueryRow(t.Context(), sql, args...).Scan(&there); err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > 30*time.Second {
				t.Fatalf("%s, but it never does", what)
			}
		}
	}
	written := make(chan error, 1)
	go func() { written <- other() }()
	until("it should write to "+table, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`, nil, written)
	gone := make(chan error, 1)
	go func() {
		if err := order(t, deleting, org, device); err != nil {
			gone <- err
			return
		}
		gone <- deleting.Commit(t.Context())
	}()
	if waits {
		until("the deletion should wait for whoever writes", `SELECT cardinality(pg_blocking_pids($1)) > 0`, []any{deleting.Conn().PgConn().PID()}, gone)
	} else if err := <-gone; err != nil {
		t.Fatal(err)
	} else {
		gone <- nil
	}
	if err := gate.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, done := range []<-chan error{written, gone} {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(t.Context(), `DROP FUNCTION wait_here CASCADE`); err != nil {
		t.Fatal(err)
	}
}

// NothingLeft does what's left to do an hour later, and looks for the device in every table.
func NothingLeft(t testing.TB, app *pgxpool.Pool, ownerURL, org, device string) {
	t.Helper()
	owner, err := pgxpool.New(t.Context(), ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := owner.Exec(t.Context(), `UPDATE deleted_devices SET deleted_at = now() - interval '2 hours' WHERE org_id = $1`, org); err != nil {
		t.Fatal(err)
	}
	if _, err := deletion.Leftovers(t.Context(), app, org); err != nil {
		t.Fatal(err)
	}
	rows, _ := owner.Query(t.Context(), `SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition
		AND relname NOT IN ('deleted_devices', 'outbox', 'audit_log') ORDER BY 1`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		var n int
		if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM `+table+` t WHERE t::text ~ ('\m' || $1 || '\M') OR position(encode(convert_to($1, 'UTF8'), 'hex') IN t::text) > 0`, device).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			t.Errorf("%s has %d rows with the deleted device in them", table, n)
		}
	}
}
