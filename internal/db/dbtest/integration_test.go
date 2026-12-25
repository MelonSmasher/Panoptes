//go:build integration

package dbtest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db"
)

func exists(t *testing.T, name string) bool {
	t.Helper()
	s, err := shared()
	if err != nil {
		t.Fatal(err)
	}
	var yes bool
	err = s.admin.QueryRow(t.Context(), "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name).Scan(&yes)
	if err != nil {
		t.Fatal(err)
	}
	return yes
}

func TestIntegrationDatabasesAreSeparate(t *testing.T) {
	t.Parallel()
	a, b := New(t), New(t)
	if _, err := a.App.Exec(t.Context(), "INSERT INTO organizations (org_id, name) VALUES ('a', 'A')"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := b.App.QueryRow(t.Context(), "SELECT count(*) FROM organizations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a row written to one test's database shows up in another's")
	}
}

func TestIntegrationRoles(t *testing.T) {
	t.Parallel()
	d := New(t)
	for want, q := range map[string]db.Querier{
		db.AppRole: d.App, ownerRole: d.Owner(t), db.EnrollmentRole: d.Enrollment(t), db.NATSAuthRole: d.NATSAuth(t),
	} {
		var user, super string
		err := q.QueryRow(t.Context(), "SELECT current_user::text, (SELECT rolsuper::text FROM pg_roles WHERE rolname = current_user)").Scan(&user, &super)
		if err != nil {
			t.Fatal(err)
		}
		if user != want || super != "false" {
			t.Errorf("connected as %s (superuser: %s), want %s without superuser", user, super, want)
		}
	}
}

func TestIntegrationDatabasesAreDropped(t *testing.T) {
	t.Parallel()
	var migrated, empty string
	t.Run("use", func(t *testing.T) {
		d, e := New(t), Empty(t)
		d.Owner(t) // an open pool must not get in the way
		migrated, empty = d.Name, e.Name
		if !exists(t, migrated) || !exists(t, empty) {
			t.Error("the databases don't exist while the test runs")
		}
	})
	for _, name := range []string{migrated, empty} {
		if exists(t, name) {
			t.Errorf("%s is still there after its test ended", name)
		}
	}
}

// A process killed while building a template leaves a half-built one behind. The next one
// starts over, and the sweeps of other test processes that start meanwhile leave its work
// alone.
func TestIntegrationHalfBuiltTemplateIsRebuilt(t *testing.T) {
	t.Parallel()
	orig, err := shared()
	if err != nil {
		t.Fatal(err)
	}
	s := *orig
	s.template = templatePrefix + "test_" + strings.ToLower(db.NewID())
	building := s.template + "_building"
	t.Cleanup(func() {
		for _, name := range []string{s.template, building} {
			if err := drop(context.Background(), s.admin, name); err != nil {
				t.Error(err)
			}
		}
	})

	// Sweep the way a starting test process does, over and over, until the test is done.
	sweepOnce := func(ctx context.Context) error {
		return s.exclusive(ctx, func(conn lockedConn) error { return sweep(ctx, conn, time.Now()) })
	}
	ctx, cancel := context.WithCancel(t.Context())
	var sweeper errgroup.Group
	sweeper.Go(func() error {
		for ctx.Err() == nil {
			if err := sweepOnce(ctx); err != nil && ctx.Err() == nil {
				return err
			}
		}
		return nil
	})
	defer func() {
		cancel()
		if err := sweeper.Wait(); err != nil {
			t.Errorf("sweeping: %v", err)
		}
	}()

	err = s.exclusive(t.Context(), func(conn lockedConn) error {
		if _, err := conn.Exec(t.Context(), "CREATE DATABASE "+building); err != nil {
			return err
		}
		for range 2 { // builds it, then finds it
			if err := s.ensureMigrated(t.Context(), conn); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sweepOnce(t.Context()); err != nil { // one that surely comes after the build
		t.Fatal(err)
	}
	if !exists(t, s.template) || exists(t, building) {
		t.Error("the template isn't there, or its building copy still is")
	}
	var open bool
	if err := s.admin.QueryRow(t.Context(), "SELECT datallowconn FROM pg_database WHERE datname = $1", s.template).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open {
		t.Error("the template accepts connections, which would stop it from being cloned")
	}
}

func TestIntegrationVulndataHasBothPrivileges(t *testing.T) {
	t.Parallel()
	d := New(t)
	for name, pool := range map[string]*pgxpool.Pool{db.AppRole: d.App, db.VulndataRole: d.Vulndata(t)} {
		var user string
		var app, vulndata bool
		if err := pool.QueryRow(t.Context(), `SELECT current_user::text, pg_has_role(current_user, $1::name, 'USAGE'), pg_has_role(current_user, $2::name, 'USAGE')`,
			db.AppRole, db.VulndataRole).Scan(&user, &app, &vulndata); err != nil {
			t.Fatal(err)
		}
		if user != name || !app || vulndata != (name == db.VulndataRole) {
			t.Errorf("as %s, the user is %s, with %s: %t, and %s: %t", name, user, db.AppRole, app, db.VulndataRole, vulndata)
		}
	}
}
