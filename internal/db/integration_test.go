//go:build integration

package db_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func open(t *testing.T, url string) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(context.Background(), db.Config{URL: url, MaxConns: 2, AppName: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func wantCode(t *testing.T, err error, code, what string) {
	t.Helper()
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Errorf("%s: got %v, want SQLSTATE %s", what, err, code)
	}
}

func TestIntegrationMigrate(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	app := open(t, d.AppURL)

	if err := db.Check(t.Context(), app); !errors.Is(err, db.ErrSchemaBehind) {
		t.Errorf("Check of an empty database: %v, want ErrSchemaBehind", err)
	}
	for _, run := range []string{"first", "second"} { // the second has nothing to do
		if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatalf("%s Migrate: %v", run, err)
		}
		if err := db.Check(t.Context(), app); err != nil {
			t.Errorf("Check after the %s Migrate: %v", run, err)
		}
	}
	got, err := db.CurrentVersion(t.Context(), app)
	if err != nil {
		t.Fatal(err)
	}
	if want := db.LatestVersion(); got != want {
		t.Errorf("CurrentVersion = %d, want %d", got, want)
	}
}

// Postgres has to accept what Open asks for, too.
func TestIntegrationQueriesAreNotCompiled(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for name, pool := range map[string]*pgxpool.Pool{"the application": d.App, "the owner": d.Owner(t)} {
		var jit string
		if err := pool.QueryRow(t.Context(), `SHOW jit`).Scan(&jit); err != nil || jit != "off" {
			t.Errorf("%s has jit = %q (%v), want it off", name, jit, err)
		}
	}
}

// A restore brings back all the rows, and none of what Postgres knew about them.
func TestIntegrationLargeTablesGetStatistics(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := d.App.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO events (org_id, event_id, type, occurred_at, event) SELECT 'acme', 'e' || i, 'device.new', now(), convert_to(repeat('x', 400), 'UTF8') FROM generate_series(1, 4000) i`)
	// Postgres never looks at a table with partitions as a whole, unless somebody tells it to.
	known := func(table string) (yes bool) {
		t.Helper()
		if err := d.Owner(t).QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stats WHERE schemaname = 'public' AND tablename = $1)`, table).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	if known("events") {
		t.Fatal("it knows the table already")
	}
	var log bytes.Buffer
	for range 2 {
		if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.NewTextHandler(&log, nil))); err != nil {
			t.Fatal(err)
		}
	}
	if !known("events") || !known("events_default") {
		t.Error("there are still no statistics about the events")
	}
	if known("sites") {
		t.Error("it looked at an empty table")
	}
	if n := strings.Count(log.String(), "table=events "); n != 1 {
		t.Errorf("it looked at the events %d times, want once:\n%s", n, &log)
	}
}

func TestIntegrationMigrateConcurrently(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	g, ctx := errgroup.WithContext(t.Context())
	for range 4 {
		g.Go(func() error { return db.Migrate(ctx, d.OwnerURL, slog.New(slog.DiscardHandler)) })
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := db.Check(t.Context(), open(t, d.AppURL)); err != nil {
		t.Error(err)
	}
}

// A newer schema is what an old release sees while an upgrade rolls out.
func TestIntegrationCheckAcceptsANewerSchema(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	_, err := d.Owner(t).Exec(t.Context(),
		"INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)", db.LatestVersion()+1)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Check(t.Context(), d.App); err != nil {
		t.Errorf("Check: %v", err)
	}
}

func TestIntegrationCheckRefusesPrivilegedRoles(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for who, url := range map[string]string{"the table owner": d.OwnerURL, "a superuser": d.SuperURL} {
		if err := db.Check(t.Context(), open(t, url)); !errors.Is(err, db.ErrPrivileged) {
			t.Errorf("Check as %s: %v, want ErrPrivileged", who, err)
		}
	}
}

// columns describes every column in the public schema.
func columns(t *testing.T, q db.Querier) []string {
	t.Helper()
	rows, err := q.Query(t.Context(), `
		SELECT concat_ws(' ', table_name, column_name, data_type, is_nullable, column_default)
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name <> 'goose_db_version'
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	cols, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return cols
}

func TestIntegrationMigrationsRoundTrip(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	before := columns(t, owner)
	if len(before) == 0 {
		t.Fatal("the migrated schema has no columns")
	}

	sqlDB := stdlib.OpenDBFromPool(owner)
	defer func() { _ = sqlDB.Close() }()
	p, err := db.NewProvider(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(t.Context(), 0); err != nil {
		t.Fatalf("migrating all the way down: %v", err)
	}
	if left := columns(t, owner); len(left) > 0 {
		t.Errorf("migrating down left these columns: %v", left)
	}
	if _, err := p.Up(t.Context()); err != nil {
		t.Fatalf("migrating up again: %v", err)
	}
	if diff := cmp.Diff(before, columns(t, owner)); diff != "" {
		t.Errorf("the schema differs after down and up (-before +after):\n%s", diff)
	}
}

// Returning to a writer that doesn't understand VLAN rounds would abandon
// accepted work. Stop before changing the schema or removing the user's choices.
func TestIntegrationWaitingVLANBlocksRollback(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO organizations (org_id,name) VALUES ('acme','Acme')`,
		`INSERT INTO address_spaces (org_id,address_space_id,name) VALUES ('acme','lan','LAN')`,
		`INSERT INTO sites (org_id,site_id,name,address_space_id) VALUES ('acme','hq','HQ','lan')`,
		`INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,address,site_id,address_space_id) VALUES ('acme','sw','Switch','192.0.2.12','hq','lan')`,
		`INSERT INTO infrastructure_snapshots (org_id,infrastructure_device_id,method,context,eye_id,snapshot_id,started_at,received_at,snapshot,vlan_round)
			VALUES ('acme','sw','snmp_fdb','vlan 20','eye','poll',now(),now(),'x',now())`,
		`INSERT INTO notification_channels (org_id,channel_id,name,kind,config) VALUES ('acme','mail','Mail','email','{}')`,
		`INSERT INTO notification_subscriptions (org_id,trigger,channel_id,all_sites,randomized,roaming) VALUES ('acme','switch_on_port','mail',false,'ignore',false)`,
		`INSERT INTO notification_subscription_sites (org_id,trigger,channel_id,site_id) VALUES ('acme','switch_on_port','mail','hq')`,
	} {
		if _, err := owner.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	sqlDB := stdlib.OpenDBFromPool(owner)
	defer func() { _ = sqlDB.Close() }()
	p, err := db.NewProvider(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, beforeMigration(t, "_ingest_behind_a_switch.sql")); err == nil || !strings.Contains(err.Error(), "pending VLAN readings") {
		t.Fatalf("expected a pending reading to stop rollback, got %v", err)
	}
	var kept bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT FROM infrastructure_snapshots WHERE vlan_round IS NOT NULL)
		AND EXISTS (SELECT FROM notification_subscriptions JOIN notification_subscription_sites USING (org_id,trigger,channel_id)
		WHERE trigger='switch_on_port' AND site_id='hq' AND NOT all_sites AND randomized='ignore')`).Scan(&kept); err != nil || !kept {
		t.Fatalf("reading and subscription kept: %v, %v", kept, err)
	}
	// Nobody finishes what waits of a switch that's out of service.
	if _, err := owner.Exec(ctx, `UPDATE infrastructure_devices SET out_of_service_at = now()`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, beforeMigration(t, "_ingest_vlan_round.sql")); err != nil {
		t.Errorf("a switch that's out of service holds up the way back: %v", err)
	}
}

// Whoever goes back has one word again for what are three reasons now. What was refused on a device at one place becomes one row, and none is lost.
func TestIntegrationOneWordForThreeReasons(t *testing.T) {
	t.Parallel()
	owner := dbtest.New(t).Owner(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO organizations (org_id,name) VALUES ('acme','Acme')`,
		`INSERT INTO signin_servers (org_id,server_id,name) VALUES ('acme','nps','East')`,
		`INSERT INTO signin_refusals (org_id,server_id,day,mac,kind,identity_key,account,reason,code,nas,nas_address,port,wifi,nas_port,first_at,last_at,total)
			SELECT 'acme','nps','2026-12-26',x.mac::macaddr,'computer','','PC-042',x.reason,0,'ap-lobby','192.0.2.1','Wi-Fi','Staff',0,x.at::timestamptz,x.at::timestamptz,x.total
			FROM (VALUES ('00:00:5e:00:53:41','no policy fits','2026-12-26 10:00Z',3), ('00:00:5e:00:53:41','account not permitted','2026-12-26 11:00Z',4),
				('00:00:5e:00:53:41','not allowed','2026-12-26 09:00Z',5), ('00:00:5e:00:53:42','no policy fits','2026-12-26 10:00Z',1), ('00:00:5e:00:53:43','other','2026-12-26 10:00Z',2)) x (mac,reason,at,total)`,
	} {
		if _, err := owner.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	sqlDB := stdlib.OpenDBFromPool(owner)
	defer func() { _ = sqlDB.Close() }()
	p, err := db.NewProvider(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, beforeMigration(t, "_ingest_why_not_allowed.sql")); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := owner.QueryRow(ctx, `SELECT string_agg(concat_ws(' ', right(mac::text, 2), reason, total, to_char(first_at AT TIME ZONE 'UTC', 'HH24'), to_char(last_at AT TIME ZONE 'UTC', 'HH24')), ', ' ORDER BY mac) FROM signin_refusals`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "41 not allowed 12 09 11, 42 not allowed 1 10 10, 43 other 2 10 10"; got != want {
		t.Errorf("after going back, there's %q, want %q", got, want)
	}
}

// The names in vuln_cve_named only come with what's fetched. If somebody goes back and comes again, the table is empty, and
// the data would count as complete.
func TestIntegrationNamesAreFetchedAgain(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDBFromPool(owner)
	defer func() { _ = sqlDB.Close() }()
	p, err := db.NewProvider(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	before, found := int64(0), false
	for _, s := range p.ListSources() { // the trains give it another number
		if found = strings.HasSuffix(s.Path, "_vulns_named.sql"); found {
			break
		}
		before = s.Version
	}
	if !found {
		t.Fatal("there's no such migration")
	}
	fill := func() {
		t.Helper()
		for _, sql := range []string{
			`UPDATE vuln_sources SET version = 'vendors-now', as_of = '2026-12-20', records = 1 WHERE source IN ('nvd', 'kev')`,
			`DELETE FROM vuln_nvd_load`, `INSERT INTO vuln_nvd_load (changed_to, edition) VALUES ('2026-12-21', 'vendors-now')`,
		} {
			if _, err := owner.Exec(t.Context(), sql); err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
		}
	}
	fill()
	for _, sql := range []string{
		`INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, severity, cwes, links, configurations, match_hash) VALUES ('CVE-2024-0001', now(), now(), 'Received', '', 'high', '{}', '{}', '[]', '')`,
		`INSERT INTO vuln_cve_named (vendor, product, cve_id, says) VALUES ('example', 'server', 'CVE-2024-0001', '')`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	if _, err := p.DownTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	fill() // the version before goes on fetching
	if _, err := p.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	var nvd, kev string
	var cves, names, loads int
	var known bool
	if err := owner.QueryRow(t.Context(), `SELECT (SELECT version FROM vuln_sources WHERE source = 'nvd'), (SELECT version FROM vuln_sources WHERE source = 'kev'), (SELECT as_of IS NOT NULL FROM vuln_sources WHERE source = 'nvd'),
		(SELECT count(*) FROM vuln_cves), (SELECT count(*) FROM vuln_cve_named), (SELECT count(*) FROM vuln_nvd_load)`).Scan(&nvd, &kev, &known, &cves, &names, &loads); err != nil {
		t.Fatal(err)
	}
	if nvd != "" || kev != "vendors-now" || !known || cves != 1 || names != 0 || loads != 0 {
		t.Errorf("the NVD's data is of the edition %q, KEV's of %q, there's a date: %t, with %d CVEs, %d names and %d loads", nvd, kev, known, cves, names, loads)
	}
}

func TestIntegrationAppCannotChangeTheSchema(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for _, stmt := range []string{
		"CREATE TABLE mine (id int)",
		"CREATE SCHEMA mine",
		"TRUNCATE organizations",
		"DELETE FROM organizations",
		"UPDATE organizations SET org_id = 'other'",
		"INSERT INTO goose_db_version (version_id, is_applied) VALUES (1, true)",
		"CREATE ROLE mine",
	} {
		_, err := d.App.Exec(t.Context(), stmt)
		wantCode(t, err, "42501", stmt) // insufficient_privilege
	}
	for _, stmt := range []string{
		"DROP TABLE organizations",
		"ALTER TABLE organizations ADD COLUMN mine int",
	} {
		_, err := d.App.Exec(t.Context(), stmt)
		wantCode(t, err, "42501", stmt) // "must be owner of table"
	}
}

func TestIntegrationEnsureLogin(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	super := open(t, d.SuperURL)
	user := "app_" + strings.ToLower(db.NewID())
	t.Cleanup(func() {
		if _, err := super.Exec(context.Background(), "DROP ROLE IF EXISTS "+user); err != nil {
			t.Errorf("dropping the login: %v", err)
		}
	})
	// A real login over the network, with no superuser behind it.
	connect := func(password string) error {
		u, err := url.Parse(d.SuperURL)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(user, password)
		pool, err := db.Open(t.Context(), db.Config{URL: u.String(), MaxConns: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		return db.Check(t.Context(), pool)
	}

	const first, second = "first 'password' \\ $1", "second-password"
	for _, password := range []string{first, first, second} { // unchanged, then changed
		if err := db.EnsureLogin(t.Context(), d.SuperURL, user, password); err != nil {
			t.Fatalf("EnsureLogin: %v", err)
		}
		if err := connect(password); err != nil {
			t.Fatalf("connecting with the password just set: %v", err)
		}
	}
	wantCode(t, connect(first), "28P01", "connecting with the old password") // invalid_password

	var stored string
	if err := super.QueryRow(t.Context(), "SELECT rolpassword FROM pg_authid WHERE rolname = $1", user).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "SCRAM-SHA-256$") {
		t.Errorf("the stored password isn't a SCRAM verifier")
	}
}

// The login of the role vulndata can do all that the application can.
func TestIntegrationVulndataLogin(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	if err := db.Migrate(t.Context(), d.SuperURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	user := "vulndata_" + strings.ToLower(db.NewID())
	t.Cleanup(func() {
		conn, err := pgx.Connect(context.Background(), d.SuperURL)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if _, err := conn.Exec(context.Background(), "DROP ROLE IF EXISTS "+user); err != nil {
			t.Error(err)
		}
	})
	if err := db.EnsureVulndataLogin(t.Context(), d.SuperURL, user, "a password"); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, "a password")
	pool, err := db.Open(t.Context(), db.Config{URL: u.String(), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Check(t.Context(), pool); err != nil {
		t.Errorf("Check: %v", err)
	}
	var app, vulndata, reverse bool
	if err := pool.QueryRow(t.Context(), `SELECT pg_has_role(current_user, $1::name, 'USAGE'), pg_has_role(current_user, $2::name, 'USAGE'), pg_has_role($1::name, $2::name, 'MEMBER')`,
		db.AppRole, db.VulndataRole).Scan(&app, &vulndata, &reverse); err != nil {
		t.Fatal(err)
	}
	if !app || !vulndata || reverse {
		t.Errorf("the login has %s: %t, and %s: %t. The application has the second one: %t, want false", db.AppRole, app, db.VulndataRole, vulndata, reverse)
	}
}

// A login that's given to another process loses what it could do in the last one.
func TestIntegrationLoginsBelongToOneGroup(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	super := open(t, d.SuperURL)
	user := "moving_" + strings.ToLower(db.NewID())
	t.Cleanup(func() {
		if _, err := super.Exec(context.Background(), "DROP ROLE IF EXISTS "+user); err != nil {
			t.Errorf("dropping the login: %v", err)
		}
	})
	u, err := url.Parse(d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, "a password")
	for _, step := range []struct {
		group  string
		ensure func(ctx context.Context, ownerURL, user, password string) error
		reads  bool // the application's tables
	}{
		{db.VulndataRole, db.EnsureVulndataLogin, true}, {db.EnrollmentRole, db.EnsureEnrollmentLogin, false},
		{db.AppRole, db.EnsureLogin, true}, {db.NATSAuthRole, db.EnsureNATSAuthLogin, false},
	} {
		for range 2 {
			if err := step.ensure(t.Context(), d.SuperURL, user, "a password"); err != nil {
				t.Fatalf("%s: %v", step.group, err)
			}
		}
		var groups []string
		if err := super.QueryRow(t.Context(), `SELECT array_agg(g.rolname::text) FROM pg_auth_members m
			JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = $1`, user).Scan(&groups); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(groups, []string{step.group}) {
			t.Errorf("the login belongs to %v, want %s alone", groups, step.group)
		}
		pool, err := db.Open(t.Context(), db.Config{URL: u.String(), MaxConns: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Check(t.Context(), pool); err != nil {
			t.Errorf("%s: Check: %v", step.group, err)
		}
		if _, err := pool.Exec(t.Context(), `SELECT FROM organizations`); (err == nil) != step.reads {
			t.Errorf("%s: reading the organizations gives the error %v", step.group, err)
		}
		pool.Close()
		// Only this one is limited, and nothing of that stays behind.
		var conns int
		var settings []string
		if err := super.QueryRow(t.Context(), `SELECT r.rolconnlimit, coalesce(s.setconfig, '{}') FROM pg_roles r
			LEFT JOIN pg_db_role_setting s ON s.setrole = r.oid AND s.setdatabase = 0 WHERE r.rolname = $1`, user).Scan(&conns, &settings); err != nil {
			t.Fatal(err)
		}
		if limited := conns > 0 && len(settings) == 2; limited != (step.group == db.EnrollmentRole) || !limited && (conns != -1 || len(settings) != 0) {
			t.Errorf("%s: the login has the settings %v and %d connections", step.group, settings, conns)
		}
	}
}

// The process that strangers talk to can't stand in the way of the others for long, even if somebody
// has taken it over.
func TestIntegrationEnrollmentIsLimited(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	super := open(t, d.SuperURL)
	user := "limited_" + strings.ToLower(db.NewID())
	t.Cleanup(func() {
		if _, err := super.Exec(context.Background(), "DROP ROLE IF EXISTS "+user); err != nil {
			t.Errorf("dropping the login: %v", err)
		}
	})
	if err := db.EnsureEnrollmentLogin(t.Context(), d.SuperURL, user, "a password"); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, "a password")
	connect := func() (*pgx.Conn, error) {
		conn, err := pgx.Connect(t.Context(), u.String())
		if err == nil {
			t.Cleanup(func() { _ = conn.Close(context.Background()) })
		}
		return conn, err
	}
	code := func(err error) string {
		var pe *pgconn.PgError
		if !errors.As(err, &pe) {
			return fmt.Sprint(err)
		}
		return pe.Code
	}

	idle, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	for setting, want := range map[string]string{"lock_timeout": "5s", "statement_timeout": "10s"} {
		var got string
		if err := idle.QueryRow(t.Context(), "SELECT current_setting($1)", setting).Scan(&got); err != nil || got != want {
			t.Errorf("%s is %s, want %s (%v)", setting, got, want, err)
		}
	}
	// With one of these locks, it could make the others believe that somebody else is at work.
	for _, lock := range []string{
		"pg_advisory_lock(1)", "pg_advisory_lock(1, 1)", "pg_try_advisory_lock(1)", "pg_advisory_xact_lock(1)", "pg_try_advisory_xact_lock(1, 1)",
		"pg_advisory_lock_shared(1)", "pg_advisory_xact_lock_shared(1)", "pg_try_advisory_lock_shared(1)", "pg_try_advisory_xact_lock_shared(1, 1)",
	} {
		if _, err := idle.Exec(t.Context(), "SELECT "+lock); code(err) != "42501" { // insufficient_privilege
			t.Errorf("%s: got the error %v, want it denied", lock, err)
		}
		if _, err := d.App.Exec(t.Context(), "SELECT "+lock); err != nil {
			t.Errorf("the application can't call %s: %v", lock, err)
		}
	}
	// Functions of the table owner's take them too.
	if _, err := d.Owner(t).Exec(t.Context(), "SELECT pg_try_advisory_xact_lock(2)"); err != nil {
		t.Errorf("the table owner can't take a lock: %v", err)
	}
	if _, err := idle.Exec(t.Context(), "SELECT end_long_enrollments()"); code(err) != "42501" {
		t.Errorf("end_long_enrollments: got the error %v, want it denied", err)
	}

	// It turns off its timeouts, and stays in a transaction.
	long, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := long.Exec(t.Context(), "SET statement_timeout = 0; SET lock_timeout = 0; SET idle_in_transaction_session_timeout = 0"); err != nil {
		t.Fatal(err)
	}
	tx, err := long.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other := dbtest.New(t)
	end := func(d *dbtest.DB) (ended int) {
		t.Helper()
		if err := d.App.QueryRow(t.Context(), "SELECT end_long_enrollments()").Scan(&ended); err != nil {
			t.Fatal(err)
		}
		return ended
	}
	if _, err := tx.Exec(t.Context(), "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if n := end(d); n != 0 {
		t.Errorf("%d sessions were ended right away", n)
	}
	time.Sleep(16 * time.Second)
	// Another installation on the same server has no business with it.
	end(other)
	if _, err := tx.Exec(t.Context(), "SELECT 1"); err != nil {
		t.Errorf("the transaction was ended from another database: %v", err)
	}
	if n := end(d); n != 1 {
		t.Errorf("%d sessions were ended, want only the one with the long transaction", n)
	}
	if _, err := tx.Exec(t.Context(), "SELECT 1"); err == nil {
		t.Error("the long transaction goes on")
	}
	if err := idle.Ping(t.Context()); err != nil {
		t.Errorf("the other session was ended too: %v", err)
	}

	for n := 1; ; n++ { // idle is still there
		_, err := connect()
		if err == nil && n < 100 {
			continue
		}
		if code(err) != "53300" || n < 8 || n > 20 { // too_many_connections
			t.Errorf("connection %d: %v", n+1, err)
		}
		break
	}
}

func TestIntegrationEnsureLoginRefusesPrivilegedRoles(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	u, err := url.Parse(d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	// Changing the shared server's superuser would break every other test, so make sure
	// the refusal comes first.
	if err := db.EnsureLogin(t.Context(), d.SuperURL, u.User.Username(), "unused"); !errors.Is(err, db.ErrPrivileged) {
		t.Errorf("EnsureLogin for a superuser: %v, want ErrPrivileged", err)
	}
	if err := db.EnsureLogin(t.Context(), d.SuperURL, "", "unused"); err == nil {
		t.Error("EnsureLogin accepted an empty user name")
	}
	if err := db.EnsureLogin(t.Context(), d.SuperURL, "app", ""); err == nil {
		t.Error("EnsureLogin accepted an empty password")
	}
}

// noOrgKey lists the tables whose primary key doesn't start with org_id: the outbox is a
// queue, worked through in order.
var noOrgKey = []string{"outbox"}

// public are the tables without an org_id, and why. They have data that's the same for everybody
// and says nothing about anybody's network. Adding one is a decision to write down: it needs its
// exact name and a reason here.
var public = map[string]string{
	"vuln_sources":      "how new the copies of the public vulnerability data are",
	"vuln_bundle":       "which file the copies came from, without internet access",
	"vuln_cves":         "the NVD's records, which are published",
	"vuln_cve_named":    "the products that others name in those records",
	"vuln_cve_products": "the products in those records",
	"vuln_support":      "published operating system support dates from endoflife.date",
	"vuln_distro_fixes": "published package repair versions from Debian and Ubuntu",
	"vuln_kev":          "CISA's catalog of exploited vulnerabilities, which is published",
	"vuln_epss":         "FIRST's scores, which are published",
	"vuln_nvd_load":     "how far a copy of the NVD has got",
	"vuln_nvd_incoming": "the records of a copy that isn't complete",
}

// installation are the tables without an org_id that aren't public either, and why. They're about the
// host that Panoptes runs on, which all organizations share, so there's no organization that a row
// could belong to. Only a role of the central services works with them, and no request does. Adding one
// is a decision to write down too.
var installation = map[string]string{
	"clock_state":   "whether the clock of the database can be trusted",
	"clock_gaps":    "which days were missing on it",
	"results_clock": "whether the times of the scans have been put right after it was ahead",

	// All organizations share the observation consumer. Its checkpoint has no device data.
	"single_caught_up": "when ingest caught up with the shared stream of observations",

	"disk_samples":      "how much room there was on the disks of Panoptes itself",
	"disk_alarms":       "which of those disks everybody has been told about",
	"search_comparison": "what came of comparing the search index with the database, which is about the index of the whole installation",
	"rules_since":       "since when a rule has been in force that changes what the stored evidence means",
	// One list for all: which tables say something about devices. Only migrations write it.
	"device_stores": "what becomes of the rows of each table when a device is deleted",
}

// unread are the tables that the application can't even read, and why. Functions do that for it.
var unread = map[string]string{
	"deletion_keys":   "with it, anybody could try all MAC addresses on the hashes in deleted_macs",
	"deleted_macs":    "nobody should be able to list what was deleted",
	"deleted_entries": "nobody should be able to list what was deleted",
}

// narrow lists the only columns that the roles outside AppRole may touch, by role, table and
// privilege. What they may do beyond that are functions.
var narrow = map[string]map[string]map[string][]string{
	db.EnrollmentRole: {},
	db.NATSAuthRole: {
		"eye_keys":    {"SELECT": {"nkey", "revoked_at"}},
		"worker_keys": {"SELECT": {"nkey", "revoked_at"}},
	},
}

// TestIntegrationSchemaConventions checks every lane's tables, so a migration that
// forgets org_id or a grant fails here.
func TestIntegrationSchemaConventions(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	q := d.Owner(t)

	type table struct {
		OID     uint32
		Name    string
		OrgID   bool   // has org_id text NOT NULL
		KeyHead string // the primary key's first column
		Select  bool
		Public  bool // PUBLIC has any privilege
	}
	rows, err := q.Query(t.Context(), `
		SELECT c.oid, c.relname::text,
			EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'org_id'
				AND a.attnotnull AND a.atttypid = 'text'::regtype),
			coalesce((SELECT a.attname::text FROM pg_constraint k
				JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[1]
				WHERE k.conrelid = c.oid AND k.contype = 'p'), ''),
			has_table_privilege($1::name, c.oid, 'SELECT'),
			has_table_privilege('public'::name, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
		FROM pg_class c
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
			AND NOT c.relispartition AND c.relname <> 'goose_db_version'
		ORDER BY c.relname`, db.AppRole)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowToStructByPos[table])
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) == 0 {
		t.Fatal("found no tables")
	}
	may := func(role string, table uint32, privilege string) (has bool) {
		if err := q.QueryRow(t.Context(), "SELECT has_table_privilege($1::name, $2::oid, $3::text)", role, table, privilege).Scan(&has); err != nil {
			t.Fatal(err)
		}
		return has
	}
	for _, tb := range tables {
		if public[tb.Name] != "" {
			// Whoever answers requests can only read these. Otherwise one organization could
			// change what the others see.
			for _, priv := range []string{"INSERT", "UPDATE", "DELETE"} {
				if may(db.AppRole, tb.OID, priv) {
					t.Errorf("%s: %s has %s on public data; grant it to %s", tb.Name, db.AppRole, priv, db.VulndataRole)
				}
			}
		} else if installation[tb.Name] == "" {
			if !tb.OrgID {
				t.Errorf("%s has no org_id text NOT NULL", tb.Name)
			}
			if tb.KeyHead != "org_id" && !slices.Contains(noOrgKey, tb.Name) {
				t.Errorf("%s: the primary key starts with %q, want org_id", tb.Name, tb.KeyHead)
			}
		}
		if !tb.Select && unread[tb.Name] == "" {
			t.Errorf("%s: %s can't read it; grant it in the migration that creates the table", tb.Name, db.AppRole)
		}
		if tb.Select && unread[tb.Name] != "" {
			t.Errorf("%s: %s can read it, and shouldn't", tb.Name, db.AppRole)
		}
		if tb.Public {
			t.Errorf("%s: PUBLIC has privileges on it", tb.Name)
		}
		for _, priv := range []string{"TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"} {
			for _, role := range []string{db.AppRole, db.VulndataRole} {
				if may(role, tb.OID, priv) {
					t.Errorf("%s: %s has %s on it", tb.Name, role, priv)
				}
			}
		}
	}

	for role, tables := range narrow {
		rows, err := q.Query(t.Context(), `
			SELECT c.relname::text, a.attname::text, p.privilege
			FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped,
				unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) p (privilege)
			WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm') AND c.relname <> 'goose_db_version'
				AND has_column_privilege($1::name, c.oid, a.attnum, p.privilege)
			UNION ALL
			SELECT c.relname::text, '', p.privilege FROM pg_class c, unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER', 'MAINTAIN']) p (privilege)
			WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm') AND has_table_privilege($1::name, c.oid, p.privilege)`, role)
		if err != nil {
			t.Fatal(err)
		}
		var name, column, privilege string
		if _, err := pgx.ForEachRow(rows, []any{&name, &column, &privilege}, func() error {
			if !slices.Contains(tables[name][privilege], column) {
				t.Errorf("%s has %s on %s.%s, and mustn't", role, privilege, name, column)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	rows, err = q.Query(t.Context(), `
		SELECT k.conname::text, k.conrelid::regclass::text, k.confrelid::regclass::text, l.attname = 'org_id' AND r.attname = 'org_id'
		FROM pg_constraint k
		JOIN pg_attribute l ON l.attrelid = k.conrelid AND l.attnum = k.conkey[1]
		JOIN pg_attribute r ON r.attrelid = k.confrelid AND r.attnum = k.confkey[1]
		WHERE k.contype = 'f' AND k.connamespace = 'public'::regnamespace ORDER BY 2, 1`)
	if err != nil {
		t.Fatal(err)
	}
	type foreignKey struct {
		Name, From, To string
		ByOrg          bool
	}
	keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[foreignKey])
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		switch {
		case public[k.From] != "" && public[k.To] == "":
			t.Errorf("%s.%s: public data can't refer to an organization's", k.From, k.Name)
		case public[k.To] == "" && !k.ByOrg:
			t.Errorf("%s.%s doesn't start with org_id, so it can cross organizations", k.From, k.Name)
		}
	}
}

// callable lists the functions of ours that a role may call, or that everybody may, for "public".
func callable(t *testing.T, q db.Querier, role string) []string {
	t.Helper()
	rows, err := q.Query(t.Context(), `
		SELECT p.oid::regprocedure::text FROM pg_proc p
		WHERE p.pronamespace = 'public'::regnamespace AND has_function_privilege($1::name, p.oid, 'EXECUTE') ORDER BY 1`, role)
	if err != nil {
		t.Fatal(err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// A migration that makes a function needn't think of everybody who isn't to call it.
func TestIntegrationFunctionsArePrivate(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	if all := callable(t, owner, "public"); len(all) > 0 {
		t.Errorf("everybody may call %v; grant them to the roles that need them, and not to PUBLIC", all)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`CREATE FUNCTION fresh() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'`)
	exec(`CREATE PROCEDURE fresh_too() LANGUAGE sql AS 'SELECT 1'`)
	for who, q := range map[string]*pgxpool.Pool{"the application": d.App, "vulndata": d.Vulndata(t), "enrollment": d.Enrollment(t), "nats-auth": d.NATSAuth(t)} {
		for _, sql := range []string{`SELECT fresh()`, `CALL fresh_too()`} {
			_, err := q.Exec(t.Context(), sql)
			wantCode(t, err, "42501", who+": "+sql) // insufficient_privilege
		}
	}
	exec(`GRANT EXECUTE ON FUNCTION fresh TO ` + db.AppRole)
	if _, err := d.App.Exec(t.Context(), `SELECT fresh()`); err != nil {
		t.Errorf("after a grant: %v", err)
	}
}

// An installation from before that rule gets it with the next upgrade, and loses nothing that it uses.
func TestIntegrationFunctionsBecomePrivate(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	granted := map[string][]string{}
	for _, role := range []string{db.AppRole, db.VulndataRole, db.EnrollmentRole, db.NATSAuthRole} {
		granted[role] = callable(t, owner, role)
	}
	if !slices.ContainsFunc(granted[db.AppRole], func(f string) bool { return strings.HasPrefix(f, "maintain_partitions(") }) || len(granted[db.EnrollmentRole]) == 0 {
		t.Fatalf("the roles may call %v, which can't be all", granted)
	}
	for _, sql := range []string{
		`ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON ROUTINES TO PUBLIC`,
		`GRANT EXECUTE ON ALL ROUTINES IN SCHEMA public TO PUBLIC`,
		`CREATE FUNCTION old("Odd name" text, integer DEFAULT 1) RETURNS integer LANGUAGE sql AS 'SELECT 1'`,
		`CREATE PROCEDURE old_too() LANGUAGE sql AS 'SELECT 1'`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// One that isn't the owner's to change. It mustn't stop the upgrade, but somebody should hear of it.
	if _, err := open(t, d.SuperURL).Exec(t.Context(), `CREATE FUNCTION somebody_elses() RETURNS integer LANGUAGE sql AS 'SELECT 1'`); err != nil {
		t.Fatal(err)
	}
	if n := len(callable(t, owner, "public")); n < 10 {
		t.Fatalf("before the upgrade, everybody may call only %d functions", n)
	}
	var log bytes.Buffer
	for range 2 { // the second time, there's nothing to do
		if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.NewTextHandler(&log, nil))); err != nil {
			t.Fatal(err)
		}
	}
	if all := callable(t, owner, "public"); !slices.Equal(all, []string{"somebody_elses()"}) {
		t.Errorf("after the upgrade, everybody may still call %v", all)
	}
	if !strings.Contains(log.String(), "somebody_elses()") {
		t.Errorf("nobody hears of the function that's left: %s", log.String())
	}
	for role, before := range granted {
		now := slices.DeleteFunc(callable(t, owner, role), func(f string) bool { return f == "somebody_elses()" })
		if !slices.Equal(now, before) {
			t.Errorf("%s may call %v, and before it was %v", role, now, before)
		}
	}

	// The functions behind triggers still run, for a role that may not call them.
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:01', 'd')`,
	} {
		if _, err := d.App.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	var queued int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM classify_queue WHERE device_id = 'd'`).Scan(&queued); err != nil || queued != 1 {
		t.Errorf("the trigger queued %d devices, %v", queued, err)
	}
}

func TestIntegrationOrganizationIDsFitInSubjects(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	const insert = "INSERT INTO organizations (org_id, name) VALUES ($1, 'Example')"
	if _, err := d.App.Exec(t.Context(), insert, db.NewID()); err != nil {
		t.Errorf("inserting a ULID: %v", err)
	}
	for _, bad := range []string{"", "a.b", "a*", ">", "a b", "a\n", strings.Repeat("x", 65)} {
		_, err := d.App.Exec(t.Context(), insert, bad)
		wantCode(t, err, "23514", fmt.Sprintf("org_id %q", bad)) // check_violation
	}
}

// The application adds to the log of what was done with it, and can't take anything away again.
func TestIntegrationAuditLogStays(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	exec := func(pool *pgxpool.Pool, sql string, args ...any) error {
		_, err := pool.Exec(t.Context(), sql, args...)
		return err
	}
	must := func(pool *pgxpool.Pool, sql string, args ...any) {
		t.Helper()
		if err := exec(pool, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const add = `INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, details) VALUES ('acme', $1, $2, $3, $4, $5, $6)`
	now := time.Now()
	must(d.App, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	must(d.App, add, "old", now.AddDate(-2, 0, 1), "user", "u1", "user.disabled", `{}`)
	must(d.App, `SELECT maintain_partitions('audit_log', 'month', '2 years')`)
	must(d.App, add, "new", now, "nobody", "", "session.refused", `{"tries": 3}`)
	// One that the function made some months ago.
	old := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -8, 0)
	owner := d.Owner(t)
	must(owner, fmt.Sprintf(`CREATE TABLE audit_log_p%s PARTITION OF audit_log FOR VALUES FROM ('%s') TO ('%s')`, old.Format("200601"), old.Format(time.RFC3339), old.AddDate(0, 1, 0).Format(time.RFC3339)))
	must(d.App, add, "months", old.AddDate(0, 0, 3), "host", "", "owner.changed", `{}`)

	month := "audit_log_p" + old.Format("200601")
	for _, sql := range []string{
		`SELECT maintain_partitions('audit_log', 'month', '7 days')`, `SELECT maintain_partitions('audit_log', 'month', '1 year')`,
		`SELECT maintain_partitions('audit_log', 'month', '23 months 30 days')`, `SELECT maintain_partitions('audit_log', 'month', '720 days')`,
		`SELECT maintain_partitions('audit_log', 'month', '-3 years')`, `SELECT maintain_partitions('audit_log', 'month', NULL)`,
		`SELECT maintain_partitions('audit_log', 'day', '3 years')`, // others couldn't be made any more
		`SELECT maintain_partitions('AUDIT_LOG', 'month', '7 days')`, `SELECT maintain_partitions('public.audit_log', 'month', '7 days')`,
		`SELECT maintain_partitions('"audit_log"', 'month', '7 days')`, `SELECT maintain_partitions('audit_log_default', 'month', '7 days')`,
		`SELECT maintain_partitions('` + month + `', 'month', '7 days')`,
		`UPDATE audit_log SET actor_id = 'u2'`, `DELETE FROM audit_log`, `TRUNCATE audit_log`, `DROP TABLE audit_log`, `DROP TABLE ` + month,
		`DELETE FROM audit_log_default`, `DELETE FROM ` + month, `TRUNCATE ` + month, `UPDATE ` + month + ` SET action = 'a.b'`,
		`ALTER TABLE audit_log DETACH PARTITION ` + month, `ALTER TABLE audit_log DISABLE TRIGGER ALL`,
		`INSERT INTO audit_log SELECT * FROM audit_log ON CONFLICT (org_id, entry_id, at) DO UPDATE SET action = 'a.b'`,
		`MERGE INTO audit_log a USING (SELECT 1) x ON true WHEN MATCHED THEN DELETE`,
		`CREATE TABLE audit_log_p209901 PARTITION OF audit_log FOR VALUES FROM ('2099-01-01') TO ('2099-02-01')`,
		`CREATE RULE r AS ON INSERT TO audit_log DO INSTEAD NOTHING`,
		`CREATE OR REPLACE FUNCTION maintain_partitions(parent text, step text, keep interval) RETURNS integer LANGUAGE sql AS 'SELECT 1'`,
	} {
		if err := exec(d.App, sql); err == nil {
			t.Errorf("the application may do this: %s", sql)
		}
	}
	for what, args := range map[string][]any{
		"an action that isn't one": {"x", now, "user", "u1", "Disabled a user", `{}`}, "a user without an ID": {"x", now, "user", "", "a.b", `{}`},
		"somebody unknown with an ID": {"x", now, "nobody", "u1", "a.b", `{}`}, "a list of details": {"x", now, "user", "u1", "a.b", `[]`},
		"details without end": {"x", now, "user", "u1", "a.b", `{"x": "` + strings.Repeat("x", 9000) + `"}`},
	} {
		if err := exec(d.App, add, args...); err == nil {
			t.Errorf("the log takes %s", what)
		}
	}
	must(d.App, `SELECT maintain_partitions('audit_log', 'month', '2 years')`)
	must(d.App, `SELECT maintain_partitions('audit_log', 'month', '10 years')`)
	var left string
	if err := d.App.QueryRow(t.Context(), `SELECT string_agg(entry_id, ' ' ORDER BY at) FROM audit_log`).Scan(&left); err != nil || left != "old months new" {
		t.Errorf("the log has %q, %v", left, err)
	}

	// What's older than that goes, a month at a time.
	past := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -26, 0)
	must(owner, fmt.Sprintf(`CREATE TABLE audit_log_p%s PARTITION OF audit_log FOR VALUES FROM ('%s') TO ('%s')`, past.Format("200601"), past.Format(time.RFC3339), past.AddDate(0, 1, 0).Format(time.RFC3339)))
	must(d.App, add, "past", past.AddDate(0, 0, 3), "host", "", "owner.changed", `{}`)
	must(d.App, `SELECT maintain_partitions('audit_log', 'month', '2 years')`)
	if err := d.App.QueryRow(t.Context(), `SELECT string_agg(entry_id, ' ' ORDER BY at) FROM audit_log`).Scan(&left); err != nil || left != "old months new" {
		t.Errorf("after two years, the log has %q, %v", left, err)
	}
	// The other tables are as they were.
	must(d.App, `SELECT maintain_partitions('events', 'month', '7 days')`)
}

// Upgrading through 20280314000000 clears pre-upgrade range_days.named bits (which stored sweep start hours)
// while keeping range_days.hours intact.
func TestIntegrationUpgradeClearsLegacyRangeDaysNamed(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), 20280313000001); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}
	const mask = (1 << 9) | (1 << 15) | (1 << 21)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		fmt.Sprintf(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered)
			VALUES ('acme', 'lan', '192.0.2.0/24', 'east', 'ip_sweep', '2026-12-20', %d, %d, 5)`, mask, mask),
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	var gotHours, gotNamed int
	if err := owner.QueryRow(t.Context(), `SELECT hours, named FROM range_days WHERE org_id = 'acme' AND day = '2026-12-20'`).Scan(&gotHours, &gotNamed); err != nil {
		t.Fatalf("reading range_days after upgrade: %v", err)
	}
	if gotHours != mask {
		t.Errorf("range_days.hours = %d, want %d preserved", gotHours, mask)
	}
	if gotNamed != 0 {
		t.Errorf("range_days.named = %d after upgrade, want 0 (legacy start-hour bits cleared)", gotNamed)
	}
}

// beforeMigration returns the version of the migration immediately before the one whose filename ends
// with suffix, so upgrade tests keep working even if another migration is inserted or renamed ahead of it.
func beforeMigration(t *testing.T, suffix string) int64 {
	t.Helper()
	entries, err := fs.ReadDir(db.Migrations(), ".")
	if err != nil {
		t.Fatalf("reading migrations: %v", err)
	}
	type item struct {
		ver  int64
		name string
	}
	var all []item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			t.Fatalf("migration %q has no version prefix", e.Name())
		}
		ver, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatalf("parsing version of %q: %v", e.Name(), err)
		}
		all = append(all, item{ver: ver, name: e.Name()})
	}
	slices.SortFunc(all, func(a, b item) int {
		switch {
		case a.ver < b.ver:
			return -1
		case a.ver > b.ver:
			return 1
		default:
			return 0
		}
	})
	i := slices.IndexFunc(all, func(x item) bool { return strings.HasSuffix(x.name, suffix) })
	if i <= 0 {
		t.Fatalf("migration ending with %q not found after another migration", suffix)
	}
	return all[i-1].ver
}

// Upgrading through _api_approved_mac.sql backfills infrastructure_snmp.approved_macs from the uncontested IPv4
// binding active at each switch's last good SNMP answer (not a later stranger holding the IP), leaves
// switches with no good answer or only a contested binding empty, and grants panoptes_app UPDATE on it.
func TestIntegrationUpgradeBackfillsApprovedMAC(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_api_approved_mac.sql")); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES
			('acme', 'r-att', 'east', 'hq', 'lan', 'attached', '192.0.2.0/25', 'eth0')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES
			('acme', 'd1', 1, 'mac', 'active', now(), false, now(), now(), now()),
			('acme', 'd2', 1, 'mac', 'active', now(), false, now(), now(), now()),
			('acme', 'd3', 1, 'mac', 'active', now(), false, now(), now(), now()),
			('acme', 'stranger', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id) VALUES
			('acme', 'sw-answered', 'hq', 'lan', 'Core', '192.0.2.1', 'east'),
			('acme', 'sw-never', 'hq', 'lan', 'Fresh', '192.0.2.2', 'east'),
			('acme', 'sw-contested', 'hq', 'lan', 'Fought', '192.0.2.3', 'east'),
			('acme', 'sw-archived', 'hq', 'lan', 'Archived', '192.0.2.4', 'east'),
			('acme', 'sw-v3', 'hq', 'lan', 'V3', '192.0.2.5', 'east'),
			('acme', 'sw-merged', 'hq', 'lan', 'Merged', '192.0.2.6', 'east'),
			('acme', 'sw-mcast', 'hq', 'lan', 'Mcast', '192.0.2.7', 'east'),
			('acme', 'sw-infinity', 'hq', 'lan', 'Infinity', '192.0.2.8', 'east'),
			('acme', 'sw-finite-contest', 'hq', 'lan', 'FiniteContest', '192.0.2.9', 'east'),
			('acme', 'sw-attached-own', 'hq', 'lan', 'AttachedOwn', '192.0.2.10', 'east'),
			('acme', 'sw-routed-own', 'hq', 'lan', 'RoutedOwn', '192.0.2.200', 'east')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES
			('acme', 'sw-answered', 'x', 'v2c', '', '', ''),
			('acme', 'sw-never', 'x', 'v2c', '', '', ''),
			('acme', 'sw-contested', 'x', 'v2c', '', '', ''),
			('acme', 'sw-archived', 'x', 'v2c', '', '', ''),
			('acme', 'sw-v3', 'x', 'v3', 'u', 'sha256', 'aes256'),
			('acme', 'sw-merged', 'x', 'v2c', '', '', ''),
			('acme', 'sw-mcast', 'x', 'v2c', '', '', ''),
			('acme', 'sw-infinity', 'x', 'v2c', '', '', ''),
			('acme', 'sw-finite-contest', 'x', 'v2c', '', '', ''),
			('acme', 'sw-attached-own', 'x', 'v2c', '', '', ''),
			('acme', 'sw-routed-own', 'x', 'v2c', '', '', '')`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_at, answered_at) VALUES
			('acme', 'sw-answered', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-contested', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-archived', '2026-12-01T10:00:00Z', '2026-12-01T10:00:00Z'),
			('acme', 'sw-v3', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-merged', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-mcast', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-infinity', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-finite-contest', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-attached-own', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z'),
			('acme', 'sw-routed-own', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z')`,
		// sw-answered was at 00:00:5e:00:53:01 when it last answered (10:00Z); a stranger took the IP at 12:00Z.
		// sw-contested had real binding contested=true AND intruder closed binding with contested=false, close_reason='contested'.
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, closed_at, close_reason, relevant_until, source_interval, contested, sources) VALUES
			('acme', 'b1-legit', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T11:00:00Z', '2026-12-20T11:00:00Z', '2026-12-20T11:00:00Z', 'absent', '2026-12-20T11:00:00Z', '30 minutes', false, '[]'),
			('acme', 'b1-stranger', 'lan', '192.0.2.1', '00:00:5e:00:53:99', 'stranger', 2, '2026-12-20T12:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b2', 'lan', '192.0.2.2', '00:00:5e:00:53:02', 'd2', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b3-real', 'lan', '192.0.2.3', '00:00:5e:00:53:03', 'd3', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', true, '[]'),
			('acme', 'b3-intruder', 'lan', '192.0.2.3', '00:00:5e:00:53:77', 'stranger', 0, '2026-12-20T09:30:00Z', '2026-12-20T10:30:00Z', '2026-12-20T10:30:00Z', '2026-12-20T10:30:00Z', 'contested', '2026-12-20T10:30:00Z', '30 minutes', false, '[]'),
			('acme', 'b4-stranger', 'lan', '192.0.2.4', '00:00:5e:00:53:88', 'stranger', 2, '2026-12-10T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b5-v3', 'lan', '192.0.2.5', '00:00:5e:00:53:05', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b6-merged', 'lan', '192.0.2.6', '00:00:5e:00:53:06', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T11:00:00Z', '2026-12-20T11:00:00Z', '2026-12-20T11:00:00Z', 'merged', '2026-12-20T11:00:00Z', '30 minutes', false, '[]'),
			('acme', 'b7-mcast', 'lan', '192.0.2.7', '01:00:5e:00:53:07', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b8-inf', 'lan', '192.0.2.8', '00:00:5e:00:53:08', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b9-fin', 'lan', '192.0.2.9', '00:00:5e:00:53:09', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[]'),
			('acme', 'b10-att-own', 'lan', '192.0.2.10', '00:00:5e:00:53:10', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[{"method":"snmp_addresses","reporter":"sw-attached-own"}]'),
			('acme', 'b11-rtd-own', 'lan', '192.0.2.200', '00:00:5e:00:53:11', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', NULL, NULL, NULL, '30 minutes', false, '[{"method":"snmp_addresses","reporter":"sw-routed-own"}]')`,
		`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES
			('acme', 'lan', '192.0.2.8', 'infinity'),
			('acme', 'lan', '192.0.2.9', '2026-12-20T09:30:00Z')`,
		`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups) VALUES
			('acme', 'b4-legit', 'lan', '192.0.2.4', '00:00:5e:00:53:04', '{}', 'd1', '2026-12-01T09:00:00Z', '2026-12-02T09:00:00Z', 'absent', '2026-12-02T09:00:00Z', '[]', '[]')`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	app := open(t, d.AppURL)
	want := map[string]string{
		"sw-answered":       "00:00:5e:00:53:01",
		"sw-never":          "",
		"sw-contested":      "",
		"sw-archived":       "00:00:5e:00:53:04",
		"sw-v3":             "",
		"sw-merged":         "",
		"sw-mcast":          "",
		"sw-infinity":       "",
		"sw-finite-contest": "",
		"sw-attached-own":   "00:00:5e:00:53:10",
		"sw-routed-own":     "",
	}
	for id, wantMAC := range want {
		var got string
		if err := app.QueryRow(t.Context(), `SELECT array_to_string(approved_macs, ',') FROM infrastructure_snmp WHERE org_id = 'acme' AND infrastructure_device_id = $1`, id).Scan(&got); err != nil {
			t.Fatalf("reading %s: %v", id, err)
		}
		if got != wantMAC {
			t.Errorf("%s: approved_macs = %q, want %q", id, got, wantMAC)
		}
	}
	if _, err := app.Exec(t.Context(), `UPDATE infrastructure_snmp SET approved_macs = ARRAY['00:00:5e:00:53:02'::macaddr] WHERE org_id = 'acme' AND infrastructure_device_id = 'sw-never'`); err != nil {
		t.Errorf("panoptes_app updating approved_macs: %v", err)
	}
}

// Upgrading through _enrollment_silent_eye_keeps_withheld.sql / backfill sets contest_held_at for switches
// already withheld for contested_address and for switches whose active contest is masked by exclusion.
func TestIntegrationUpgradeBackfillsContestHeldAt(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_enrollment_silent_eye_keeps_withheld.sql")); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES
			('acme', 'd1', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id) VALUES
			('acme', 'sw-held', 'hq', 'lan', 'Held', '192.0.2.1', 'east'),
			('acme', 'sw-excl', 'hq', 'lan', 'Excl', '192.0.2.2', 'east'),
			('acme', 'sw-clean', 'hq', 'lan', 'Clean', '192.0.2.3', 'east')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, withheld, withheld_since) VALUES
			('acme', 'sw-held', 'x', 'v2c', '', '', '', 'contested_address', '2026-12-20T10:00:00Z'),
			('acme', 'sw-excl', 'x', 'v2c', '', '', '', 'excluded', '2026-12-20T11:00:00Z'),
			('acme', 'sw-clean', 'x', 'v2c', '', '', '', '', NULL)`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, contested) VALUES
			('acme', 'b-excl', 'lan', '192.0.2.2', '00:00:5e:00:53:02', 'd1', 1, '2026-12-20T10:00:00Z', '2026-12-20T11:00:00Z', '2026-12-20T11:00:00Z', '30 minutes', true)`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	app := open(t, d.AppURL)
	for id, wantHeld := range map[string]bool{"sw-held": true, "sw-excl": true, "sw-clean": false} {
		var got bool
		if err := app.QueryRow(t.Context(), `SELECT contest_held_at IS NOT NULL FROM infrastructure_snmp WHERE org_id = 'acme' AND infrastructure_device_id = $1`, id).Scan(&got); err != nil {
			t.Fatalf("reading %s: %v", id, err)
		}
		if got != wantHeld {
			t.Errorf("%s: contest_held_at set = %v, want %v", id, got, wantHeld)
		}
	}
}

// Whoever hears of exploited vulnerabilities also hears of those that nobody can confirm, over the same channels and for the
// same sites.
func TestIntegrationUpgradeExploitedByName(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	// The trains give it another number, so it goes by its name.
	before := int64(0)
	for _, s := range provider.ListSources() {
		if strings.HasSuffix(s.Path, "_vulns_exploited_by_name.sql") {
			break
		}
		before = s.Version
	}
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO notification_channels (org_id, channel_id, name, kind, config) VALUES ('acme', 'all', 'All', 'webhook', '{}'), ('acme', 'hq', 'HQ', 'webhook', '{}'), ('acme', 'other', 'Other', 'webhook', '{}')`,
		`INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, randomized) VALUES
			('acme', 'kev_match', 'all', true, 'ignore'), ('acme', 'kev_match', 'hq', false, 'digest'), ('acme', 'new_vuln', 'other', true, 'digest')`,
		`INSERT INTO notification_subscription_sites (org_id, trigger, channel_id, site_id) VALUES ('acme', 'kev_match', 'hq', 'hq')`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	check := func(want ...string) {
		t.Helper()
		rows, _ := owner.Query(t.Context(), `SELECT concat_ws(' ', channel_id, all_sites, randomized, (SELECT string_agg(site_id, ',') FROM notification_subscription_sites x
			WHERE (x.org_id, x.trigger, x.channel_id) = (s.org_id, s.trigger, s.channel_id))) FROM notification_subscriptions s WHERE trigger = 'kev_named' ORDER BY 1`)
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("subscribed to it are %q, %v; want %q", got, err, want)
		}
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("all t ignore", "hq f digest hq")
	if _, err := provider.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestIntegrationUpgradeSupportChoice(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), 20280315000001); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}

	for _, stmt := range []string{
		`INSERT INTO organizations (org_id,name) VALUES ('acme','Acme')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO device_facts(org_id,device_id,fact,value,confidence,probably,version,clue,rule,reasons) VALUES ('acme','d','os','windows',1,false,'10 22H2','user','','[]')`,
		`DELETE FROM classify_queue`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	check := func(version string, queued bool) {
		t.Helper()
		var got string
		var pending bool
		if err := owner.QueryRow(t.Context(), `SELECT version, EXISTS(SELECT FROM classify_queue WHERE device_id='d') FROM device_facts WHERE device_id='d' AND clue='user' AND value='windows'`).Scan(&got, &pending); err != nil {
			t.Fatal(err)
		}
		if got != version || pending != queued {
			t.Fatalf("inherited version %q, queued %t", got, pending)
		}
	}
	check("10 22H2", false)
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("", true)
}

func TestIntegrationSettingsLock(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := dbtest.New(t).App
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := db.LockSettings(ctx, tx, "acme"); err != nil {
		t.Fatal(err)
	}
	check := func(org string, want bool) {
		t.Helper()
		var available bool
		if err := pool.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended('settings ' || $1, 0))", org).Scan(&available); err != nil {
			t.Fatal(err)
		}
		if available != want {
			t.Fatalf("settings lock for %s available = %v, want %v", org, available, want)
		}
	}
	check("acme", false)
	check("other", true)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	check("acme", true)
}

// Migration _enrollment_whole_blocks.sql alters existing tables and must wait only a bounded time for a lock
// (failing with SQLSTATE 55P03 instead of queueing behind a long transaction indefinitely).
func TestIntegrationEnrollmentWholeBlocksMigrationLockTimeout(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_enrollment_whole_blocks.sql")); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}

	blocker := open(t, d.OwnerURL)
	tx, err := blocker.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), `LOCK TABLE workers IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, err = provider.UpByOne(ctx)
	wantCode(t, err, "55P03", "migration waiting for lock on workers")

	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatalf("UpByOne after lock released: %v", err)
	}
}

// Migration _results_whole_blocks.sql alters existing tables and must wait only a bounded time for a lock
// (failing with SQLSTATE 55P03 instead of queueing behind a long transaction indefinitely).
func TestIntegrationResultsWholeBlocksMigrationLockTimeout(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_results_whole_blocks.sql")); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}

	blocker := open(t, d.OwnerURL)
	tx, err := blocker.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), `LOCK TABLE enrichment_jobs IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, err = provider.UpByOne(ctx)
	wantCode(t, err, "55P03", "migration waiting for lock on enrichment_jobs")

	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatalf("UpByOne after lock released: %v", err)
	}
}

// The approved_mac backfill must bound row-lock waits with a local lock_timeout
// so a concurrent writer holding a target row cannot stall upgrades indefinitely.
func TestIntegrationApprovedMACBackfillLockTimeout(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_api_approved_mac_backfill.sql")); err != nil {
		t.Fatalf("UpTo pre-backfill: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd1', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id) VALUES ('acme', 'sw-lock', 'hq', 'lan', 'Locked', '192.0.2.1', 'east')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'sw-lock', 'x', 'v2c', '', '', '')`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_at, answered_at) VALUES ('acme', 'sw-lock', '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z')`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval) VALUES ('acme', 'b1', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd1', 1, '2026-12-20T09:00:00Z', '2026-12-20T13:00:00Z', '2026-12-20T13:00:00Z', '30 minutes')`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	blocker := open(t, d.OwnerURL)
	tx, err := blocker.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM infrastructure_snmp WHERE org_id = 'acme' AND infrastructure_device_id = 'sw-lock' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, err = provider.UpByOne(ctx)
	wantCode(t, err, "55P03", "approved_mac backfill waiting for row lock")

	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatalf("UpByOne after row lock released: %v", err)
	}
}

// After a restore, large tables have no statistics yet; Migrate must gather
// missing statistics BEFORE running pending migrations so backfills get good query plans.
func TestIntegrationMigrateGathersStatisticsBeforePendingMigrations(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_api_approved_mac_backfill.sql")); err != nil {
		t.Fatalf("UpTo pre-backfill: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`ALTER TABLE events_default SET (autovacuum_enabled = false)`,
		`INSERT INTO events (org_id, event_id, type, occurred_at, event)
			SELECT 'acme', 'e' || i, 'device.new', now(), convert_to(repeat('x', 400), 'UTF8') FROM generate_series(1, 4000) i`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	var hasStats bool
	if err := owner.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stats WHERE schemaname = 'public' AND tablename = 'events')`).Scan(&hasStats); err != nil {
		t.Fatal(err)
	}
	if hasStats {
		t.Fatal("events already has statistics before Migrate")
	}

	var log bytes.Buffer
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.NewTextHandler(&log, nil))); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	out := log.String()
	statsAt := strings.Index(out, "table=events ")
	appliedAt := strings.Index(out, "applied migration")
	if statsAt < 0 || appliedAt < 0 || statsAt > appliedAt {
		t.Errorf("expected firstStatistics for events before applied migration (statsAt=%d appliedAt=%d):\n%s", statsAt, appliedAt, out)
	}
	if n := strings.Count(out, "table=events "); n != 1 {
		t.Errorf("events analyzed %d times, want once:\n%s", n, out)
	}
}

// The silent_eye backfill must bound row-lock waits with a local lock_timeout
// so a concurrent writer holding a target row cannot stall upgrades indefinitely.
func TestIntegrationSilentEyeBackfillLockTimeout(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_enrollment_silent_eye_backfill.sql")); err != nil {
		t.Fatalf("UpTo pre-backfill: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id) VALUES ('acme', 'sw-lock', 'hq', 'lan', 'Locked', '192.0.2.1', 'east')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, withheld, withheld_since) VALUES ('acme', 'sw-lock', 'x', 'v2c', 'contested_address', now())`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	blocker := open(t, d.OwnerURL)
	tx, err := blocker.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM infrastructure_snmp WHERE org_id = 'acme' AND infrastructure_device_id = 'sw-lock' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, err = provider.UpByOne(ctx)
	wantCode(t, err, "55P03", "silent_eye backfill waiting for row lock")

	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatalf("UpByOne after row lock released: %v", err)
	}
}

// What a whole round rests on is only known where the last go at a block was that round. Where another one had begun since, its addresses
// and what was checked have taken the place of the older ones, so nobody knows them any more.
func TestIntegrationUpgradeOnlyKnowsWhatRoundsRestOn(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := provider.UpTo(t.Context(), beforeMigration(t, "_results_blocks_decisions.sql")); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		// The first block's last go went to its end. The second one's has only begun again, and the third one's says less than it should.
		`INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, covered_to, began_at, covered_at, full_at, ips, unchecked) VALUES
			('acme', 'd1', 'lan', 0, 9362, '2026-12-01', '2026-12-02', '2026-12-02', '{192.0.2.10}', true),
			('acme', 'd1', 'lan', 1, 9862, '2026-12-08', '2026-12-08', '2026-12-02', '{192.0.2.77}', false),
			('acme', 'd1', 'lan', 2, 28086, NULL, '2026-12-02', '2026-12-02', '{}', false)`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := owner.QueryRow(t.Context(), `SELECT string_agg(block_number || ': ' || CASE WHEN full_at IS NULL THEN 'not known' ELSE array_to_string(full_ips, ' ') || ' ' || full_unchecked END, ', ' ORDER BY block_number) FROM block_coverage`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "0: 192.0.2.10 true, 1: not known, 2: not known"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// A yes for a few devices is undone along with the names. Otherwise it would be one for all of them after the next upgrade.
func TestIntegrationWithoutTheNamesNobodyHasSaidYes(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	before := beforeMigration(t, "_results_every_port_rounds.sql")
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `INSERT INTO organizations (org_id, name, whole_blocks, every_port_names) VALUES ('acme', 'Acme', true, '{d1}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	var on bool
	if err := owner.QueryRow(t.Context(), `SELECT whole_blocks FROM organizations`).Scan(&on); err != nil || on {
		t.Errorf("it's still on: %v, %v", on, err)
	}
}

// Of the workers from before, those that have sites keep them as they are. Nobody has chosen any for the others.
func TestIntegrationUpgradeWhoChoseTheSites(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	before := beforeMigration(t, "_results_a_worker_follows_its_guard.sql")
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatalf("UpTo pre-upgrade: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan')`,
		`INSERT INTO workers (org_id, worker_id, name, site_choice) VALUES ('acme', 'none', 'None', 'people'), ('acme', 'new', 'New', 'open'), ('acme', 'one', 'One', 'people'), ('acme', 'itself', 'Itself', 'itself')`,
		`UPDATE workers SET knows_sites = true, guard_reach = '{"only": true}'`,
		`INSERT INTO worker_sites (org_id, worker_id, site_id) VALUES ('acme', 'one', 'mill'), ('acme', 'itself', 'mill')`,
	} {
		if _, err := owner.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	is := func(when, want string) {
		t.Helper()
		var got string
		if err := owner.QueryRow(t.Context(), `SELECT string_agg(worker_id || '=' || site_choice, ' ' ORDER BY worker_id) FROM workers`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
	}
	const upgraded = "itself=itself new=itself none=itself one=people"
	for _, when := range []string{"after the upgrade", "and after another one"} {
		if _, err := provider.Up(t.Context()); err != nil {
			t.Fatalf("Up: %v", err)
		}
		is(when, upgraded)
		// The version before may still be running. It looks for these, and has whatever has scanned before be for people to decide.
		if _, err := owner.Exec(t.Context(), `UPDATE workers SET site_choice = 'people' WHERE worker_id IN (SELECT worker_id FROM workers WHERE org_id = 'acme' AND site_choice = 'open' AND knows_sites AND guard_reach IS NOT NULL
			ORDER BY worker_id FOR NO KEY UPDATE)`); err != nil {
			t.Fatal(err)
		}
		is(when+", with the version before beside it", upgraded)
		if _, err := provider.DownTo(t.Context(), before); err != nil {
			t.Fatalf("DownTo: %v", err)
		}
		is(when+" and back", "itself=itself new=people none=people one=people")
	}
}

// The older schema keeps only one choice per network and MAC, even for a locally administered MAC at several addresses.
func TestIntegrationDeletedGearBecomesOneChoicePerMAC(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	before := beforeMigration(t, "_ingest_gear_forgets_who.sql")
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `
		INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme');
		INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN');
		INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan');
		INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq');
		INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES
			('acme', 'gear', '00:00:5e:00:53:01', '192.0.2.1', '00:00:5e:00:53:01', 'read', now() - interval '2 days', 'before')`); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpByOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `
		INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, addresses, deleted_at, deleted_by) VALUES
			('acme', 'one', '{00:00:5e:00:53:01}', '{}', '{}', now() - interval '1 day', 'first'),
			('acme', 'two', '{00:00:5e:00:53:01}', '{}', '{}', now(), 'last'),
			('acme', 'three', '{}', '{}', '{lan 192.0.2.2 02:00:00:00:00:02}', now() - interval '1 day', 'first'),
			('acme', 'four', '{}', '{}', '{lan 192.0.2.3 02:00:00:00:00:02}', now(), 'last');
		-- One that was recognized by its answer. Somebody has added it by hand as well.
		INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network) VALUES
			('acme', 'recognized', 'Recognized', '192.0.2.7', 'hq', 'lan', true), ('acme', 'by-hand', 'By hand', '192.0.2.8', 'hq', 'lan', false), ('acme', 'living', 'Living', '192.0.2.9', 'hq', 'lan', true);
		UPDATE deleted_gear SET records = '{recognized,by-hand}' WHERE deleted_gear_id = 'three'`); err != nil {
		t.Fatal(err)
	}
	// --back keeps the newer schema. Running Down afterwards must be harmless.
	if _, err := owner.Exec(t.Context(), `SELECT leave_deleted_gear()`); err != nil {
		t.Fatal(err)
	}
	var choices int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM gear_choices WHERE wanted = 'leave' AND chosen_by = 'last'`).Scan(&choices); err != nil || choices != 2 {
		t.Fatalf("after rollback, got %d choices from the last deletions, want 2 (%v)", choices, err)
	}
	// The version before reads on whatever is in service.
	var out string
	if err := owner.QueryRow(t.Context(), `SELECT coalesce(string_agg(infrastructure_device_id, ','), '') FROM infrastructure_devices WHERE out_of_service_at IS NOT NULL`).Scan(&out); err != nil || out != "recognized" {
		t.Errorf("after rollback, %q is out of service, want the recognized one (%v)", out, err)
	}
	if _, err := provider.DownTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM gear_choices WHERE wanted = 'leave' AND chosen_by = 'last'`).Scan(&n); err != nil || n != 2 {
		t.Errorf("got %d choices from the last deletions, want 2 (%v)", n, err)
	}
}
