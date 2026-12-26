// Package dbtest gives each test its own migrated Postgres database.
//
// The migrations run once per UTC day, into a template named for the day and a hash of them. Every
// test clones that, which takes milliseconds, and drops its clone when it ends. Worktrees
// with different migrations get different templates, so they can share one server.
//
// The server is the one PANOPTES_TEST_PG points at, as a superuser. Tests that use this
// package belong behind the integration build tag, and are named TestIntegration*:
//
//	func TestIntegrationSites(t *testing.T) {
//		t.Parallel()
//		d := dbtest.New(t)
//		_, err := d.App.Exec(t.Context(), "INSERT INTO ...")
//	}
package dbtest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	envURL = "PANOPTES_TEST_PG"

	// ownerRole owns the test databases. It isn't a superuser, so a migration that only
	// works as one fails here first.
	ownerRole = "panoptes_owner"

	// setupLock is the advisory lock for everything the test processes share on the
	// server: the roles, the templates and the sweep. Advisory locks belong to one
	// database, and everyone takes this one in the database PANOPTES_TEST_PG names.
	setupLock int64 = 0x70616e6f_00000101

	// layout goes into the template's name with the migrations. Change it when this
	// package starts building templates differently.
	layout = "3"

	templatePrefix = "tmpl_"
	testPrefix     = "pt_"

	// Leftovers of killed test processes are swept once they're this old. A package's
	// tests time out after minutes, and a template that's in use is touched every
	// touchEvery.
	testMaxAge     = 2 * time.Hour
	templateMaxAge = 24 * time.Hour
	touchEvery     = time.Hour

	// maxConns caps each pool, because every test shares the server's connections.
	maxConns = 4
)

// DB is one test's own database.
type DB struct {
	// Name is the database's name.
	Name string
	// App is a pool connected with the application's privileges. Empty leaves it nil.
	App *pgxpool.Pool
	// Seen is App for what a test itself does and looks at: it doesn't see the neighbor, if there is one. See
	// NewBeside.
	Seen *pgxpool.Pool
	// AppURL and OwnerURL connect with the application's privileges, and as the table
	// owner. SuperURL connects as the server's superuser.
	AppURL, OwnerURL, SuperURL string
	// VulndataURL connects with the privileges of the role vulndata.
	VulndataURL string
	// EnrollmentURL and NATSAuthURL connect with the few privileges of the process that eyes
	// enroll with, and of the one that holds the NATS operator's key.
	EnrollmentURL, NATSAuthURL string

	owner func() (*pgxpool.Pool, error)
}

// New returns a database with every migration applied. NewBeside is the same with a second organization in it.
func New(t testing.TB) *DB {
	t.Helper()
	d := create(t, migrated)
	d.App = open(t, d.AppURL)
	d.Seen = d.App
	return d
}

// Vulndata returns a pool connected with the privileges of the role vulndata, which may also write
// the public data about vulnerabilities.
func (d *DB) Vulndata(t testing.TB) *pgxpool.Pool {
	t.Helper()
	return open(t, d.VulndataURL)
}

// Enrollment returns a pool connected with the privileges of the process that eyes enroll with.
func (d *DB) Enrollment(t testing.TB) *pgxpool.Pool {
	t.Helper()
	return open(t, d.EnrollmentURL)
}

// NATSAuth returns a pool connected with the privileges of the process that holds the NATS
// operator's key.
func (d *DB) NATSAuth(t testing.TB) *pgxpool.Pool {
	t.Helper()
	return open(t, d.NATSAuthURL)
}

func open(t testing.TB, url string) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(context.Background(), db.Config{URL: url, MaxConns: maxConns, AppName: t.Name(), Tracer: lockChecks(t)})
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Empty returns a database with nothing in it, for tests of the migrations themselves.
func Empty(t testing.TB) *DB {
	t.Helper()
	return create(t, empty)
}

// Owner returns a pool connected as the table owner, for what the application may not do.
func (d *DB) Owner(t testing.TB) *pgxpool.Pool {
	t.Helper()
	pool, err := d.owner()
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	return pool
}

// The templates that there are.
type template int

const (
	empty template = iota
	migrated
	beside // with a neighbor
)

// copied is how a test gets its copy of a template: file by file. By itself, Postgres writes all of it to its log, page by page, 21 MB each
// time. With 24 tests side by side, a copy took 200 ms that way, and takes 26 ms like this, though each one makes a checkpoint.
const copied = " STRATEGY FILE_COPY"

func create(t testing.TB, from template) *DB {
	t.Helper()
	s, err := shared()
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	name := fmt.Sprintf("%s%d_%s", testPrefix, time.Now().Unix(), randomHex())
	d := &DB{
		Name:     name,
		AppURL:   s.url(name, db.AppRole),
		OwnerURL: s.url(name, ownerRole),
		SuperURL: s.url(name, ""),

		VulndataURL:   s.url(name, db.VulndataRole),
		EnrollmentURL: s.url(name, db.EnrollmentRole),
		NATSAuthURL:   s.url(name, db.NATSAuthRole),
	}

	stmt := "CREATE DATABASE " + name + " OWNER " + ownerRole
	switch from {
	case empty:
	case migrated:
		stmt += " TEMPLATE " + s.template + copied
	case beside:
		if err := s.makeBeside(); err != nil {
			t.Fatalf("dbtest: %v", err)
		}
		stmt += " TEMPLATE " + s.withNeighbor() + copied
	}
	if _, err := s.admin.Exec(t.Context(), stmt); err != nil {
		t.Fatalf("dbtest: creating a database: %v", err)
	}
	// Cleanups run last in, first out, so the pools close before this.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := drop(ctx, s.admin, name); err != nil {
			t.Errorf("dbtest: %v", err)
		}
	})
	d.owner = sync.OnceValues(func() (*pgxpool.Pool, error) {
		pool, err := db.Open(context.Background(), db.Config{URL: d.OwnerURL, MaxConns: maxConns, AppName: t.Name()})
		if err == nil {
			t.Cleanup(pool.Close)
		}
		return pool, err
	})
	return d
}

// A test process shares one admin pool. Each day's templates have their own setup.
type server struct {
	base       *url.URL
	admin      *pgxpool.Pool
	template   string
	makeBeside func() error
}

var connection = sync.OnceValues(func() (*server, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return connect(ctx)
})

type templates struct {
	mu      sync.Mutex
	current *server
}

var daily templates

func shared() (*server, error) {
	base, err := connection()
	if err != nil {
		return nil, err
	}
	return daily.forDay(base, time.Now, (*server).prepare)
}

// Migrations create partitions relative to the UTC date. Check on every clone because a test
// process can cross midnight. Keep yesterday's server intact for tests already using it.
func (t *templates) forDay(base *server, now func() time.Time, prepare func(*server, context.Context) error) (*server, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for {
		name := base.template + "_" + now().UTC().Format("20060102")
		if t.current != nil && t.current.template == name {
			return t.current, nil
		}
		s := *base
		s.template = name
		s.makeBeside = sync.OnceValue(s.prepareBeside)
		if err := prepare(&s, ctx); err != nil {
			return nil, err
		}
		// Waiting for the setup lock or running migrations can itself cross midnight.
		t.current = &s
	}
}

func connect(ctx context.Context) (*server, error) {
	raw := os.Getenv(envURL)
	if raw == "" {
		return nil, errors.New(envURL + " is not set; integration tests need a Postgres superuser's URL")
	}
	base, err := url.Parse(raw)
	if err != nil || base.Scheme == "" {
		return nil, errors.New(envURL + " must be a postgres:// URL") // err would quote the password
	}
	hash, err := templateHash(db.Migrations())
	if err != nil {
		return nil, err
	}
	admin, err := db.Open(ctx, db.Config{URL: raw, MaxConns: maxConns, AppName: "dbtest"})
	if err != nil {
		return nil, err
	}
	return &server{base: base, admin: admin, template: templatePrefix + hash}, nil
}

// url returns the URL of a database, for a session that acts as role. The session still
// logs in as the superuser, but Postgres checks every privilege against role. Without a
// role, it stays the superuser.
func (s *server) url(name, role string) string {
	u := *s.base
	u.Path = "/" + name
	q := u.Query()
	if role != "" {
		q.Set("role", role)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// prepare makes the roles and the template if they're missing, and sweeps leftovers. One
// process does this at a time.
func (s *server) prepare(ctx context.Context) error {
	return s.exclusive(ctx, func(conn lockedConn) error {
		for _, role := range []string{ownerRole, db.AppRole, db.VulndataRole, db.EnrollmentRole, db.NATSAuthRole} {
			if err := ensureRole(ctx, conn, role); err != nil {
				return err
			}
		}
		// The owner of the test databases couldn't do that.
		if _, err := conn.Exec(ctx, "GRANT "+db.AppRole+" TO "+db.VulndataRole); err != nil {
			return fmt.Errorf("granting %s: %w", db.AppRole, err)
		}
		if err := s.ensureMigrated(ctx, conn); err != nil {
			return err
		}
		return sweep(ctx, conn, time.Now())
	})
}

// lockedConn is a connection that holds the setup lock. Only exclusive makes one, and
// whatever changes what the test processes share takes one. A sweep drops every half-built
// template it finds, so building one without the lock would lose it to the next test
// process that starts.
type lockedConn struct{ *pgxpool.Conn }

// exclusive runs fn while no other process, and nothing else in this one, holds the setup
// lock.
func (s *server) exclusive(ctx context.Context, fn func(lockedConn) error) error {
	conn, err := s.admin.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("connecting to %s: %w", envURL, err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", setupLock); err != nil {
		return fmt.Errorf("waiting for the setup lock: %w", err)
	}
	defer func() {
		ctx := context.WithoutCancel(ctx)
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", setupLock); err != nil {
			_ = conn.Conn().Close(ctx) // the lock goes with the session
		}
	}()
	return fn(lockedConn{conn})
}

func ensureRole(ctx context.Context, conn lockedConn, role string) error {
	_, err := conn.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN")
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42710" { // duplicate_object
		return nil
	}
	return err
}

// ensureMigrated makes the template with every migration applied.
func (s *server) ensureMigrated(ctx context.Context, conn lockedConn) error {
	return s.ensureTemplate(ctx, conn, s.template, "", func(name string) error {
		if err := db.Migrate(ctx, s.url(name, ownerRole), slog.New(slog.DiscardHandler)); err != nil {
			return err
		}
		return trustClock(ctx, s.url(name, ownerRole))
	})
}

// trustClock says that there's no doubt about the clock. Otherwise nothing old would be deleted in any test. A template can be used for a day.
func trustClock(ctx context.Context, url string) error {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return fmt.Errorf("trusting the clock: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date + 1, last = (now() AT TIME ZONE 'UTC')::date, person = false`); err != nil {
		return fmt.Errorf("trusting the clock: %w", err)
	}
	return nil
}

// ensureTemplate builds a template under another name and renames it when it's whole,
// so a template that exists is always complete, whatever killed the process building one. It starts from another
// template, or from nothing, and fill does the rest.
func (s *server) ensureTemplate(ctx context.Context, conn lockedConn, name, from string, fill func(name string) error) error {
	var comment *string
	err := conn.QueryRow(ctx, `
		SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = $1`, name).Scan(&comment)
	if err == nil {
		if comment != nil && time.Since(parseUnix(*comment)) < touchEvery {
			return nil
		}
		return touch(ctx, conn, name)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("looking for the template: %w", err)
	}

	building := name + "_building"
	if err := drop(ctx, conn, building); err != nil {
		return err
	}
	stmt := "CREATE DATABASE " + building + " OWNER " + ownerRole
	if from != "" {
		stmt += " TEMPLATE " + from
	}
	if _, err := conn.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("creating the template: %w", err)
	}
	if err := fill(building); err != nil {
		return err
	}
	// A database with connections can't be cloned, so nobody may connect to the template.
	if _, err := conn.Exec(ctx, "ALTER DATABASE "+building+" ALLOW_CONNECTIONS false"); err != nil {
		return fmt.Errorf("closing the template: %w", err)
	}
	if err := touch(ctx, conn, building); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, "ALTER DATABASE "+building+" RENAME TO "+name); err != nil {
		return fmt.Errorf("naming the template: %w", err)
	}
	return nil
}

// touch records in a template's comment that it's in use.
func touch(ctx context.Context, conn lockedConn, name string) error {
	if _, err := conn.Exec(ctx, fmt.Sprintf("COMMENT ON DATABASE %s IS '%d'", name, time.Now().Unix())); err != nil {
		return fmt.Errorf("marking the template as used: %w", err)
	}
	return nil
}

// sweep drops what killed test processes left behind, and templates nobody uses any more.
// What it can't drop it leaves for the next process: that's no reason to fail this one.
func sweep(ctx context.Context, conn lockedConn, now time.Time) error {
	rows, err := conn.Query(ctx, `
		SELECT datname, coalesce(shobj_description(oid, 'pg_database'), '') FROM pg_database
		WHERE starts_with(datname, $1) OR starts_with(datname, $2)`, testPrefix, templatePrefix)
	if err != nil {
		return fmt.Errorf("listing databases: %w", err)
	}
	type found struct{ Name, Comment string }
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[found])
	if err != nil {
		return fmt.Errorf("listing databases: %w", err)
	}
	for _, f := range all {
		if stale(f.Name, f.Comment, now) {
			_ = drop(ctx, conn, f.Name)
		}
	}
	return nil
}

// stale reports whether a database on the test server is a leftover. A test's database
// has the time it was made in its name, and a template the time it was last used in its
// comment. A half-built template has no comment, and counts as a leftover: its builder held
// the setup lock, which the sweep holds now, so that builder is gone.
func stale(name, comment string, now time.Time) bool {
	if rest, ok := strings.CutPrefix(name, testPrefix); ok {
		made, _, _ := strings.Cut(rest, "_")
		return now.Sub(parseUnix(made)) > testMaxAge
	}
	if strings.HasPrefix(name, templatePrefix) {
		return now.Sub(parseUnix(comment)) > templateMaxAge
	}
	return false
}

// parseUnix parses seconds since the epoch. Anything else is the epoch itself.
func parseUnix(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		n = 0
	}
	return time.Unix(n, 0)
}

func drop(ctx context.Context, conn db.Querier, name string) error {
	if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
		return fmt.Errorf("dropping database %s: %w", name, err)
	}
	return nil
}

// templateHash is a hash of the migrations' names and contents.
func templateHash(migrations fs.FS) (string, error) {
	names, err := fs.Glob(migrations, "*.sql")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("layout " + layout + "\n"))
	for _, name := range names { // Glob returns them sorted
		b, err := fs.ReadFile(migrations, name)
		if err != nil {
			return "", err
		}
		h.Write([]byte(name + " " + strconv.Itoa(len(b)) + "\n"))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

func randomHex() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // it never fails
	return hex.EncodeToString(b)
}
