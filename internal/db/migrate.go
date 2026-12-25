package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var embedded embed.FS

// migrateLock is the advisory lock that lets one Migrate or EnsureLogin run at a time in
// a database.
const migrateLock int64 = 0x70616e6f_00000001

// largeTable is from how many bytes on a table needs statistics right away. Up to there, no plan is bad
// enough to notice.
const largeTable = 1 << 20

// versionTable is where goose records what it has applied.
const versionTable = "goose_db_version"

var (
	// ErrSchemaBehind means the database needs a newer schema than it has. Running
	// Migrate fixes it.
	ErrSchemaBehind = errors.New("the database schema is older than this program needs; run the migrations")
	// ErrPrivileged means the application is connected as a role that could change the
	// schema.
	ErrPrivileged = errors.New("the application must not connect as a superuser or as the table owner")
)

// Migrations returns the embedded migration files.
func Migrations() fs.FS {
	sub, err := fs.Sub(embedded, "migrations")
	if err != nil {
		panic(err) // the embedded directory always exists
	}
	return sub
}

func newProvider(conn *sql.DB) (*goose.Provider, error) {
	return goose.NewProvider(goose.DialectPostgres, conn, Migrations(), goose.WithDisableGlobalRegistry(true))
}

// Migrate brings the schema up to date, connecting as the table owner. It's safe to run
// from several places at once: they take turns. Each migration commits on its own, so
// after a failure the ones before it stay applied, and running it again carries on.
//
// It creates AppRole and VulndataRole if the server doesn't have them yet, which needs an owner
// that may create roles. Otherwise the owner only needs to own the database.
//
// Nobody but the owner may call a function unless a migration grants it to them.
func Migrate(ctx context.Context, ownerURL string, log *slog.Logger) error {
	return withOwner(ctx, ownerURL, func(conn *pgx.Conn) error {
		if err := ensureGroups(ctx, conn); err != nil {
			return err
		}
		if err := privateFunctions(ctx, conn, log); err != nil {
			return err
		}
		sqlDB := stdlib.OpenDB(*conn.Config())
		defer func() { _ = sqlDB.Close() }()
		p, err := newProvider(sqlDB)
		if err != nil {
			return fmt.Errorf("db: loading migrations: %w", err)
		}
		if pending, err := p.HasPending(ctx); err != nil {
			return fmt.Errorf("db: checking pending migrations: %w", err)
		} else if pending {
			if err := firstStatistics(ctx, conn, log); err != nil {
				return err
			}
		}
		applied, err := p.Up(ctx)
		if err != nil {
			return fmt.Errorf("db: migrating: %w", err)
		}
		for _, m := range applied {
			log.InfoContext(ctx, "applied migration", "version", m.Source.Version, "took", m.Duration)
		}
		// Check reads it, with every login.
		if _, err := conn.Exec(ctx, "GRANT SELECT ON "+versionTable+" TO "+strings.Join(groups, ", ")); err != nil {
			return fmt.Errorf("db: granting on %s: %w", versionTable, err)
		}
		return firstStatistics(ctx, conn, log)
	})
}

// firstStatistics has Postgres look at large tables that it has no statistics about, such as right after
// a restore. Without them, it takes any table for a small one, and some queries for minutes instead of
// a second. It would get around to most of them by itself, but only after a while, and never to a table
// with partitions as a whole.
func firstStatistics(ctx context.Context, conn *pgx.Conn, log *slog.Logger) error {
	for _, kind := range []string{"p", "r"} { // looking at a table with partitions covers those
		rows, _ := conn.Query(ctx, `
			SELECT c.relname FROM pg_class c
			WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = $1::text::"char" AND pg_has_role(c.relowner, 'USAGE')
				AND NOT EXISTS (SELECT 1 FROM pg_stats s WHERE s.schemaname = 'public' AND s.tablename = c.relname)
				AND pg_relation_size(c.oid) + (SELECT coalesce(sum(pg_relation_size(i.inhrelid)), 0) FROM pg_inherits i WHERE i.inhparent = c.oid) > $2
			ORDER BY 1`, kind, largeTable)
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("db: looking for tables without statistics: %w", err)
		}
		for _, table := range tables {
			start := time.Now()
			if _, err := conn.Exec(ctx, "ANALYZE "+pgx.Identifier{"public", table}.Sanitize()); err != nil {
				return fmt.Errorf("db: gathering statistics about %s: %w", table, err)
			}
			log.InfoContext(ctx, "gathered the first statistics about a table", "table", table, "took", time.Since(start))
		}
	}
	return nil
}

// privateFunctions keeps functions from everybody that no migration grants them to. Postgres lets
// every role call a new one, and that's easy to forget: some of ours run with the owner's privileges.
//
// It goes before the migrations, and every time. So new functions are private from the start, those
// from before there was this rule become so with the next upgrade, and it's always about whoever owns
// the tables now, also after a restore under another name.
//
// Functions behind triggers need no grant. Postgres only asks for one when the trigger is made.
func privateFunctions(ctx context.Context, conn *pgx.Conn, log *slog.Logger) error {
	for _, stmt := range []string{
		// Without IN SCHEMA: with it, this can only add to what everybody may do anyway.
		`ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON ROUTINES FROM PUBLIC`,
		`DO $$
		DECLARE
			f regprocedure;
		BEGIN
			FOR f IN SELECT p.oid FROM pg_proc p WHERE pg_has_role(p.proowner, 'USAGE') AND ` + callableByAll + `
			LOOP
				EXECUTE format('REVOKE EXECUTE ON ROUTINE %s FROM PUBLIC', f);
			END LOOP;
		END $$`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("db: keeping functions private: %w", err)
		}
	}
	rows, err := conn.Query(ctx, `SELECT p.oid::regprocedure::text FROM pg_proc p WHERE `+callableByAll+` ORDER BY 1`)
	if err != nil {
		return fmt.Errorf("db: looking for functions that everybody may call: %w", err)
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("db: looking for functions that everybody may call: %w", err)
	}
	if len(others) > 0 {
		log.WarnContext(ctx, "there are functions in the database that aren't ours, and that every login may call", "functions", others)
	}
	return nil
}

// callableByAll is an SQL condition: that the function p is in our schema, and PUBLIC may call it. What
// belongs to an extension that somebody has installed is left alone.
const callableByAll = `p.pronamespace = 'public'::regnamespace
	AND EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
	AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')`

// withOwner connects as the table owner and holds the migration lock while fn runs.
// Closing the connection releases it, however fn ends.
func withOwner(ctx context.Context, ownerURL string, fn func(*pgx.Conn) error) error {
	if ownerURL == "" {
		return errors.New("db: no connection URL for the table owner")
	}
	conn, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		return fmt.Errorf("db: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrateLock); err != nil {
		return fmt.Errorf("db: waiting for the migration lock: %w", err)
	}
	return fn(conn)
}

// LatestVersion is the version of the newest migration this program has.
func LatestVersion() int64 {
	names, err := fs.Glob(Migrations(), "*.sql")
	if err != nil {
		panic(err) // the pattern is valid
	}
	var latest int64
	for _, name := range names {
		v, err := goose.NumericComponent(name)
		if err != nil {
			panic(fmt.Sprintf("db: migration %s: %v", name, err)) // migration-lint checks the names
		}
		latest = max(latest, v)
	}
	return latest
}

// CurrentVersion is the version of the newest migration applied to the database, or 0 if
// none has been.
func CurrentVersion(ctx context.Context, q Querier) (int64, error) {
	var v int64
	err := q.QueryRow(ctx, "SELECT coalesce(max(version_id), 0) FROM "+versionTable+" WHERE is_applied").Scan(&v)
	if pgCode(err) == "42P01" { // undefined_table
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("db: reading the schema version: %w", err)
	}
	return v, nil
}

// Check reports whether the application can work with this database: it's reachable, its
// schema is at least as new as this program needs, and the connection isn't privileged.
//
// A newer schema is fine. During an upgrade, the old version keeps running after the new
// one has migrated, so a migration must never break the release before it.
func Check(ctx context.Context, q Querier) error {
	have, err := CurrentVersion(ctx, q)
	if err != nil {
		return err
	}
	if want := LatestVersion(); have < want {
		return fmt.Errorf("db: %w (it's at %d, and needs %d)", ErrSchemaBehind, have, want)
	}
	var privileged bool
	err = q.QueryRow(ctx, `
		SELECT r.rolsuper OR pg_has_role(current_user, c.relowner, 'MEMBER')
		FROM pg_roles r, pg_class c
		WHERE r.rolname = current_user AND c.oid = $1::text::regclass`, versionTable).Scan(&privileged)
	if err != nil {
		return fmt.Errorf("db: checking the connection's role: %w", err)
	}
	if privileged {
		return fmt.Errorf("db: %w", ErrPrivileged)
	}
	return nil
}

// pgCode returns the SQLSTATE behind err, or "".
func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}
