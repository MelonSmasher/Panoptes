// Package db connects to Postgres, the source of truth, and owns its schema.
//
// The table owner runs the migrations (Migrate) and nothing else. Everything that serves
// connects with a login that belongs to AppRole, which owns nothing and holds only the
// privileges the migrations grant it. Processes that need much less, and that much would be lost
// with, have roles of their own.
package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"
)

// AppRole is the group role that holds the application's privileges. Migrations grant to
// it by name. It can't log in; EnsureLogin makes a login that belongs to it.
const AppRole = "panoptes_app"

// VulndataRole is AppRole, plus the right to write the public data about vulnerabilities. Everyone
// else only reads that. Only the process that fetches it needs a login that belongs to this:
// EnsureVulndataLogin makes one.
const VulndataRole = "panoptes_vulndata"

// EnrollmentRole is for the process that eyes and workers enroll with. Hosts talk to it before
// they've proven who they are, so this role can read and write no table. All it may do is call the
// functions that enrolling and renewing take, which check everything themselves. It isn't part of
// AppRole. EnsureEnrollmentLogin makes a login that belongs to it.
const EnrollmentRole = "panoptes_enrollment"

// NATSAuthRole is for the process that holds the NATS operator's key. It reads which nkeys have
// been revoked, and nothing else. It isn't part of AppRole. EnsureNATSAuthLogin makes a login that
// belongs to it.
const NATSAuthRole = "panoptes_nats_auth"

// groups are the roles that hold privileges. A login belongs to one of them.
var groups = []string{AppRole, VulndataRole, EnrollmentRole, NATSAuthRole}

// idleInTransaction is how long a session may sit idle inside a transaction before the
// server ends it. Nothing legitimate comes close. It frees the locks of a process that
// hung, or whose host vanished without closing its connections.
const idleInTransaction = time.Minute

// Config is how to reach the database.
type Config struct {
	// URL is a postgres:// connection string for a login that belongs to AppRole.
	URL string
	// MaxConns caps the pool. Zero leaves it to pgx: the number of CPUs, at least 4.
	MaxConns int32
	// AppName shows up in pg_stat_activity.
	AppName string
	// Tracer observes queries on each connection, for integration tests.
	Tracer pgx.QueryTracer
}

// Open makes a connection pool. It doesn't wait for the database to be reachable; use
// Check for that.
func Open(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	if cfg.URL == "" {
		return nil, errors.New("db: no connection URL")
	}
	pc, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("db: %w", err)
	}
	if cfg.MaxConns > 0 {
		pc.MaxConns = cfg.MaxConns
	}
	pc.ConnConfig.Tracer = cfg.Tracer
	params := pc.ConnConfig.RuntimeParams
	if cfg.AppName != "" {
		params["application_name"] = cfg.AppName
	}
	params["timezone"] = "UTC"
	params["idle_in_transaction_session_timeout"] = fmt.Sprint(idleInTransaction.Milliseconds())
	// Postgres compiles a query that it expects to be expensive, and expects that of more of them as the
	// tables grow. Ours are short: one took 35 ms with that, and 1 ms without. The longest one doesn't
	// gain by it either: counting 50,000 devices for the trends took 2.9 s without, and 3.6 s with it.
	params["jit"] = "off"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("db: %w", err)
	}
	return pool, nil
}

// Querier is what a query needs: a pool, a connection or a transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// NewID returns a new ULID, the form of every identifier Panoptes makes. ULIDs sort by
// creation time, and fit in a NATS subject as one token.
func NewID() string { return ulid.Make().String() }

// LockSettings serializes settings changes for one organization. Take it before any eye lock.
func LockSettings(ctx context.Context, tx pgx.Tx, orgID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('settings ' || $1, 0))`, orgID); err != nil {
		return fmt.Errorf("enroll: locking the settings: %w", err)
	}
	return nil
}
