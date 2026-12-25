package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Own takes a connection out of the pool for good, for whoever needs one for longer than a query or a
// transaction. The pool can open another one in its place. Close it in the end.
//
// Nothing may keep one of the pool's for long. Whoever does that waits for a second one to work with, and once
// all of them are kept, everybody waits forever. That's what happened on machines with four processors, where
// a pool has four connections. So nobody but this package calls Acquire, and a test looks for others.
func Own(ctx context.Context, pool *pgxpool.Pool) (*pgx.Conn, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("db: a connection to keep: %w", err)
	}
	return conn.Hijack(), nil
}

// Lock is an advisory lock, for what only one process may do at a time. It lasts until Release, or until its
// connection breaks.
type Lock struct{ conn *pgx.Conn }

// TryLock takes an advisory lock that outlasts a transaction. It returns nil if somebody else has it. The key is
// SQL with the arguments of pg_try_advisory_lock, such as "$1".
func TryLock(ctx context.Context, pool *pgxpool.Pool, key string, args ...any) (*Lock, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("db: a connection for a lock: %w", err)
	}
	var mine bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock("+key+")", args...).Scan(&mine); err != nil {
		(&Lock{conn.Hijack()}).Release(ctx) // it may have the lock all the same
		return nil, fmt.Errorf("db: taking a lock: %w", err)
	}
	if !mine {
		conn.Release()
		return nil, nil //nolint:nilnil // see above
	}
	return &Lock{conn.Hijack()}, nil
}

// Held returns an error if the lock is gone, or if the database can't be asked. Then another process may have it.
func (l *Lock) Held(ctx context.Context) error {
	if err := l.conn.Ping(ctx); err != nil {
		return fmt.Errorf("db: the lock is gone: %w", err)
	}
	return nil
}

// Release gives the lock back, whatever state its connection is in, and also after ctx has ended.
func (l *Lock) Release(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// Postgres only notices a moment later that a connection was closed. So whoever is next may take the lock right now.
	_, _ = l.conn.Exec(ctx, "SELECT pg_advisory_unlock_all()")
	_ = l.conn.Close(ctx)
}

// Alone runs fn unless another process is at it, going by the advisory lock with this number.
func Alone(ctx context.Context, pool *pgxpool.Pool, lock int64, fn func(context.Context) error) error {
	l, err := TryLock(ctx, pool, "$1", lock)
	if l == nil || err != nil {
		return err
	}
	defer l.Release(ctx)
	return fn(ctx)
}
