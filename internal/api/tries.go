package api

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Tries of passwords at a directory. A directory locks an account after some wrong ones, for everything that the
// person uses it for. So these count for the account, wherever they come from, in the database and by its clock:
// neither a second server of ours nor a new start may forget them.

const (
	mostTries = directory.MostTries
	quietFor  = directory.LeastQuiet

	// lastRestore is SQL for when the organization $1 was restored from a backup last. restore.sh leaves a row for the
	// account $3, which stands for all of them.
	lastRestore = `greatest((SELECT max(tried_at) FROM sign_on_tries WHERE org_id = $1 AND account = $3), (SELECT max(restored_at) FROM restores WHERE org_id = $1))`
)

// everyAccount stands for all accounts of an organization together. No hash is like that.
var everyAccount [sha256.Size]byte

// takeTest counts a test of a directory. It says which hosts answer, so there can't be any number of them, and all
// of our servers count together. It's part of the transaction that says who may test.
func takeTest(ctx context.Context, tx pgx.Tx, orgID string) error {
	const most, within = 10, 10 * time.Minute
	hash := sha256.Sum256([]byte("tests"))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sign_on_tests ' || $1, 0))`, orgID); err != nil {
		return fmt.Errorf("waiting for a turn: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_tries WHERE org_id = $1 AND account = $2 AND tried_at <= clock_timestamp() - $3::interval`, orgID, hash[:], within); err != nil {
		return fmt.Errorf("forgetting tests: %w", err)
	}
	var used int
	var ago *time.Duration
	if err := tx.QueryRow(ctx, `SELECT count(*), clock_timestamp() - min(tried_at) FROM sign_on_tries WHERE org_id = $1 AND account = $2`, orgID, hash[:]).Scan(&used, &ago); err != nil {
		return fmt.Errorf("counting tests: %w", err)
	}
	if used >= most {
		return refuse(connect.CodeResourceExhausted, "too many tests; wait %s", max(within-*ago, time.Second).Round(time.Second)+time.Second)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sign_on_tries (org_id, try_id, account, tried_at) VALUES ($1, $2, $3, clock_timestamp())`, orgID, db.NewID(), hash[:]); err != nil {
		return fmt.Errorf("counting a test: %w", err)
	}
	return nil
}

func justRestored(wait time.Duration) error {
	return refuse(connect.CodeResourceExhausted, "this installation was just restored from a backup, and nobody knows how many wrong passwords there were since; wait %s", wait.Round(time.Minute)+time.Minute)
}

// takeTry counts a try before the password goes out. giveBack is for one that was right, and only uncounts that one.
func (s *Server) takeTry(ctx context.Context, orgID, account string, most int, quiet time.Duration) (giveBack func(context.Context) error, err error) {
	hash, id := sha256.Sum256([]byte(account)), db.NewID()
	var wait time.Duration
	var restored bool
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Those of an account take turns, or several at once would all see the same number.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sign_on_tries ' || $1 || encode($2, 'hex'), 0))`, orgID, hash[:]); err != nil {
			return fmt.Errorf("waiting for a turn: %w", err)
		}
		// restore.sh leaves a row for all accounts together: which tries there were since the backup, nobody knows. The
		// other place says so too, for a backup from before there was that table.
		var since *time.Duration
		if err := tx.QueryRow(ctx, `
			SELECT clock_timestamp() - `+lastRestore+` WHERE $2::text IS NOT NULL`,
			orgID, account, everyAccount[:]).Scan(&since); err != nil {
			return fmt.Errorf("looking for a restore: %w", err)
		}
		if since != nil && *since < quiet {
			restored, wait = true, max(quiet-*since, time.Second)
			return nil
		}
		var used int
		var ago *time.Duration
		if err := tx.QueryRow(ctx, `SELECT count(*), clock_timestamp() - max(tried_at) FROM sign_on_tries WHERE org_id = $1 AND account = $2`, orgID, hash[:]).Scan(&used, &ago); err != nil {
			return fmt.Errorf("counting tries: %w", err)
		}
		if ago != nil && *ago >= quiet {
			if _, err := tx.Exec(ctx, `DELETE FROM sign_on_tries WHERE org_id = $1 AND account = $2`, orgID, hash[:]); err != nil {
				return fmt.Errorf("forgetting tries: %w", err)
			}
			used = 0
		}
		if used >= most {
			wait = max(quiet-*ago, time.Second)
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sign_on_tries (org_id, try_id, account, tried_at) VALUES ($1, $2, $3, clock_timestamp())`, orgID, id, hash[:]); err != nil {
			return fmt.Errorf("counting a try: %w", err)
		}
		return nil
	})
	switch {
	case err != nil:
		return nil, err
	case restored:
		return nil, justRestored(wait)
	case wait > 0:
		return nil, refuse(connect.CodeResourceExhausted, "too many wrong passwords for this account; wait %s, or the directory could lock it", wait.Round(time.Minute)+time.Minute)
	}
	return func(ctx context.Context) error {
		if _, err := s.pool.Exec(ctx, `DELETE FROM sign_on_tries WHERE org_id = $1 AND try_id = $2`, orgID, id); err != nil {
			return fmt.Errorf("uncounting a try: %w", err)
		}
		return nil
	}, nil
}
