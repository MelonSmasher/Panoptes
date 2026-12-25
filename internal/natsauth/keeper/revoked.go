package keeper

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// RevokedKeys returns the nkeys of eyes and workers that were revoked so recently that a JWT of theirs may still
// be good. Nobody issues a new one to a revoked key, so older revocations don't matter to
// the NATS server. The time allowed is twice a JWT's lifetime, in case clocks disagree.
func RevokedKeys(pool *pgxpool.Pool) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		rows, err := pool.Query(ctx, `
			SELECT nkey FROM (
				SELECT nkey, revoked_at FROM eye_keys UNION ALL
				SELECT nkey, revoked_at FROM worker_keys) k
			WHERE revoked_at > now() - $1::bigint * interval '1 second'
			ORDER BY nkey`, int64(2*natsauth.UserTTL.Seconds()))
		if err != nil {
			return nil, fmt.Errorf("keeper: reading the revoked keys: %w", err)
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, fmt.Errorf("keeper: reading the revoked keys: %w", err)
		}
		return keys, nil
	}
}

// Suspended returns the nkeys that were shut out for a while, with when that began. JWTs from before
// that stay bad, also once the time is up. As with revocations, only recent ones matter.
func Suspended(pool *pgxpool.Pool) func(context.Context) (map[string]time.Time, error) {
	return func(ctx context.Context) (map[string]time.Time, error) {
		rows, err := pool.Query(ctx, `SELECT nkey, since FROM suspended_nkeys()`)
		if err != nil {
			return nil, fmt.Errorf("keeper: reading who's suspended: %w", err)
		}
		all := map[string]time.Time{}
		var nkey string
		var since time.Time
		if _, err := pgx.ForEachRow(rows, []any{&nkey, &since}, func() error { all[nkey] = since; return nil }); err != nil {
			return nil, fmt.Errorf("keeper: reading who's suspended: %w", err)
		}
		return all, nil
	}
}

// Suspend shuts out whoever has an nkey for a while.
func Suspend(pool *pgxpool.Pool) func(ctx context.Context, nkey string, why Reason) error {
	return func(ctx context.Context, nkey string, why Reason) error {
		query, args := `SELECT suspend_from_bus($1, $2, $3)`, []any{nkey, min(why.Sent.Messages, math.MaxInt32), why.Sent.Bytes}
		if why.OtherName {
			query, args = `SELECT suspend_for_other_name($1)`, args[:1]
		}
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			return fmt.Errorf("keeper: suspending somebody: %w", err)
		}
		return nil
	}
}

// Guarding notes down that somebody looks for floods on the bus.
func Guarding(pool *pgxpool.Pool) func(context.Context) error {
	return func(ctx context.Context) error {
		if _, err := pool.Exec(ctx, `SELECT bus_is_guarded()`); err != nil {
			return fmt.Errorf("keeper: noting that somebody looks for floods: %w", err)
		}
		return nil
	}
}
