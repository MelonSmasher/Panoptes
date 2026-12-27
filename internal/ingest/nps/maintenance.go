package nps

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Maintain runs even when no server is sending. Keep transactions small enough
// for a server to continue reporting while a backlog drains.
func Maintain(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	now = now.UTC()
	if _, err := inventory.LookAtClock(ctx, pool); err != nil {
		return err
	}
	// What's still good goes by now, and what's old enough to be deleted doesn't.
	trusted, err := inventory.Trusted(ctx, pool, now)
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, "SELECT public.rotate_signin_receipts()"); err != nil {
		return err
	}
	for _, q := range []struct {
		table, expired string
		cut            any
	}{
		{"signin_waiting", "expires<=$1", trusted},
		// People's days go by count: see package whose. Whatever this goes by, that condition stays: without it, all that people signed in
		// with more than 90 days ago is gone.
		{"signin_days", "last_at<$1 AND kind<>'person'", trusted.Add(-90 * day)},
		{"signin_gaps", "until_at<$1", trusted.Add(-90 * day)},
		{"signin_wifi", "last_at<$1", trusted.Add(-90 * day)},
		{"wifi_seen", "last_at<$1", trusted.Add(-90 * day)},
		{"signin_let_in", "last_at<$1", trusted.Add(-90 * day)},
		{"signin_newcomers", "day<$1", trusted.AddDate(0, 0, -1).Format(time.DateOnly)},
		{"signin_posts", "posted<=$1", now.Add(-time.Minute)},
		{"signin_refused_days", "day<$1", trusted.AddDate(0, 0, -refusedDays).Format(time.DateOnly)},
		// These two are only for telling once that somebody is guessing now.
		{"signin_tries", "since<=$1", now.Add(-2 * time.Hour)},
		{"signin_guesses", "told_at<=$1", now.Add(-toldAgain)},
	} {
		// Only the fixed identifiers and predicates above are interpolated.
		sql := "DELETE FROM " + q.table + " WHERE ctid IN (SELECT ctid FROM " + q.table + " WHERE " + q.expired + " LIMIT 1000 FOR UPDATE SKIP LOCKED)"
		for range 20 {
			tag, err := pool.Exec(ctx, sql, q.cut)
			if err != nil {
				return err
			}
			if tag.RowsAffected() < 1000 {
				break
			}
		}
	}
	if err := forgetRefusals(ctx, pool, now); err != nil {
		return err
	}
	rows, err := pool.Query(ctx, `SELECT DISTINCT org_id,server_id FROM signin_waiting`)
	if err != nil {
		return err
	}
	servers, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ Org, ID string }])
	if err != nil {
		return err
	}
	for _, s := range servers {
		for {
			count := 0
			err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				w := writer{Tx: tx, org: s.Org, server: s.ID, now: now}
				if err := tx.QueryRow(ctx, `SELECT CASE WHEN budget_day=$3 THEN new_people ELSE 0 END,CASE WHEN budget_day=$3 THEN day_rows ELSE 0 END,CASE WHEN budget_day=$3 THEN hint_rows ELSE 0 END FROM signin_servers WHERE org_id=$1 AND server_id=$2 FOR UPDATE`, s.Org, s.ID, now.Format(time.DateOnly)).Scan(&w.people, &w.rows, &w.hints); err != nil {
					return err
				}
				rows, err := tx.Query(ctx, `SELECT q.record FROM signin_waiting q WHERE org_id=$1 AND server_id=$2 AND expires>$3
 AND EXISTS(SELECT FROM device_macs m WHERE m.org_id=q.org_id AND m.mac=q.mac)
 ORDER BY ticks,number LIMIT 100`, s.Org, s.ID, now)
				if err != nil {
					return err
				}
				records, err := pgx.CollectRows(rows, pgx.RowTo[Record])
				if err != nil {
					return err
				}
				count = len(records)
				macs := make([]string, len(records))
				for i, r := range records {
					macs[i] = r.MAC
				}
				holders, err := w.hold(ctx, macs)
				if err != nil {
					return err
				}
				if err = w.batch(ctx, records, holders, false); err != nil {
					return err
				}
				return w.finish(ctx, 0, 0, nil, netip.Addr{})
			})
			if errors.Is(err, pgx.ErrNoRows) {
				break
			}
			if err != nil {
				return err
			}
			if count < 100 {
				break
			}
		}
	}
	return nil
}

// forgetRefusals deletes the days that are too old, and has the search index look again at the devices that these were about.
func forgetRefusals(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	trusted, err := inventory.Trusted(ctx, pool, now)
	if err != nil {
		return err
	}
	for {
		n := 0
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			rows, _ := tx.Query(ctx, `DELETE FROM signin_refusals WHERE ctid IN (SELECT ctid FROM signin_refusals WHERE day < $1 ORDER BY day LIMIT 1000 FOR UPDATE SKIP LOCKED)
				RETURNING org_id, mac::text`, trusted.AddDate(0, 0, -refusedDays).Format(time.DateOnly))
			about := map[string][]string{}
			var org, mac string
			tag, err := pgx.ForEachRow(rows, []any{&org, &mac}, func() error { about[org] = append(about[org], mac); return nil })
			if err != nil {
				return err
			}
			n = int(tag.RowsAffected())
			for _, org := range slices.Sorted(maps.Keys(about)) {
				w := writer{Tx: tx, org: org}
				holders, err := w.hold(ctx, about[org])
				if err != nil {
					return err
				}
				var devices []string
				for _, h := range holders {
					devices = append(devices, h.devices...)
				}
				slices.Sort(devices)
				if err := w.reindex(ctx, slices.Compact(devices)); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil || n < 1000 {
			return err
		}
	}
}

type SignIn struct {
	Kind    string    `json:"kind"`
	Account string    `json:"account"`
	Last    time.Time `json:"last"`
	Days    int32     `json:"days"`
	// FullName is a person's, if a directory has said it.
	FullName string `json:"full_name"`
}

// Device resolves ownership afresh, including after a merge, a split or a key
// withdrawal. Count each calendar day only once across servers and adapters.
func Device(ctx context.Context, pool *pgxpool.Pool, org, id string) ([]SignIn, error) {
	rows, err := pool.Query(ctx, `WITH eligible AS (
 SELECT DISTINCT m.mac FROM device_macs m JOIN devices d USING(org_id,device_id)
 WHERE m.org_id=$1 AND m.device_id=$2 AND NOT is_visitor($1,$2)
 AND NOT EXISTS(SELECT FROM device_macs o WHERE o.org_id=$1 AND o.mac=m.mac AND o.device_id<>$2))
 SELECT CASE WHEN (array_agg(uncertain ORDER BY ticks DESC,number DESC,server_id,account))[1] THEN 'uncertain' ELSE kind END,(array_agg(account ORDER BY ticks DESC,number DESC,server_id,account))[1],
 max(last_at),count(DISTINCT day),coalesce((SELECT p.full_name FROM directory_people p WHERE p.org_id=$1 AND p.identity_key=signin_days.identity_key AND signin_days.kind='person'),'')
 FROM signin_days JOIN eligible USING(mac)
 WHERE org_id=$1 AND last_at>=now()-interval '90 days'
 GROUP BY kind,identity_key ORDER BY max(ticks) DESC,kind,identity_key LIMIT 100`, org, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SignIn])
}
