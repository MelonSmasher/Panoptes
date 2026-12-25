package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Waiting is an address where something is waiting: an answer for its MAC, or a contest for its end.
type Waiting struct {
	Key identity.AddrKey
	// Until is when a claim has waited for long enough. It's zero for a contest.
	Until time.Time
}

// Claimed returns the addresses with a claim that this transaction has read.
func (t *Tx) Claimed() []identity.AddrKey {
	return slices.SortedFunc(maps.Keys(t.claims), identity.AddrKey.Compare)
}

// Waiting returns where something waits that the engine looks at with every batch by now, or with a timer
// batch. That's without reading what it is, in case that can't be read. And it returns what's still waiting at
// some other addresses.
func (s *Store) Waiting(ctx context.Context, org identity.OrgID, now time.Time, others []identity.AddrKey) ([]Waiting, error) {
	c := columnsOf(others)
	rows, err := s.pool.Query(ctx, `SELECT address_space_id, ip, claim_hold_until FROM addresses
			WHERE org_id = $1 AND claim_since IS NOT NULL AND claim_hold_until <= $2
		UNION SELECT address_space_id, ip, claim_hold_until FROM addresses WHERE org_id = $1 AND contest_until = 'infinity'
		UNION SELECT a.address_space_id, a.ip, a.claim_hold_until FROM unnest($3::text[], $4::inet[]) AS k (space, ip)
			JOIN addresses a ON a.org_id = $1 AND a.address_space_id = k.space AND a.ip = k.ip WHERE a.claim_since IS NOT NULL
		ORDER BY 1, 2`, org, now, c.spaces, c.ips)
	return collect(rows, err, "what's waiting", func(row pgx.CollectableRow) (Waiting, error) {
		var w Waiting
		var until *time.Time
		err := row.Scan((*string)(&w.Key.Space), &w.Key.IP, &until)
		w.Until = utc(until)
		return w, err
	})
}

// Postpone lets a claim wait for longer.
func (t *Tx) Postpone(ctx context.Context, k identity.AddrKey, until time.Time) error {
	if _, err := t.Exec(ctx, `UPDATE addresses SET claim_hold_until = greatest(claim_hold_until, $4)
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND claim_since IS NOT NULL`, t.org, k.Space, k.IP, until); err != nil {
		return fmt.Errorf("inventory: letting an answer wait for longer: %w", err)
	}
	return nil
}

// Forget takes away everything that waits at an address: the claim with its answers, the contests, and the
// lookups that nobody knows whom to give to. It returns them, for people to look into, and what the address
// space is called, or nil if nothing is there. What answers there from now on is a new claim.
func (t *Tx) Forget(ctx context.Context, k identity.AddrKey) (was json.RawMessage, space string, err error) {
	err = t.QueryRow(ctx, `SELECT jsonb_build_object('address', to_jsonb(a), 'answers', (
				SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.answered_at), '[]') FROM address_answers x
				WHERE x.org_id = a.org_id AND x.address_space_id = a.address_space_id AND x.ip = a.ip
					AND x.answered_at BETWEEN a.claim_since AND a.claim_last)), s.name
			FROM addresses a JOIN address_spaces s USING (org_id, address_space_id)
			WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = $3 AND (a.claim_since IS NOT NULL OR a.contest_until IS NOT NULL)
			FOR UPDATE OF a`, t.org, k.Space, k.IP).Scan(&was, &space)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, "", nil
	case err != nil:
		return nil, "", fmt.Errorf("inventory: reading what waits at an address: %w", err)
	}
	for _, sql := range []string{
		`DELETE FROM address_answers x USING addresses a WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = $3
			AND x.org_id = $1 AND x.address_space_id = $2 AND x.ip = $3 AND x.answered_at BETWEEN a.claim_since AND a.claim_last`,
		`UPDATE addresses SET claim_since = NULL, claim_last = NULL, claim_hold_until = NULL, claim_baseline = false,
				contests = '[]', contest_until = NULL, waiting_lookups = '[]', apart_lookups = '[]'
			WHERE org_id = $1 AND address_space_id = $2 AND ip = $3`,
	} {
		if _, err := t.Exec(ctx, sql, t.org, k.Space, k.IP); err != nil {
			return nil, "", fmt.Errorf("inventory: forgetting what waits at an address: %w", err)
		}
	}
	return was, space, nil
}
