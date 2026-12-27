package whose

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// batch is how many devices are read and worked out at a time.
	batch = 500
	// written is how many of them are written at a time. Whoever stores something else about one of them waits meanwhile.
	written = 100
	// late is how old a sign-in can be when it's stored: package nps takes those of the last 7 days, and one can wait another for its
	// device. So each run looks at the days since that long before the last one.
	late = 9 * 24 * time.Hour
	// pruned is how often the days that are too many go.
	pruned = 20 * time.Hour
	// atOnce is on how many MAC addresses that happens at a time.
	atOnce = 1000
)

// Count is what a run came to.
type Count struct {
	// Devices were worked out, and for Changed of them people see something else now. Only those are put into the index again.
	Devices, Changed int
}

// Run works out the answers for all devices of an organization, and writes those that have changed. It can run as often as anybody
// likes. Only one runs at a time for an organization, and the next one waits.
//
// It reads all that's stored each time, instead of keeping a list of what's new. So whatever has changed (a merge, a split, a policy,
// the time) needs no thought.
func Run(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time) (c Count, err error) {
	return run(ctx, pool, org, now, inventory.Trusted)
}

// clock is inventory.Trusted, unless a simulation says that its own time can be trusted.
type clock func(context.Context, db.Querier, time.Time) (time.Time, error)

func run(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time, trusted clock) (c Count, err error) {
	now = now.UTC()
	lock, err := alone(ctx, pool, org)
	if err != nil {
		return c, err
	}
	defer lock.Release(ctx)
	if err := see(ctx, pool, org, now, trusted); err != nil {
		return c, err
	}
	rows, _ := pool.Query(ctx, `
		SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac IN (SELECT mac FROM signin_seen WHERE org_id = $1 AND kind <> 'hint')
		UNION SELECT device_id FROM device_whose WHERE org_id = $1 ORDER BY 1`, org)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return c, fmt.Errorf("whose: listing the devices that somebody signed in on: %w", err)
	}
	store := inventory.New(pool, inventory.Config{})
	for some := range slices.Chunk(ids, batch) {
		n, err := work(ctx, pool, store, org, some, now)
		if err != nil {
			return c, err
		}
		c.Devices, c.Changed = c.Devices+len(some), c.Changed+n
	}
	if _, err := pool.Exec(ctx, `UPDATE whose_runs SET finished_at = $2 WHERE org_id = $1 AND finished_at IS NULL`, org, now); err != nil {
		return c, fmt.Errorf("whose: writing that the first run is through: %w", err)
	}
	return c, nil
}

// One works out the answer for some devices at once, after somebody has said something about them.
func One(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time, devices ...string) error {
	store := inventory.New(pool, inventory.Config{})
	slices.Sort(devices)
	for some := range slices.Chunk(slices.Compact(devices), batch) {
		// Somebody may have signed in on them since the last run. A computer among them decides whose they are.
		rows, _ := pool.Query(ctx, `SELECT DISTINCT mac::text FROM device_macs WHERE org_id = $1 AND device_id = ANY ($2)`, org, some)
		macs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("whose: reading the MAC addresses of some devices: %w", err)
		}
		if err := givingWay(ctx, pool, func(tx pgx.Tx) error { return noteOn(ctx, tx, org, macs, now.UTC()) }); err != nil {
			return err
		}
		if _, err := work(ctx, pool, store, org, some, now.UTC()); err != nil {
			return err
		}
	}
	return nil
}

// Other stands for all policies that package nps has no room for: a device can only have so many in a day. Some of them may be for
// personal devices and others not, so nobody can mark it.
const Other = "(other)"

// Preview returns the devices that become personal, or stop being that, if an administrator says that a policy is only for personal
// devices, or that it isn't. It goes by what the last run found. What somebody has said of a device by hand stays.
func Preview(ctx context.Context, q db.Querier, org identity.OrgID, policy Policy, personal bool) ([]string, error) {
	rows, _ := q.Query(ctx, `
		SELECT w.device_id FROM device_whose w WHERE w.org_id = $1 AND NOT w.barred AND w.policies @> jsonb_build_array(jsonb_build_object('server', $2::text, 'name', $3::text))
			AND w.ownership = CASE WHEN $4 THEN 'unknown' ELSE 'personal' END
			AND NOT EXISTS (SELECT 1 FROM device_whose_choices_now c WHERE c.org_id = $1 AND c.device_id = w.device_id AND c.fact = 'ownership')
			AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset(w.policies) AS x (server text, name text) WHERE (x.server, x.name) <> ($2, $3)
				AND (x.name = '`+Other+`' OR NOT EXISTS (SELECT 1 FROM signin_policies p WHERE p.org_id = $1 AND p.server_id = x.server AND p.policy = x.name AND p.personal)))
		ORDER BY 1`, org, policy.Server, policy.Name, personal)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("whose: looking for what a policy would change: %w", err)
	}
	return list, nil
}

// alone waits until nobody else works out an organization's answers.
func alone(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID) (*db.Lock, error) {
	for {
		lock, err := db.TryLock(ctx, pool, "hashtextextended('whose ' || $1::text, 0)", string(org))
		if lock != nil || err != nil {
			return lock, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// see writes down who and what has signed in where since the last run, and once a day it throws away the days that are too many.
//
// Both are about facts: whatever is still there can be gone through again, and comes to the same.
func see(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time, trusted clock) error {
	last := time.Unix(0, 0) // when the days were last thrown away
	err := givingWay(ctx, pool, func(tx pgx.Tx) error {
		var seen time.Time
		if err := tx.QueryRow(ctx, `SELECT seen_at, pruned_at FROM whose_runs WHERE org_id = $1`, org).Scan(&seen, &last); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("whose: reading when the last run was: %w", err)
		}
		if seen.After(now) { // the clock was wrong then
			seen = time.Time{}
		}
		since := time.Time{}
		if !seen.IsZero() {
			since = seen.Add(-late)
		}
		if err := noteAll(ctx, tx, org, since, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO whose_runs AS r (org_id, seen_at, pruned_at, gap_until) VALUES ($1, $2, $3, (SELECT max(until_at) FROM signin_gaps WHERE org_id = $1 AND until_at <= $4))
			ON CONFLICT (org_id) DO UPDATE SET seen_at = EXCLUDED.seen_at, gap_until = greatest(CASE WHEN r.gap_until <= $4 THEN r.gap_until END, EXCLUDED.gap_until)`, org, now, last, now.Add(ahead)); err != nil {
			return fmt.Errorf("whose: writing when this run was: %w", err)
		}
		return nil
	})
	if err != nil || now.Sub(last) < pruned && !last.After(now) {
		return err
	}
	// If the clock jumps ahead, everybody seems to be too far behind whoever signs in next.
	until, err := trusted(ctx, pool, now)
	if err != nil {
		return err
	}
	// By itself, since what's above holds on to the servers' rows until it's written, and the import has to wait for those. And in
	// portions, so that nobody has to wait for long who signs in on one of them meanwhile.
	for after := ""; ; {
		rows, _ := pool.Query(ctx, `SELECT mac::text FROM (SELECT DISTINCT mac FROM signin_seen WHERE org_id = $1 AND kind = 'person' AND ($2 = '' OR mac > nullif($2, '')::macaddr) ORDER BY mac LIMIT $3) x ORDER BY mac`, org, after, atOnce)
		macs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("whose: listing the MAC addresses that somebody signed in on: %w", err)
		}
		if len(macs) > 0 {
			if err := prune(ctx, pool, org, until, macs); err != nil {
				return err
			}
			after = macs[len(macs)-1]
		}
		if len(macs) < atOnce {
			break
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE whose_runs SET pruned_at = $2 WHERE org_id = $1`, org, now); err != nil {
		return fmt.Errorf("whose: writing when the days were thrown away: %w", err)
	}
	return nil
}

// errGaveWay is for a run that has written nothing down. The next one goes on from where the last one that did was.
var errGaveWay = errors.New("others were at work on the same devices all the time, so this waits for the next run")

// givingWay runs a transaction that puts many devices into the queue of package devices, in one order. Whoever deletes or merges a device can hold
// one of them already and want another one that this holds. This can begin anew at any time, and they can't, so it only waits for a short while:
// well below the second after which Postgres looks for a deadlock, and ends one of the two.
func givingWay(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	const tries = 8
	for n := 1; ; n++ {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '300ms'`); err != nil {
				return fmt.Errorf("whose: %w", err)
			}
			return fn(tx)
		})
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "55P03" && pe.Code != "40P01" { // it hasn't waited too long, and there was no deadlock
			return err
		}
		if n == tries {
			return fmt.Errorf("whose: %w: %w", errGaveWay, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(n) * 50 * time.Millisecond):
		}
	}
}

// noteAll writes down who and what has signed in where, on all MAC addresses of an organization, by the days since some time.
func noteAll(ctx context.Context, q db.Querier, org identity.OrgID, since, now time.Time) error {
	return note(ctx, q, "last_at >= $3", org, now.Add(ahead), since)
}

// noteOn does so for some MAC addresses, by all their days. A device can have none, and then there's nothing to do.
func noteOn(ctx context.Context, q db.Querier, org identity.OrgID, macs []string, now time.Time) error {
	if len(macs) == 0 {
		return nil
	}
	return note(ctx, q, "mac = ANY ($3::text[]::macaddr[])", org, now.Add(ahead), macs)
}

// note is for these two: which days it goes by is always said.
func note(ctx context.Context, q db.Querier, which string, args ...any) error {
	// Two servers and the import can write at the same time, so the rows are taken in one order. What a directory says about a computer counts for
	// the device on which it has signed in (package devices, bySignIn), so that's looked at again at a computer's first sign-in of each day, and
	// at the first proven one. So are all others with the same account, or with that of another computer there: each of them counts for the rest.
	if _, err := q.Exec(ctx, `
		WITH noted AS (INSERT INTO signin_seen AS s (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies, proven_at)
				SELECT org_id, server_id, mac, kind, identity_key, (array_agg(account ORDER BY last_at DESC, account))[1], min(first_at), max(last_at), true,
					coalesce(jsonb_object_agg(policy, day) FILTER (WHERE kind = 'person'), '{}'), max(proven_at)
				FROM (SELECT org_id, server_id, mac, kind, CASE WHEN kind = 'hint' THEN '' ELSE identity_key END AS identity_key, policy, max(day) AS day, (array_agg(account ORDER BY last_at DESC, account))[1] AS account,
						min(first_at) AS first_at, max(last_at) AS last_at, max(proven_at) AS proven_at
					FROM signin_days WHERE org_id = $1 AND last_at <= $2 AND `+which+` GROUP BY 1, 2, 3, 4, 5, 6) d
				GROUP BY org_id, server_id, mac, kind, identity_key ORDER BY server_id, mac, kind, identity_key
			ON CONFLICT (org_id, server_id, mac, kind, identity_key) DO UPDATE SET account = CASE WHEN EXCLUDED.last_at >= s.last_at THEN EXCLUDED.account ELSE s.account END,
				first_at = least(s.first_at, EXCLUDED.first_at), last_at = greatest(s.last_at, EXCLUDED.last_at),
				proven_at = greatest(s.proven_at, EXCLUDED.proven_at),
				policies = (SELECT coalesce(jsonb_object_agg(k, greatest(s.policies ->> k, EXCLUDED.policies ->> k)), '{}') FROM jsonb_object_keys(s.policies || EXCLUDED.policies) k)
			WHERE EXCLUDED.first_at < s.first_at OR EXCLUDED.last_at > s.last_at OR EXCLUDED.last_at = s.last_at AND EXCLUDED.account <> s.account OR NOT s.policies @> EXCLUDED.policies OR EXCLUDED.proven_at > coalesce(s.proven_at, '-infinity')
			RETURNING new.kind, new.mac, new.identity_key, (old.last_at AT TIME ZONE 'UTC')::date AS was, (new.last_at AT TIME ZONE 'UTC')::date AS now,
				(old.proven_at AT TIME ZONE 'UTC')::date AS proven, (new.proven_at AT TIME ZONE 'UTC')::date AS proven_now)
		SELECT classify_again($1, ARRAY(SELECT same_computers($1, x.macs, x.accounts))) FROM (SELECT array_agg(mac) AS macs, array_agg(identity_key) AS accounts FROM noted
			WHERE kind = 'computer' AND (was, proven) IS DISTINCT FROM (now, proven_now)) x WHERE x.macs IS NOT NULL`, args...); err != nil {
		return fmt.Errorf("whose: writing down who has signed in: %w", err)
	}
	return nil
}

// prune throws away the days of each account that are beyond the last ones that count, and those of accounts that are too far behind.
// Who's left out counts nowhere, so nobody is too far behind them. Dates beyond until + ahead are left out too, so a sign-in from when
// the clock was years ahead never makes everybody else look 400 days behind. until is the trusted time. It only looks at those of whom that can be: nobody has more days than there are between their first and their last one.
func prune(ctx context.Context, q db.Querier, org identity.OrgID, until time.Time, macs []string) error {
	if _, err := q.Exec(ctx, `
		WITH newest AS (SELECT s.mac, max(s.last_at) AS at FROM signin_seen s WHERE s.org_id = $1 AND s.kind = 'person' AND s.mac = ANY ($5::text[]::macaddr[])
			AND s.last_at <= $4
			AND NOT EXISTS (SELECT 1 FROM signin_accounts a WHERE a.org_id = $1 AND a.identity_key = s.identity_key AND NOT a.person) GROUP BY s.mac),
		checked AS MATERIALIZED (SELECT s.server_id, s.mac, s.identity_key, coalesce(n.at - s.last_at > $2::interval, false) AS behind FROM signin_seen s LEFT JOIN newest n USING (mac)
			WHERE s.org_id = $1 AND s.kind = 'person' AND s.mac = ANY ($5::text[]::macaddr[]) AND (n.at - s.last_at > $2::interval OR s.last_at - s.first_at > ($3 - 1) * interval '1 day')),
		many AS MATERIALIZED (SELECT c.server_id, c.mac, c.identity_key, d.policy, d.day FROM checked c CROSS JOIN LATERAL (
				SELECT policy, day, last_at <= $4 AS been, dense_rank() OVER (PARTITION BY last_at <= $4 ORDER BY day DESC) AS n FROM signin_days
				WHERE org_id = $1 AND server_id = c.server_id AND mac = c.mac AND kind = 'person' AND identity_key = c.identity_key) d
			WHERE d.been AND (c.behind OR d.n > $3)),
		gone AS (DELETE FROM signin_days d USING many m WHERE d.org_id = $1 AND d.server_id = m.server_id AND d.mac = m.mac AND d.kind = 'person' AND d.identity_key = m.identity_key AND d.policy = m.policy AND d.day = m.day
			RETURNING d.server_id, d.mac, d.identity_key),
		-- In the order in which note takes them, or the two could wait for each other. An UPDATE by itself has none.
		held AS MATERIALIZED (SELECT s.server_id, s.mac, s.identity_key FROM signin_seen s
			WHERE s.org_id = $1 AND s.kind = 'person' AND s.whole AND (s.server_id, s.mac, s.identity_key) IN (SELECT server_id, mac, identity_key FROM gone) ORDER BY s.server_id, s.mac, s.identity_key FOR UPDATE)
		UPDATE signin_seen s SET whole = false FROM held g
		WHERE s.org_id = $1 AND s.server_id = g.server_id AND s.mac = g.mac AND s.kind = 'person' AND s.identity_key = g.identity_key AND s.whole`, org, Behind, Kept, until.Add(ahead), macs); err != nil {
		return fmt.Errorf("whose: throwing away the days that are too many: %w", err)
	}
	return nil
}

func loadSettings(ctx context.Context, q db.Querier, org identity.OrgID) (set Settings, err error) {
	set = Settings{Personal: map[Policy]bool{}, LeftOut: map[string]bool{}}
	var only bool
	switch err := q.QueryRow(ctx, `SELECT only_company_computers FROM whose_settings WHERE org_id = $1`, org).Scan(&only); {
	case err == nil:
		set.OnlyCompanyComputers = &only
	case !errors.Is(err, pgx.ErrNoRows):
		return set, fmt.Errorf("whose: reading whose computers are: %w", err)
	}
	rows, _ := q.Query(ctx, `
		SELECT true, server_id, policy FROM signin_policies WHERE org_id = $1 AND personal AND policy <> '`+Other+`'
		UNION ALL SELECT false, identity_key, '' FROM signin_accounts WHERE org_id = $1 AND NOT person`, org)
	var policy bool
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&policy, &id, &name}, func() error {
		if policy {
			set.Personal[Policy{id, name}] = true
		} else {
			set.LeftOut[id] = true
		}
		return nil
	}); err != nil {
		return set, fmt.Errorf("whose: reading what administrators have said: %w", err)
	}
	return set, nil
}

// one is a device, and what's known of it.
type one struct {
	Facts
	id    string
	macs  int
	names map[string]Account // by key, as each was called last
	// hasByHand says that somebody has said who has it. Whose it is by hand is in Said.
	hasByHand bool
	stored    *row
}

// row is an answer as it's stored.
type row struct {
	Ownership, Use, Person, Account string
	Since                           *time.Time
	AtLeast                         bool
	Points, Days                    int
	LastAt                          *time.Time
	Computer                        string
	ProvedAt                        *time.Time
	Computers                       int
	Anew                            bool
	Policies                        []Policy
	Barred, Unsure                  bool
}

func (r *row) same(o *row) bool {
	at := func(a, b *time.Time) bool { return a == nil && b == nil || a != nil && b != nil && a.Equal(*b) }
	return r.Ownership == o.Ownership && r.Use == o.Use && r.Person == o.Person && r.Account == o.Account && r.Points == o.Points && r.Days == o.Days && r.Computer == o.Computer &&
		r.Computers == o.Computers && r.Anew == o.Anew && r.Barred == o.Barred && r.Unsure == o.Unsure && r.AtLeast == o.AtLeast && slices.Equal(r.Policies, o.Policies) && at(r.Since, o.Since) && at(r.LastAt, o.LastAt) && at(r.ProvedAt, o.ProvedAt)
}

// load reads everything about some devices. A MAC address that two devices have says nothing about either, but that something may be
// missing, and visitors have no part in this.
func load(ctx context.Context, q db.Querier, org identity.OrgID, ids []string, now time.Time) (map[string]*one, error) {
	devices, owner := map[string]*one{}, map[string]*one{}
	for _, id := range ids {
		devices[id] = &one{id: id, names: map[string]Account{}}
	}
	fail := func(what string, err error) error { return fmt.Errorf("whose: reading %s: %w", what, err) }
	var id, mac string
	var others bool
	rows, _ := q.Query(ctx, `
		SELECT DISTINCT m.device_id, m.mac::text, EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id) FROM device_macs m
		WHERE m.org_id = $1 AND m.device_id = ANY ($2) AND NOT is_visitor(m.org_id, m.device_id)`, org, ids)
	if _, err := pgx.ForEachRow(rows, []any{&id, &mac, &others}, func() error {
		d := devices[id]
		if d.macs++; others {
			d.Split = true
		} else {
			owner[mac] = d
		}
		return nil
	}); err != nil {
		return nil, fail("MAC addresses", err)
	}
	macs := make([]string, 0, len(owner))
	for mac := range owner {
		macs = append(macs, mac)
	}
	slices.Sort(macs)

	var a Account
	rows, _ = q.Query(ctx, `SELECT server_id, mac::text, identity_key, account, kind = 'computer', first_at, last_at, whole FROM signin_seen
		WHERE org_id = $1 AND mac = ANY ($2::text[]::macaddr[]) AND kind <> 'hint'`, org, macs)
	if _, err := pgx.ForEachRow(rows, []any{&a.Server, &a.MAC, &a.Key, &a.Name, &a.Computer, &a.First, &a.Last, &a.Whole}, func() error {
		d := owner[a.MAC]
		d.Accounts = append(d.Accounts, a)
		if n, ok := d.names[a.Key]; !ok || a.Last.After(n.Last) || a.Last.Equal(n.Last) && a.Name < n.Name {
			d.names[a.Key] = a
		}
		return nil
	}); err != nil {
		return nil, fail("who has signed in", err)
	}
	var s SignIns
	var day time.Time
	rows, _ = q.Query(ctx, `SELECT server_id, mac::text, identity_key, policy, day, first_at, last_at FROM signin_days WHERE org_id = $1 AND mac = ANY ($2::text[]::macaddr[]) AND kind = 'person'`, org, macs)
	if _, err := pgx.ForEachRow(rows, []any{&s.Server, &s.MAC, &s.Person, &s.Name, &day, &s.First, &s.Last}, func() error {
		// Somebody who has come since the last run isn't written down yet, so there's no name, and who was the first isn't known either.
		if _, ok := owner[s.MAC].names[s.Person]; !ok {
			return nil
		}
		s.Day = DayOf(day)
		owner[s.MAC].Days = append(owner[s.MAC].Days, s)
		return nil
	}); err != nil {
		return nil, fail("sign-ins", err)
	}
	var taken, skipped *time.Time
	rows, _ = q.Query(ctx, `SELECT mac::text, taken_at, skipped_at FROM signin_taken WHERE org_id = $1 AND mac = ANY ($2::text[]::macaddr[])`, org, macs)
	if _, err := pgx.ForEachRow(rows, []any{&mac, &taken, &skipped}, func() error {
		d := owner[mac]
		if taken != nil && taken.After(d.Taken) {
			d.Taken = *taken
		}
		if skipped != nil && skipped.After(d.Skipped) {
			d.Skipped = *skipped
		}
		return nil
	}); err != nil {
		return nil, fail("what's missing", err)
	}
	gap, err := LastGap(ctx, q, org, now)
	if err != nil {
		return nil, err
	}
	if gap != nil {
		for _, d := range devices {
			d.Gap = *gap
		}
	}

	var fact, said string
	rows, _ = q.Query(ctx, `SELECT device_id, fact, value FROM device_whose_choices_now WHERE org_id = $1 AND device_id = ANY ($2)`, org, ids)
	if _, err := pgx.ForEachRow(rows, []any{&id, &fact, &said}, func() error {
		if fact == "ownership" {
			devices[id].Said = Ownership(said)
		} else {
			devices[id].hasByHand = true
		}
		return nil
	}); err != nil {
		return nil, fail("what somebody has said", err)
	}
	rows, _ = q.Query(ctx, `SELECT device_id, ownership, use, person, account, since, at_least, points, days, last_at, computer, proved_at, computers, maybe_anew, policies, barred, unsure FROM device_whose WHERE org_id = $1 AND device_id = ANY ($2)`, org, ids)
	stored, err := pgx.CollectRows(rows, func(c pgx.CollectableRow) (*one, error) {
		var r row
		o := &one{stored: &r}
		return o, c.Scan(&o.id, &r.Ownership, &r.Use, &r.Person, &r.Account, &r.Since, &r.AtLeast, &r.Points, &r.Days, &r.LastAt, &r.Computer, &r.ProvedAt, &r.Computers, &r.Anew, &r.Policies, &r.Barred, &r.Unsure)
	})
	if err != nil {
		return nil, fail("the answers", err)
	}
	for _, o := range stored {
		devices[o.id].stored = o.stored
	}
	return devices, nil
}

// LastGap returns when the last gap in any sign-in server's log ended, or nil.
func LastGap(ctx context.Context, q db.Querier, org identity.OrgID, now time.Time) (at *time.Time, err error) {
	// Those that came since the last run aren't written down in whose_runs yet.
	if err := q.QueryRow(ctx, `SELECT max(at) FROM (SELECT gap_until AS at FROM whose_runs WHERE org_id = $1 UNION ALL SELECT until_at FROM signin_gaps WHERE org_id = $1) g WHERE at <= $2`,
		org, now.Add(ahead)).Scan(&at); err != nil {
		return nil, fmt.Errorf("whose: reading the gaps: %w", err)
	}
	return at, nil
}

// result is what's to be written of a device.
type result struct {
	*one
	answer *row // nil: there's nothing to say about it any more
	news   bool // something about the answer is new, if only on how many days somebody signed in
}

func (d *one) work(set Settings, now time.Time) result {
	a := Work(d.Facts, set, now)
	out := result{one: d}
	if a.Ownership != Unknown || a.Use != Nobody || a.Computer != nil {
		r := &row{Ownership: string(a.Ownership), Use: string(a.Use), Person: a.Person, Points: a.PersonDays, Days: a.Days, Computers: a.Computers, Anew: a.Anew, Policies: a.Policies, Barred: a.Barred, Unsure: a.Unsure}
		if r.Policies == nil {
			r.Policies = []Policy{}
		}
		if a.Person != "" {
			r.Account = d.names[a.Person].Name
			since := a.Since.Time()
			r.Since, r.AtLeast = &since, a.AtLeast
		}
		if !a.LastAt.IsZero() {
			day := DayOf(a.LastAt).Time() // the time of day would be news with each sign-in
			r.LastAt = &day
		}
		if a.Computer != nil && a.Use != Adapter { // on one of those it's another each day
			day := DayOf(a.Computer.Last).Time()
			r.Computer, r.ProvedAt = a.Computer.Name, &day
		}
		out.answer = r
	}
	out.news = (out.answer == nil) != (d.stored == nil) || out.answer != nil && !out.answer.same(d.stored)
	return out
}

// work works out some devices, and writes what has changed. It returns for how many of them people see something else now.
func work(ctx context.Context, pool *pgxpool.Pool, store *inventory.Store, org identity.OrgID, ids []string, now time.Time) (changed int, err error) {
	read := func(q db.Querier, ids []string) (list []result, err error) {
		set, err := loadSettings(ctx, q, org)
		if err != nil {
			return nil, err
		}
		devices, err := load(ctx, q, org, ids, now)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if r := devices[id].work(set, now); r.news {
				list = append(list, r)
			}
		}
		return list, nil
	}
	news, err := read(pool, ids)
	if err != nil || len(news) == 0 {
		return 0, err
	}
	var writes []string
	for _, r := range news {
		writes = append(writes, r.id)
	}
	for some := range slices.Chunk(writes, written) {
		n, err := write(ctx, store, org, some, now, read)
		if err != nil {
			return changed, err
		}
		changed += n
	}
	return changed, nil
}

// write writes what has changed about some devices, all at once, and returns for how many of them people see something else now.
func write(ctx context.Context, store *inventory.Store, org identity.OrgID, ids []string, now time.Time, read func(db.Querier, []string) ([]result, error)) (changed int, err error) {
	err = store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
		changed = 0
		// The devices first, in the order that everybody takes them in. Then all is read again, also what administrators have said:
		// somebody may have merged two of them meanwhile, or changed their mind.
		rows, _ := tx.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, ids)
		there, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("whose: taking the devices: %w", err)
		}
		news, err := read(tx, there)
		if err != nil {
			return err
		}
		out := &pgx.Batch{}
		for _, r := range news {
			seen := r.changes() && tell(tx, r, now)
			if seen {
				changed++
			}
			// The index has whose it is. It also tells a device about which nobody knows from one on which nobody has signed in, and
			// that's no news for people.
			if seen || (r.answer == nil) != (r.stored == nil) {
				tx.Touch(identity.DeviceID(r.id))
			}
			r.write(out, org, now)
		}
		if err := tx.SendBatch(ctx, out).Close(); err != nil {
			return fmt.Errorf("whose: writing the answers: %w", err)
		}
		return nil
	})
	return changed, err
}

func (r result) write(out *pgx.Batch, org identity.OrgID, now time.Time) {
	a := r.answer
	if a == nil {
		out.Queue(`DELETE FROM device_whose WHERE org_id = $1 AND device_id = $2`, org, r.id)
		return
	}
	out.Queue(`INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, since, at_least, points, days, last_at, computer, proved_at, computers, maybe_anew, policies, barred, changed_at, unsure)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		ON CONFLICT (org_id, device_id) DO UPDATE SET ownership = EXCLUDED.ownership, use = EXCLUDED.use, person = EXCLUDED.person, account = EXCLUDED.account, since = EXCLUDED.since, at_least = EXCLUDED.at_least,
			points = EXCLUDED.points, days = EXCLUDED.days, last_at = EXCLUDED.last_at, computer = EXCLUDED.computer, proved_at = EXCLUDED.proved_at, computers = EXCLUDED.computers,
			maybe_anew = EXCLUDED.maybe_anew, policies = EXCLUDED.policies, barred = EXCLUDED.barred, unsure = EXCLUDED.unsure, changed_at = EXCLUDED.changed_at`,
		org, r.id, a.Ownership, a.Use, a.Person, a.Account, a.Since, a.AtLeast, a.Points, a.Days, a.LastAt, a.Computer, a.ProvedAt, a.Computers, a.Anew, a.Policies, a.Barred, now, a.Unsure)
}
