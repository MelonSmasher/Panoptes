// Package autotags gives devices tags by themselves: everything that a rule's search finds has the rule's tag.
//
// The tags are in a table of their own and never among those that people give, because a device with one of those is
// kept for ever. They show up where the tags do that Panoptes works out from services, in Document.RuleTags.
//
// A tag goes once a search has looked for the device for KeepFor and not found it. Only looks count that can tell: the
// index has to answer, and has to have the device as it is now. So nothing is lost while the index is away, is being
// built again, or is behind.
package autotags

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/query"
)

const (
	// Most is how many rules an organization can have.
	Most = 50
	// DefaultEvery is how often each rule's search runs.
	DefaultEvery = 10 * time.Minute
	// tick is how often to look for rules that are due. One that somebody has just changed doesn't wait for longer.
	tick = 10 * time.Second
	// checkTime is how long one rule may take. The first time, it can be about 10,000 devices.
	checkTime = 5 * time.Minute
	// KeepFor is how long a device keeps a tag although the search doesn't find it. A port that's open every other
	// day would make the tag come and go otherwise.
	KeepFor = 7 * 24 * time.Hour
	// batch is how many devices are changed at once. Ingest waits for their locks meanwhile.
	batch = 200
	// tries is how often a batch is tried if it and somebody else wait for each other.
	tries = 4

	// runLock is the advisory lock that lets one process at a time run the rules. It isn't that of the alert rules:
	// those mustn't wait for this.
	runLock int64 = 0x70616e6f_00000502
)

// reserved are the tags that Panoptes works out by itself. Nobody could tell where they're from otherwise.
var reserved = []string{indexer.TagSelfSigned, indexer.TagCertExpiring, indexer.TagCertExpired, indexer.TagDatabase}

// Same reports whether two tags are the same. That goes by lower case, as the search index has it, and by nothing else:
// other rules see some letters differently.
func Same(a, b string) bool { return strings.ToLower(a) == strings.ToLower(b) } //nolint:staticcheck // see above

// Reserved reports whether a tag is one that Panoptes works out by itself.
func Reserved(tag string) bool {
	return slices.ContainsFunc(reserved, func(r string) bool { return Same(r, tag) })
}

// ByTags returns the first condition of a search that goes by tags. A rule's search mustn't have one: one rule's tag
// could bring about another's, which brings about the first, or its own. Plain words find the tags that people give, and
// notes. So a device could have a rule's tag for what somebody wrote about it, and nobody would think of that. What a service
// says isn't like that, so a word that's only about a service is fine.
func ByTags(q *query.Query) (query.Term, bool) {
	for _, a := range q.Alternatives {
		for _, t := range a.Device {
			if t.Field.Name == "tag" || t.Field.Name == "all" || t.Field.Type == query.Plain {
				return t, true
			}
		}
	}
	return query.Term{}, false
}

// LeavesOut reports whether a search leaves out devices because they have a tag. If an alert rule's does, the tag mustn't
// come by itself: a device could get it by opening a port, and nobody would hear of it any more. A plain word only looks at the
// tags that people give, so it leaves out nobody for one of these.
func LeavesOut(q *query.Query, tag string) bool {
	words := query.Value{Str: tag}.Words()
	return slices.ContainsFunc(q.Alternatives, func(a query.Alternative) bool {
		return slices.ContainsFunc(a.Device, func(t query.Term) bool {
			return t.Negated && slices.ContainsFunc(t.Values, func(v query.Value) bool {
				switch t.Field.Name {
				case "tag":
					return Same(v.Str, tag)
				case "all":
					return !slices.ContainsFunc(v.Words(), func(w string) bool { return !slices.Contains(words, w) })
				}
				return false
			})
		})
	})
}

// Within reports whether a search only goes by filters that are in a registry, such as that of a key. If it doesn't, the key
// can't know what the search finds, and so not who has the rule's tag either.
func Within(q *query.Query, reg *query.Registry) bool {
	known := func(t query.Term) bool { return t.Field.Type == query.Plain || reg.Lookup(t.Field.Name) != nil }
	var all func([]*query.Object) bool
	all = func(objects []*query.Object) bool {
		return !slices.ContainsFunc(objects, func(o *query.Object) bool {
			return slices.ContainsFunc(o.Terms, func(t query.Term) bool { return !known(t) }) || !all(o.Present) || !all(o.Absent)
		})
	}
	return q.Err() == nil && !slices.ContainsFunc(q.Alternatives, func(a query.Alternative) bool {
		return slices.ContainsFunc(a.Device, func(t query.Term) bool { return !known(t) }) || !all(a.Present) || !all(a.Absent)
	})
}

// ShutOut says which keys can't know what a search finds: those that may not see vulnerabilities, those that may not see
// notes, or every key.
func ShutOut(q *query.Query) (vulns, notes, every bool) {
	if !Within(q, query.ForKey(true, true)) {
		return false, false, true
	}
	return !Within(q, query.ForKey(false, true)), !Within(q, query.ForKey(true, false)), false
}

// Runner runs the rules.
type Runner struct {
	Pool  *pgxpool.Pool
	Index rules.Index
	Log   *slog.Logger
	// Every is how often each rule's search runs. Default DefaultEvery.
	Every time.Duration
	// Now is the clock. Default time.Now.
	Now func() time.Time

	// For tests: what happens between a rule's search and what comes of it, and before it looks once more for who's missing.
	between, once func()
}

func (r *Runner) every() time.Duration { return cmp.Or(r.Every, DefaultEvery) }

func (r *Runner) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

// Run runs the rules when they're due, until ctx is cancelled. It rides out failures of Postgres and of the index.
// Only one process at a time does anything.
func (r *Runner) Run(ctx context.Context) error {
	last := ""
	for {
		err := db.Alone(ctx, r.Pool, runLock, r.Check)
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // told to stop
		case err == nil:
			last = ""
		case err.Error() != last:
			last = err.Error()
			r.Log.WarnContext(ctx, "couldn't check every automatic tag; trying again", "error", err)
		}
		t := time.NewTimer(tick)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// rule is one as it's stored.
type rule struct {
	OrgID, ID, Tag, Query string
	Enabled, Deleted      bool
	Updated               time.Time
	Checked               *time.Time
	Settled               bool
}

const selectRules = `SELECT org_id, rule_id, tag, normalized, enabled, deleted_at IS NOT NULL, updated_at, checked_at, settled FROM tag_rules `

// Check runs every rule that's due.
func (r *Runner) Check(ctx context.Context) error {
	if err := r.followMerges(ctx); err != nil {
		return fmt.Errorf("autotags: following devices that were merged: %w", err)
	}
	// If a rule ran while the clock was ahead, it's due as well. One that's off has nothing to do once it's settled.
	rows, _ := r.Pool.Query(ctx, selectRules+`WHERE (tried_at IS NULL OR tried_at <= $1 OR tried_at > $2) AND (enabled AND deleted_at IS NULL OR NOT settled OR deleted_at IS NOT NULL)
		ORDER BY tried_at NULLS FIRST, org_id, rule_id`, r.now().Add(-r.every()), r.now().Add(r.every()))
	due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rule])
	if err != nil {
		return fmt.Errorf("autotags: looking for rules: %w", err)
	}
	var problems []error
	for _, one := range due {
		if err := r.check(ctx, one); err != nil {
			problems = append(problems, fmt.Errorf("rule %s: %w", one.ID, err))
			// Whoever counts on it has to see that nothing comes of it.
			said := "something went wrong with this rule; the server's log says what"
			if errors.Is(err, rules.ErrNoIndex) {
				said = rules.ErrNoIndex.Error()
			}
			if e := r.note(ctx, one, said, false); e != nil {
				problems = append(problems, e)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(problems...)
}

// note writes down what's wrong with a rule. If it was tried, its turn comes again when it's due.
func (r *Runner) note(ctx context.Context, one rule, problem string, tried bool) error {
	_, err := r.Pool.Exec(ctx, `UPDATE tag_rules SET problem = $3, tried_at = CASE WHEN $4 THEN $5 ELSE tried_at END WHERE org_id = $1 AND rule_id = $2 AND updated_at = $6`,
		one.OrgID, one.ID, problem, tried, r.now(), one.Updated)
	return err
}

// errChanged means that a rule isn't what it was when its search ran.
var errChanged = errors.New("the rule was changed meanwhile")

func (r *Runner) check(ctx context.Context, one rule) error {
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	err := r.look(ctx, one)
	if errors.Is(err, errChanged) {
		return nil // the next look is about what it is now
	}
	return err
}

// look finds out who has to have a rule's tag, and changes what's different.
func (r *Runner) look(ctx context.Context, one rule) error {
	now := r.now().UTC().Truncate(time.Microsecond)
	have, err := r.matches(ctx, one)
	if err != nil {
		return err
	}
	var add, remove, found []string
	missed := map[string]int{}
	if one.Enabled && !one.Deleted {
		q := rules.Parse(one.Query)
		if err := q.Err(); err != nil {
			return r.note(ctx, one, "the search doesn't work any more: "+err.Error(), true)
		}
		if found, err = r.Index.FindDevices(ctx, one.OrgID, q, now, nil); err != nil {
			if errors.Is(err, rules.ErrTooMany) || errors.Is(err, rules.ErrLate) {
				return r.note(ctx, one, err.Error(), true)
			}
			return err
		}
		is := map[string]bool{}
		for _, id := range found {
			if is[id] = true; !has(have, id) {
				add = append(add, id)
			}
		}
		lost := slices.DeleteFunc(slices.Sorted(maps.Keys(have)), func(id string) bool { return is[id] })
		really, hidden, again, err := r.really(ctx, one, q, now, lost)
		if errors.Is(err, rules.ErrLate) {
			return r.note(ctx, one, err.Error(), true)
		}
		if err != nil {
			return err
		}
		for _, id := range again {
			is[id] = true // the index has heard of it in between
		}
		found = append(found, again...)
		for _, id := range lost {
			switch {
			case is[id]:
			case !one.Settled && (really[id] || hidden[id]):
				remove = append(remove, id) // somebody has changed the search, and has seen who'd lose the tag
			case !one.Settled:
				missed[id] = int(KeepFor.Seconds()) // nobody can tell yet, and the first look that can decides
			case really[id]:
				// Only the time since the last look counts, and not all of it if that's long ago.
				more := time.Duration(0)
				if one.Checked != nil {
					more = min(max(0, now.Sub(*one.Checked)), 2*r.every())
				}
				if missed[id] = have[id] + int(more.Seconds()); missed[id] >= int(KeepFor.Seconds()) {
					remove = append(remove, id)
				}
			}
		}
	} else {
		remove = slices.Sorted(maps.Keys(have))
	}
	if r.between != nil {
		r.between()
	}
	for _, c := range []struct {
		ids []string
		sql string
	}{{remove, removeSQL}, {add, addSQL}} {
		for ids := range slices.Chunk(sorted(c.ids), batch) {
			if err := r.change(ctx, one, ids, c.sql, now); err != nil {
				return err
			}
		}
	}
	return r.done(ctx, one, now, found, missed)
}

// sorted puts IDs in the order in which ingest locks devices.
func sorted(ids []string) []string {
	slices.Sort(ids) // byte by byte, as COLLATE "C"
	return slices.Compact(ids)
}

func has(in map[string]int, id string) bool {
	_, ok := in[id]
	return ok
}

// matches returns the devices that have a rule's tag, with how many seconds the search has looked for each and not found it.
func (r *Runner) matches(ctx context.Context, one rule) (map[string]int, error) {
	rows, _ := r.Pool.Query(ctx, `SELECT device_id, missed FROM tag_rule_matches WHERE org_id = $1 AND rule_id = $2`, one.OrgID, one.ID)
	have := map[string]int{}
	var id string
	var missed int
	_, err := pgx.ForEachRow(rows, []any{&id, &missed}, func() error {
		have[id] = missed
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading who has the tag: %w", err)
	}
	return have, nil
}

// really tells which of the devices that a search didn't find don't match it, and which are hidden, so that no search
// finds them. The second search finds some after all, and those are in again. The others can't be told about: the index
// doesn't have them as they are now, or doesn't have everything about them. It can lack services because there are too many,
// or because OpenSearch refused the document.
//
// So it looks how new each one is in the index, and only then searches among them once more. What the search sees is
// at least as new as that.
func (r *Runner) really(ctx context.Context, one rule, q *query.Query, now time.Time, lost []string) (not, hidden map[string]bool, again []string, err error) {
	not, hidden = map[string]bool{}, map[string]bool{}
	for ids := range slices.Chunk(lost, 1000) {
		rows, _ := r.Pool.Query(ctx, `SELECT device_id, version, status IN ('retired', 'merged') FROM devices WHERE org_id = $1 AND device_id = ANY($2)`, one.OrgID, ids)
		versions := map[string]int64{}
		var id string
		var version int64
		var gone bool
		if _, err := pgx.ForEachRow(rows, []any{&id, &version, &gone}, func() error {
			if gone {
				hidden[id] = true
			} else {
				versions[id] = version
			}
			return nil
		}); err != nil {
			return nil, nil, nil, fmt.Errorf("reading how new devices are: %w", err)
		}
		indexed, err := r.Index.Versions(ctx, one.OrgID, slices.Collect(maps.Keys(versions)))
		if err != nil {
			return nil, nil, nil, err
		}
		// After the versions: the indexer notes what's missing right after it has written a document.
		rows, _ = r.Pool.Query(ctx, `SELECT device_id FROM search_gaps WHERE org_id = $1 AND device_id = ANY($2)`, one.OrgID, ids)
		lacking, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("reading what the index lacks: %w", err)
		}
		for _, id := range lacking {
			delete(versions, id)
		}
		if r.once != nil {
			r.once()
		}
		now, err := r.Index.FindDevices(ctx, one.OrgID, q, now, ids)
		if err != nil {
			return nil, nil, nil, err
		}
		found := map[string]bool{}
		for _, id := range now {
			found[id] = true
		}
		again = append(again, now...)
		for id, version := range versions {
			if at, ok := indexed[id]; ok && at >= version && !found[id] {
				not[id] = true
			}
		}
	}
	return not, hidden, again, nil
}

// The changes to a batch of devices, $3, that are locked. They return those that are really different.
const (
	addSQL = `INSERT INTO tag_rule_matches (org_id, rule_id, device_id, since)
		SELECT $1, $2, d.device_id, $4 FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY($3) AND d.status NOT IN ('retired', 'merged')
			AND NOT EXISTS (SELECT 1 FROM tag_rule_exceptions e WHERE e.org_id = $1 AND e.rule_id = $2 AND e.device_id = d.device_id)
		ON CONFLICT DO NOTHING RETURNING device_id`
	removeSQL = `DELETE FROM tag_rule_matches WHERE org_id = $1 AND rule_id = $2 AND device_id = ANY($3) AND $4::timestamptz IS NOT NULL RETURNING device_id`
)

// change gives a batch of devices a rule's tag, or takes it off them.
func (r *Runner) change(ctx context.Context, one rule, ids []string, sql string, now time.Time) error {
	return again(ctx, r.Pool, func(tx pgx.Tx) error {
		if err := r.still(ctx, tx, one); err != nil {
			return err
		}
		return Change(ctx, tx, one.OrgID, ids, func() ([]string, error) {
			rows, _ := tx.Query(ctx, sql, one.OrgID, one.ID, ids, now)
			return pgx.CollectRows(rows, pgx.RowTo[string])
		})
	})
}

// still makes sure that a rule is what it was when its search ran, and stays that until the transaction is over.
func (r *Runner) still(ctx context.Context, tx pgx.Tx, one rule) error {
	var same bool
	err := tx.QueryRow(ctx, `SELECT updated_at = $3 AND (deleted_at IS NOT NULL) = $4 FROM tag_rules WHERE org_id = $1 AND rule_id = $2 FOR SHARE`, one.OrgID, one.ID, one.Updated, one.Deleted).Scan(&same)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !same {
		return errChanged
	}
	return err
}

// Change locks devices as ingest does, has fn change what rules say about them, and has the index hear of those that
// have another list of tags for it. fn returns the ones that it has changed anything about.
func Change(ctx context.Context, tx pgx.Tx, orgID string, ids []string, fn func() ([]string, error)) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE org_id = $1 AND device_id = ANY($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, orgID, ids); err != nil {
		return fmt.Errorf("locking devices: %w", err)
	}
	tags := func() (map[string]string, error) {
		rows, _ := tx.Query(ctx, `SELECT m.device_id, array_agg(r.tag) FROM tag_rule_matches m JOIN tag_rules r USING (org_id, rule_id)
			WHERE m.org_id = $1 AND m.device_id = ANY($2) GROUP BY 1`, orgID, ids)
		out := map[string]string{}
		var id string
		var all []string
		_, err := pgx.ForEachRow(rows, []any{&id, &all}, func() error {
			out[id] = strings.Join(indexer.OnePerTag(all), "\n") // as the index has them
			return nil
		})
		return out, err
	}
	before, err := tags()
	if err != nil {
		return fmt.Errorf("reading the tags of devices: %w", err)
	}
	changed, err := fn()
	if err != nil {
		return fmt.Errorf("changing the tags of devices: %w", err)
	}
	after, err := tags()
	if err != nil {
		return fmt.Errorf("reading the tags of devices: %w", err)
	}
	// Several rules can give the same tag, and then nothing's different.
	changed = slices.DeleteFunc(changed, func(id string) bool { return before[id] == after[id] })
	if len(changed) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET version = version + 1 WHERE org_id = $1 AND device_id = ANY($2)`, orgID, changed); err != nil {
		return fmt.Errorf("changing devices: %w", err)
	}
	var out outbox.Batch
	for _, id := range changed {
		out.IndexDevice(orgID, id)
	}
	return out.Write(ctx, tx)
}

// again runs a transaction, and tries it again if Postgres has ended it because it and another one waited for each
// other.
func again(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	for try := 1; ; try++ {
		err := pgx.BeginFunc(ctx, pool, fn)
		var pe *pgconn.PgError
		if err == nil || try == tries || !errors.As(err, &pe) || pe.Code != "40P01" && pe.Code != "40001" {
			return err
		}
	}
}

// done notes that a rule was looked at, and for how long devices haven't been found.
func (r *Runner) done(ctx context.Context, one rule, now time.Time, found []string, missed map[string]int) error {
	return again(ctx, r.Pool, func(tx pgx.Tx) error {
		if err := r.still(ctx, tx, one); err != nil {
			return err
		}
		if one.Deleted {
			_, err := tx.Exec(ctx, `DELETE FROM tag_rules WHERE org_id = $1 AND rule_id = $2`, one.OrgID, one.ID)
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tag_rule_matches SET missed = 0 WHERE org_id = $1 AND rule_id = $2 AND missed > 0 AND device_id = ANY($3)`, one.OrgID, one.ID, found); err != nil {
			return err
		}
		ids := slices.Collect(maps.Keys(missed))
		seconds := make([]int, len(ids))
		for i, id := range ids {
			seconds[i] = missed[id]
		}
		if _, err := tx.Exec(ctx, `UPDATE tag_rule_matches m SET missed = x.missed FROM unnest($3::text[], $4::integer[]) AS x (device_id, missed)
			WHERE m.org_id = $1 AND m.rule_id = $2 AND m.device_id = x.device_id`, one.OrgID, one.ID, ids, seconds); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE tag_rules SET tried_at = $3, checked_at = $3, settled = true, problem = '' WHERE org_id = $1 AND rule_id = $2`, one.OrgID, one.ID, now)
		return err
	})
}

// followMerges gives what rules know of a device to the one that it's a part of now. What somebody has said about one of
// the two goes for both.
func (r *Runner) followMerges(ctx context.Context) error {
	for {
		rows, _ := r.Pool.Query(ctx, `SELECT DISTINCT a.org_id, a.old_device_id, a.new_device_id FROM device_aliases a
			WHERE EXISTS (SELECT 1 FROM tag_rule_matches m WHERE m.org_id = a.org_id AND m.device_id = a.old_device_id)
				OR EXISTS (SELECT 1 FROM tag_rule_exceptions e WHERE e.org_id = a.org_id AND e.device_id = a.old_device_id) ORDER BY 1, 2 LIMIT $1`, batch)
		type merged struct{ OrgID, Old, New string }
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[merged])
		if err != nil || len(all) == 0 {
			return err
		}
		for _, m := range all {
			if err := again(ctx, r.Pool, func(tx pgx.Tx) error {
				return Change(ctx, tx, m.OrgID, []string{m.Old, m.New}, func() ([]string, error) {
					// Somebody can have undone it while this waited for the devices. Then each keeps what it has.
					var still bool
					if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_aliases WHERE org_id = $1 AND old_device_id = $2 AND new_device_id = $3)`, m.OrgID, m.Old, m.New).Scan(&still); err != nil || !still {
						return nil, err
					}
					for _, sql := range []string{
						`INSERT INTO tag_rule_exceptions (org_id, rule_id, device_id, excepted_by, excepted_at)
							SELECT org_id, rule_id, $3, excepted_by, excepted_at FROM tag_rule_exceptions WHERE org_id = $1 AND device_id = $2 ON CONFLICT DO NOTHING`,
						`INSERT INTO tag_rule_matches (org_id, rule_id, device_id, since, missed) SELECT org_id, rule_id, $3, since, missed FROM tag_rule_matches WHERE org_id = $1 AND device_id = $2
							ON CONFLICT (org_id, rule_id, device_id) DO UPDATE SET since = least(tag_rule_matches.since, EXCLUDED.since), missed = least(tag_rule_matches.missed, EXCLUDED.missed)`,
						`DELETE FROM tag_rule_matches m WHERE m.org_id = $1 AND (m.device_id = $2 OR m.device_id = $3
							AND EXISTS (SELECT 1 FROM tag_rule_exceptions e WHERE e.org_id = m.org_id AND e.rule_id = m.rule_id AND e.device_id = m.device_id))`,
						`DELETE FROM tag_rule_exceptions WHERE org_id = $1 AND device_id = $2 AND $3 <> ''`,
					} {
						if _, err := tx.Exec(ctx, sql, m.OrgID, m.Old, m.New); err != nil {
							return nil, err
						}
					}
					return []string{m.New}, nil
				})
			}); err != nil {
				return err
			}
		}
	}
}
