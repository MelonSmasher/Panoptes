package keepaway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// knowsUntil is how long before the old installation stopped the file may have been checked last, for reading to go on by itself. After that, somebody
// may have said something that isn't in there, because the disk was full, say.
const knowsUntil = 20 * time.Minute

// patience is how long to wait for a disk that doesn't answer. An installation starts without it, as it would if the file couldn't be read.
const patience = 10 * time.Second

// Restore has a database that restore.sh has just put back know again what has kept eyes and workers away since the backup was made, and writes that
// down. Nothing else has started yet.
//
//   - What the backup doesn't have comes back, unless its own log of changes says that somebody has taken it away since. If it's about something that
//     the backup doesn't know, such as another eye, there's nothing to keep away from.
//   - If both have it, the newer one counts.
//   - Something is only taken away if the file says that somebody has done that since the backup.
//   - What people have changed since the restore stays as it is.
//
// Nothing makes eyes or workers go where neither the backup nor the file has them go. stopped is when the installation that this one replaces has
// stopped, or zero if nobody knows. Whoever restores the database sees in the log what came back, and what couldn't.
func (f File) Restore(ctx context.Context, pool *pgxpool.Pool, org string, stopped time.Time, log *slog.Logger) error {
	there, done, err := f.bringBack(ctx, pool, org, stopped, log)
	if err == nil && there && !done {
		return errNothingDone // nobody may believe that it has worked
	}
	return err
}

// CatchUp is for each start, before anything else: a version that doesn't know the file, or a part of it, can have restored the database. Then this
// does the same later. Mostly, there's nothing to do.
func (f File) CatchUp(ctx context.Context, pool *pgxpool.Pool, org string, log *slog.Logger) error {
	_, _, err := f.bringBack(ctx, pool, org, time.Time{}, log)
	return err
}

// bringBack returns whether there's a file, and whether the database was restored since that was written.
func (f File) bringBack(ctx context.Context, pool *pgxpool.Pool, org string, stopped time.Time, log *slog.Logger) (there, behind bool, err error) {
	if f.Dir == "" {
		return false, false, nil
	}
	name, was, ok, aside, err := f.readOrPutAside(org, cmp.Or(f.patience, patience))
	if err != nil {
		return true, false, err
	}
	if aside {
		log.ErrorContext(ctx, "the file with what keeps eyes and workers away was damaged, so what people have said since the backup isn't there; it's put aside", "org", org, "file", name+damaged)
	}
	if !ok {
		return false, false, nil // the first one who writes it down sees that the database was restored
	}
	r := &report{}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		r, behind = &report{}, false
		last, err := lastRestore(ctx, tx, org)
		if err != nil || last.at.IsZero() {
			return err
		}
		var todo []kind
		for _, k := range kinds {
			// One that isn't in there is from after that file. Nobody has written it down yet.
			if s := was.kinds[k.name]; s != nil && last.unknownTo(s) {
				todo = append(todo, k)
			}
		}
		if behind = len(todo) > 0; !behind {
			return nil
		}
		if err := settle(ctx, tx); err != nil {
			return err
		}
		if err := db.LockSettings(ctx, tx, org); err != nil {
			return fmt.Errorf("keepaway: %w", err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('switches ' || $1, 0))`, org); err != nil {
			return fmt.Errorf("keepaway: %w", err)
		}
		lost := map[string][]string{}
		for _, k := range todo {
			if lost[k.name], err = k.bringBack(ctx, tx, org, was.kinds[k.name], last, r); err != nil {
				return err
			}
		}
		for _, k := range todo { // after all of them, or one of those would undo it
			for _, key := range lost[k.name] {
				is := was.kinds[k.name].Is[key].Is
				if k.loses != nil && !k.loses(key, fields(is), was) {
					continue
				}
				if changed, err := k.run(ctx, tx, k.lost, org, key, is, false); err != nil {
					return err
				} else if changed && !k.misses(is) { // those are named already
					r.not.add(k, key, is, nil)
				}
			}
		}
		for _, k := range todo {
			if err := k.goOn(ctx, tx, org, was.kinds[k.name], last, stopped); err != nil {
				return err
			}
		}
		return newConfigs(ctx, tx, org)
	}); err != nil || !behind {
		return true, behind, err
	}
	r.log(ctx, log.With("org", org))
	return true, true, f.sync(ctx, pool, org, true)
}

// bringBack does that for one kind. It returns what's newer in the file than the backup, and still isn't there.
func (k kind) bringBack(ctx context.Context, tx pgx.Tx, org string, was *section, last restore, r *report) (lost []string, err error) {
	had, err := k.all(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	said, err := k.saidSince(ctx, tx, org, last.since, had)
	if err != nil {
		return nil, err
	}
	// newer says that the file has a newer word on what's in the backup, and nobody has said anything since.
	newer := func(key string, at time.Time) bool {
		_, since := said[key]
		_, there := had[key]
		return there && !since && at.After(last.backup)
	}
	for _, key := range slices.Sorted(maps.Keys(was.Gone)) {
		if newer(key, was.Gone[key]) {
			if changed, err := k.run(ctx, tx, k.remove, org, key, nil, false); err != nil {
				return nil, err
			} else if changed {
				r.gone.add(k, key, had[key], nil)
			}
		}
	}
	keys := slices.Sorted(maps.Keys(was.Is))
	for _, key := range keys {
		if e := was.Is[key]; newer(key, e.At) && !bytes.Equal(had[key], e.Is) {
			if _, err := k.run(ctx, tx, k.change, org, key, e.Is, false); err != nil {
				return nil, err
			}
		}
	}
	now, err := k.all(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	missing := slices.DeleteFunc(slices.Clone(keys), func(key string) bool { _, there := now[key]; return there })
	taken, err := k.logged(ctx, tx, org, k.takes, time.Time{}, missing, false)
	if err != nil {
		return nil, err
	}
	added := map[string]bool{}
	for _, key := range missing {
		if _, away := was.Is[key].takenAway(taken, key, true); away {
			continue
		}
		delete(taken, key)
		_, before := had[key]
		if added[key], err = k.run(ctx, tx, k.add, org, key, was.Is[key].Is, before); err != nil {
			return nil, err
		}
		if added[key] || !was.Is[key].At.After(last.backup) {
			continue
		}
		if added[key], err = k.run(ctx, tx, k.instead, org, key, was.Is[key].Is, before); err != nil {
			return nil, err
		} else if !added[key] {
			lost = append(lost, key)
		}
	}
	if now, err = k.all(ctx, tx, org); err != nil {
		return nil, err
	}
	for _, key := range keys {
		e := was.Is[key]
		is, there := now[key]
		if added[key] || there && !bytes.Equal(is, had[key]) {
			r.back.add(k, key, e.Is, nil)
		}
		_, away := taken[key]
		part := there && len(k.change) > 0 && newer(key, e.At) && k.lacks(is, e.Is)
		if part || !there && !away && !added[key] && k.misses(e.Is) && !k.another(e.Is, now) {
			r.not.add(k, key, e.Is, is)
		}
	}
	return lost, nil
}

// goOn has go on what restore.sh has paused, if the file knows all that people have said until the installation stopped. What an earlier restore couldn't
// bring back as it was stays paused.
func (k kind) goOn(ctx context.Context, tx pgx.Tx, org string, was *section, last restore, stopped time.Time) error {
	if !last.sure || !was.Checked.After(last.backup) || stopped.Before(was.Checked) || stopped.Sub(was.Checked) > knowsUntil {
		return nil
	}
	for _, key := range slices.Sorted(maps.Keys(was.Is)) {
		if was.Is[key].As != nil {
			continue
		}
		if _, err := k.run(ctx, tx, k.resume, org, key, was.Is[key].Is, false); err != nil {
			return err
		}
	}
	return nil
}

var parameter = regexp.MustCompile(`\$([1-4])`)

// run executes statements about one of them, each with as many arguments as it takes. It returns whether that has changed anything.
func (k kind) run(ctx context.Context, tx pgx.Tx, statements []string, org, key string, is json.RawMessage, before bool) (changed bool, err error) {
	args := []any{org, key, string(is), before}
	for _, sql := range statements {
		if is != nil {
			if sql, err = k.columnsIn(sql, is); err != nil {
				return false, err
			}
		}
		takes := 0
		for _, m := range parameter.FindAllStringSubmatch(sql, -1) {
			n, _ := strconv.Atoi(m[1])
			takes = max(takes, n)
		}
		done, err := tx.Exec(ctx, sql, args[:takes]...)
		if err != nil {
			return false, fmt.Errorf("keepaway: bringing back %s after a restore (%s): %w", k.name, key, err)
		}
		changed = changed || done.RowsAffected() > 0
	}
	return changed, nil
}

// logged returns when one of these was last done, by what it was done to. It only looks for these keys, and only after since. byPeople leaves out what
// Panoptes has done by itself.
func (k kind) logged(ctx context.Context, tx pgx.Tx, org string, actions []string, since time.Time, keys []string, byPeople bool) (map[string]time.Time, error) {
	last := map[string]time.Time{}
	if len(actions) == 0 || len(keys) == 0 {
		return last, nil
	}
	objects := make([]string, 0, len(actions))
	for _, a := range actions {
		of, _, _ := strings.Cut(a, ".")
		objects = append(objects, of)
	}
	rows, _ := tx.Query(ctx, `SELECT object_id, max(at) FROM audit_log WHERE org_id = $1 AND object_kind = ANY ($2) AND object_id = ANY ($3) AND action = ANY ($4) AND at > $5 AND (NOT $6 OR actor_kind <> 'nobody') GROUP BY object_id`,
		org, objects, keys, actions, since, byPeople)
	var key string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&key, &at}, func() error { last[key] = at; return nil }); err != nil {
		return nil, fmt.Errorf("keepaway: reading what people have changed: %w", err)
	}
	return last, nil
}

// saidSince returns which of those in the database people have said something about since then.
func (k kind) saidSince(ctx context.Context, tx pgx.Tx, org string, since time.Time, now map[string]json.RawMessage) (map[string]time.Time, error) {
	said, err := k.logged(ctx, tx, org, k.says, since, slices.Collect(maps.Keys(now)), true)
	if err != nil || k.saidIn == "" {
		return said, err
	}
	for key, value := range now {
		if at := k.saidAt(value); at.After(since) {
			said[key] = at
		}
	}
	return said, nil
}

// saidAt is when somebody has said that, if it says so itself, or zero.
func (k kind) saidAt(is json.RawMessage) time.Time {
	if k.saidIn == "" {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(fields(is)[k.saidIn]))
	if err != nil {
		return time.Time{}
	}
	return at
}

// fields returns what there is to say about one of them, or nothing if it makes no sense.
func fields(is json.RawMessage) (all map[string]any) {
	if json.Unmarshal(is, &all) != nil {
		return nil
	}
	return all
}

// lacks says whether what's in the database lacks something of what the file has that people have to hear of.
func (k kind) lacks(is, wanted json.RawMessage) bool {
	a, b := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	if json.Unmarshal(is, &a) != nil || json.Unmarshal(wanted, &b) != nil {
		return true
	}
	for name, value := range b {
		if (len(k.matters) == 0 || slices.Contains(k.matters, name)) && !bytes.Equal(a[name], value) {
			return true
		}
	}
	return false
}

func (k kind) misses(is json.RawMessage) bool { return k.missed != nil && k.missed(fields(is)) }

// report is what whoever restores the database hears of.
type report struct{ back, gone, not names }

// names are what's called something, by its kind.
type names map[string][]string

// add takes what the file has, and what the database has made of it, if that's something else and people have to know why.
func (n *names) add(k kind, key string, is, as json.RawMessage) {
	if *n == nil {
		*n = names{}
	}
	text := k.called(key, fields(is))
	if as != nil && k.why != nil {
		if why := k.why(fields(is), fields(as)); why != "" {
			text += ": " + why
		}
	}
	(*n)[k.name] = append((*n)[k.name], text)
}

// namedAtMost is how many names there are of each kind.
const namedAtMost = 30

func (n names) attributes() (all []any) {
	for _, kind := range slices.Sorted(maps.Keys(n)) {
		list := n[kind]
		text := strings.Join(list[:min(len(list), namedAtMost)], "; ")
		if more := len(list) - namedAtMost; more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		all = append(all, kind, text)
	}
	return all
}

func (r *report) log(ctx context.Context, log *slog.Logger) {
	if len(r.back) > 0 {
		log.InfoContext(ctx, "this is as people have said since the backup", r.back.attributes()...)
	}
	if len(r.gone) > 0 {
		log.InfoContext(ctx, "this is gone again, because people have taken it away since the backup", r.gone.attributes()...)
	}
	if len(r.not) > 0 {
		log.WarnContext(ctx, "people have changed this since the backup, and it couldn't be brought back, because the backup doesn't know all that it's about", r.not.attributes()...)
	}
}

// newConfigs has every eye get a new config before anything else. An eye that was away when somebody excluded something has the same config as the
// backup, and nobody would notice that it's not the newest. And a config from the backup that wasn't sent yet has none of what came back.
func newConfigs(ctx context.Context, tx pgx.Tx, org string) error {
	rows, _ := tx.Query(ctx, `UPDATE eyes SET config_incomplete_since = coalesce(config_incomplete_since, now()) WHERE org_id = $1 RETURNING eye_id`, org)
	eyes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("keepaway: having eyes get new configs: %w", err)
	}
	for i, eye := range eyes {
		eyes[i] = wire.EyeConfigSubject(org, eye)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM outbox WHERE org_id = $1 AND subject = ANY ($2)`, []any{org, eyes}},
		// Otherwise, whoever has been behind for long gets the old one again, with its first heartbeat.
		{`UPDATE eye_heartbeats SET config_behind_since = NULL WHERE org_id = $1 AND config_behind_since IS NOT NULL`, []any{org}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("keepaway: having eyes get new configs: %w", err)
		}
	}
	return nil
}
