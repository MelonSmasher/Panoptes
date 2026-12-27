package keepaway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	finish, err := f.PrepareRestore(ctx, pool, org, stopped, log)
	if err != nil || finish == nil {
		return err
	}
	return finish()
}

// PrepareRestore applies the limits to the database in maintenance mode. Call the
// returned function, if any, only after all organizations have replayed deletions.
// A failed replay must not give a staged archive priority over the next restore.
func (f File) PrepareRestore(ctx context.Context, pool *pgxpool.Pool, org string, stopped time.Time, log *slog.Logger) (func() error, error) {
	f.nobody = true
	finish, there, err := f.bringBack(ctx, pool, org, stopped, log)
	if err == nil && there && finish == nil {
		return nil, errNothingDone
	}
	return finish, err
}

// CatchUp is for each start, before anything else: a version that doesn't know the file, or a part of it, can have restored the database. Then this
// does the same later. Mostly, there's nothing to do.
func (f File) CatchUp(ctx context.Context, pool *pgxpool.Pool, org string, log *slog.Logger) error {
	finish, _, err := f.bringBack(ctx, pool, org, time.Time{}, log)
	if err != nil || finish == nil {
		return err
	}
	return finish()
}

// bringBack returns how to finish writing the journal, if needed, and whether a file was present.
func (f File) bringBack(ctx context.Context, pool *pgxpool.Pool, org string, stopped time.Time, log *slog.Logger) (func() error, bool, error) {
	if f.Dir == "" {
		return nil, false, nil
	}
	name, was, ok, aside, err := f.readOrPutAside(org, cmp.Or(f.patience, patience))
	if err != nil {
		return nil, true, err
	}
	if aside {
		log.ErrorContext(ctx, "the file with what keeps eyes and workers away was damaged, so what people have said since the backup isn't there; it's put aside", "org", org, "file", name+damaged)
	}
	other, selected := false, false
	var paired File
	newer := f.next()
	if !ok {
		var broken bool
		// Only old restores without an ID use the legacy unpaired file.
		var replay string
		var pending bool
		if err := pool.QueryRow(ctx, `SELECT coalesce(replay_id::text, ''), replayed_at IS NULL FROM restores
			WHERE org_id = $1 ORDER BY restored_at DESC LIMIT 1`, org).Scan(&replay, &pending); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, true, fmt.Errorf("keepaway: looking for the pending restore: %w", err)
		}
		if replay != "" {
			if !pending || !f.nobody {
				return nil, false, nil
			}
			newer.ending += "-" + replay
			paired = f.selected(replay)
			if name, was, selected, broken, err = paired.readOrPutAside(org, cmp.Or(f.patience, patience)); err != nil {
				return nil, true, err
			} else if broken {
				log.ErrorContext(ctx, "damaged limits from the selected backup were put aside", "org", org, "file", name+damaged)
			}
		}
		if !selected {
			if name, was, other, broken, err = newer.readOrPutAside(org, cmp.Or(f.patience, patience)); err != nil {
				return nil, true, err
			} else if broken {
				log.ErrorContext(ctx, "the file with what keeps eyes and workers away was damaged in the newer backup; it's put aside", "org", org, "file", name+damaged)
			}
		}
		if (!other && !selected) || len(was.kinds) == 0 { // or a later version has written that, and nothing in it means anything to this one
			return nil, false, nil // the first one who writes it down sees that the database was restored
		}
	}
	var behind bool
	r, counts := &report{}, map[string]*section{}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		r, behind = &report{}, false
		clear(counts)
		all, err := restoresOf(ctx, tx, org)
		if err != nil || len(all) == 0 {
			return err
		}
		last := func(k kind) restore {
			r := all.unknownTo(was.kinds[k.name])
			r.nobody = f.nobody
			return r
		}
		var todo []kind
		for _, k := range kinds {
			// One that isn't in there is from after that file. Nobody has written it down yet.
			if s := was.kinds[k.name]; s != nil && last(k).unknown {
				if other {
					k.tolerant = r
				}
				todo, counts[k.name] = append(todo, k), s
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
			// backup.sh captures limits before the database. Neither staged file may undo a later decision in the database.
			if other || selected {
				had, err := k.all(ctx, tx, org)
				if err != nil {
					return err
				}
				if counts[k.name], err = k.onlyStricter(was.kinds[k.name], had); err != nil {
					return err
				}
				if selected {
					// Keep the history of missing devices, but don't copy a stale approval into the new journal for a later restore.
					for key, value := range had {
						if old, ok := was.kinds[k.name].Is[key]; ok && !sameAs(old.Is, value) {
							delete(was.kinds[k.name].Is, key)
							if stricter, ok := counts[k.name].Is[key]; ok {
								was.kinds[k.name].Is[key] = stricter
							}
						}
					}
				}
			}
			if lost[k.name], err = k.bringBack(ctx, tx, org, counts[k.name], last(k), r); err != nil {
				return err
			}
		}
		for _, k := range todo { // after all of them, or one of those would undo it
			for _, key := range lost[k.name] {
				is := counts[k.name].Is[key].Is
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
			if other || selected {
				break // that isn't stricter
			}
			if err := k.goOn(ctx, tx, org, was.kinds[k.name], last(k), stopped); err != nil {
				return err
			}
		}
		if other {
			// This host's own file gets what's left of it. That one has to make sense, or it would stop each restore from then on.
			for _, k := range todo {
				now, err := k.all(ctx, tx, org)
				if err != nil {
					return err
				}
				maps.DeleteFunc(counts[k.name].Is, func(key string, _ entry) bool {
					_, there := now[key]
					// If there's no way to bring one back that isn't there, the database hasn't seen it at all.
					return slices.Contains(r.refused[k.name], key) || !there && len(k.add) == 0 && k.does == nil
				})
			}
		}
		return newConfigs(ctx, tx, org)
	}); err != nil || !behind {
		return nil, true, err
	}
	r.log(ctx, log.With("org", org))
	var source *contents
	if selected {
		log.InfoContext(ctx, "using limits from the selected backup", "org", org)
		source = &was
	} else if other {
		log.InfoContext(ctx, "this host has no file of its own, so what's stricter in a newer backup counts", "org", org)
		source = &contents{kinds: counts}
	}
	return func() error {
		if err := f.sync(ctx, pool, org, true, source); err != nil {
			return err
		}
		cleanup := newer.remove(org)
		if selected {
			cleanup = errors.Join(cleanup, paired.remove(org))
		}
		if cleanup != nil {
			log.WarnContext(ctx, "could not remove the staged limits after restore", "org", org, "error", cleanup)
		}
		return nil
	}, true, nil
}

// bringBack does that for one kind. It returns what's newer in the file than the backup, and still isn't there.
func (k kind) bringBack(ctx context.Context, tx pgx.Tx, org string, was *section, last restore, r *report) (lost []string, err error) {
	had, err := k.all(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	said, err := k.saidSince(ctx, tx, org, was, last, had)
	if err != nil {
		return nil, err
	}
	knows, err := k.knows(ctx, tx, org, had)
	if err != nil {
		return nil, err
	}
	// quiet says that people haven't said anything about what's in the backup after that, and newer that the file has a newer word on it as well.
	quiet := func(key string, at time.Time) bool {
		when, since := said[key]
		_, there := had[key]
		// If there were several restores, the file can have a word from after the first of them.
		return there && (!since || last.several && at.After(when)) && !knows[key].After(at)
	}
	newer := func(key string, at time.Time) bool { return at.After(last.backup) && quiet(key, at) }
	for _, key := range slices.Sorted(maps.Keys(was.Gone)) {
		if newer(key, was.Gone[key]) {
			if changed, err := k.takeAway(ctx, tx, org, key); err != nil {
				return nil, err
			} else if changed && k.fallen != nil {
				r.not.add(k, key, k.fallen(had[key]), had[key])
			} else if changed {
				r.gone.add(k, key, had[key], nil)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(had)) {
		at, nowhere := was.Nowhere[k.placeOf(had[key])]
		if _, known := was.Is[key]; nowhere && !known && newer(key, at) {
			if changed, err := k.takeAway(ctx, tx, org, key); err != nil {
				return nil, err
			} else if changed {
				r.gone.add(k, key, had[key], nil)
			}
		}
	}
	keys := slices.Sorted(maps.Keys(was.Is))
	for _, key := range keys {
		e := was.Is[key]
		is := e.Is
		if e.Behind && !newer(key, e.At) && quiet(key, e.At) { // nobody knows which one is newer
			counts := k.stricter(fields(had[key]), fields(e.Is))
			if counts == nil {
				continue
			}
			if is, err = json.Marshal(counts); err != nil {
				return nil, fmt.Errorf("keepaway: %w", err)
			}
		} else if !newer(key, e.At) || bytes.Equal(had[key], e.Is) {
			continue
		}
		if _, err := k.put(ctx, tx, k.change, org, key, is, false); err != nil {
			return nil, err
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
		is := was.Is[key].Is
		if k.vanishes && !was.Is[key].At.After(last.backup) {
			// It's an older word, and the log of changes doesn't tell whether somebody has taken it back since. So only a no counts.
			no := k.stricter(nil, fields(is))
			if no == nil {
				continue
			}
			if is, err = json.Marshal(no); err != nil {
				return nil, fmt.Errorf("keepaway: %w", err)
			}
		}
		if added[key], err = k.put(ctx, tx, k.add, org, key, is, before); err != nil {
			return nil, err
		}
		if added[key] && !k.addOnlyGuards || !was.Is[key].At.After(last.backup) && !was.Is[key].Behind {
			continue
		}
		for _, other := range k.inItsPlace(key, was, now) {
			counts := k.inPlaceOf(fields(now[other]), fields(was.Is[key].Is))
			if _, since := said[other]; since || counts == nil {
				continue
			}
			is, err := json.Marshal(counts)
			if err != nil {
				return nil, fmt.Errorf("keepaway: %w", err)
			}
			changed, err := k.put(ctx, tx, k.change, org, other, is, false)
			if err != nil {
				return nil, err
			}
			added[key] = added[key] || changed
		}
		if added[key] {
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
		part := there && (len(k.change) > 0 || k.does != nil) && newer(key, e.At) && k.lacks(is, e.Is)
		if part || !there && !away && !added[key] && k.misses(e.Is) && !k.another(e.Is, now) {
			r.not.add(k, key, e.Is, is)
		}
	}
	return lost, nil
}

func (k kind) takeAway(ctx context.Context, tx pgx.Tx, org, key string) (bool, error) {
	if k.reset != nil {
		return k.reset(ctx, tx, org, key)
	}
	return k.run(ctx, tx, k.remove, org, key, nil, false)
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

// run executes statements about one of them. It returns whether that has changed anything.
func (k kind) run(ctx context.Context, tx pgx.Tx, statements []string, org, key string, is json.RawMessage, before bool) (changed bool, err error) {
	if len(statements) == 0 {
		return false, nil
	}
	return k.tolerate(ctx, tx, key, is, func(tx pgx.Tx) (bool, error) { return k.exec(ctx, tx, statements, org, key, is, before) })
}

// errNoSense is for what nobody can make sense of. If that's in a file of this host's own, whoever restores the database hears that it isn't back.
var errNoSense = errors.New("that makes no sense")

// tolerate does something about one of them. If that's from a newer backup, and the database doesn't take it, it's as if nobody had tried.
func (k kind) tolerate(ctx context.Context, tx pgx.Tx, key string, is json.RawMessage, do func(tx pgx.Tx) (bool, error)) (changed bool, err error) {
	if k.tolerant == nil {
		if changed, err = do(tx); errors.Is(err, errNoSense) {
			return false, nil
		}
		return changed, err
	}
	err = pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error {
		changed, err = do(tx)
		return err
	})
	// 22 is a value that makes no sense, and 23 one that isn't allowed there.
	if pe := (*pgconn.PgError)(nil); errors.Is(err, errNoSense) || errors.As(err, &pe) && (strings.HasPrefix(pe.Code, "22") || strings.HasPrefix(pe.Code, "23")) {
		k.tolerant.refuse(k, key, is)
		return false, nil
	}
	return changed, err
}

// exec executes them, each with as many arguments as it takes.
func (k kind) exec(ctx context.Context, tx pgx.Tx, statements []string, org, key string, is json.RawMessage, before bool) (changed bool, err error) {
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
	rows, _ := tx.Query(ctx, `SELECT object_id, max(at) FROM audit_log WHERE org_id = $1 AND object_kind = ANY ($2) AND object_id = ANY ($3) AND action = ANY ($4) AND at > $5 AND (NOT $6 OR actor_kind <> 'nobody') GROUP BY object_id`,
		org, objectsOf(actions), keys, actions, since, byPeople)
	var key string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&key, &at}, func() error { last[key] = at; return nil }); err != nil {
		return nil, fmt.Errorf("keepaway: reading what people have changed: %w", err)
	}
	return last, nil
}

// knows returns when people have last said something about what's in a backup, by its own log of changes. If that's later than in the file, it's newer,
// whenever the backup seems to be from.
func (k kind) knows(ctx context.Context, tx pgx.Tx, org string, now map[string]json.RawMessage) (map[string]time.Time, error) {
	return k.logged(ctx, tx, org, k.says, time.Time{}, slices.Collect(maps.Keys(now)), true)
}

// words returns how often people have said something about what's in the database.
func (k kind) words(ctx context.Context, tx pgx.Tx, org string, now map[string]json.RawMessage) (map[string]int, error) {
	words := map[string]int{}
	if len(k.says) == 0 || len(now) == 0 {
		return words, nil
	}
	rows, _ := tx.Query(ctx, `SELECT object_id, count(*) FROM audit_log WHERE org_id = $1 AND action = ANY ($2) AND object_id = ANY ($3) AND object_kind = ANY ($4) AND actor_kind <> 'nobody' GROUP BY 1`,
		org, k.says, slices.Collect(maps.Keys(now)), objectsOf(k.says))
	var key string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&key, &n}, func() error { words[key] = n; return nil }); err != nil {
		return nil, fmt.Errorf("keepaway: counting what people have changed: %w", err)
	}
	return words, nil
}

// objectsOf returns what these actions are about, as the log of changes calls it.
func objectsOf(actions []string) (objects []string) {
	for _, a := range actions {
		of, _, _ := strings.Cut(a, ".")
		objects = append(objects, of)
	}
	return objects
}

// takenBefore adds what the log of changes has, if there was no file until now: on a new host, or before there were any.
func (k kind) takenBefore(ctx context.Context, tx pgx.Tx, org string, is *section) error {
	rows, _ := tx.Query(ctx, `SELECT object_id, max(at) FROM audit_log WHERE org_id = $1 AND action = ANY ($2) GROUP BY object_id`, org, append([]string{}, k.takes...))
	var key string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&key, &at}, func() error {
		if _, there := is.Is[key]; !there && at.After(is.Gone[key]) {
			is.Gone[key] = at.UTC()
		}
		return nil
	}); err != nil {
		return fmt.Errorf("keepaway: reading what people have taken away: %w", err)
	}
	return nil
}

// saidSince returns which of those in the database people have said something about since it was restored. What the backup's log of changes has from
// later than that was there already: the clock was ahead once.
func (k kind) saidSince(ctx context.Context, tx pgx.Tx, org string, was *section, last restore, now map[string]json.RawMessage) (map[string]time.Time, error) {
	since := last.since
	if last.nobody && !last.several {
		return nil, nil
	}
	said, err := k.logged(ctx, tx, org, k.says, since, slices.Collect(maps.Keys(now)), true)
	if err != nil {
		return nil, err
	}
	for key, value := range now {
		if at := k.saidAt(value); at.After(since) {
			said[key] = at
		}
	}
	if last.several { // the file can have something that was said after the first of them
		maps.DeleteFunc(said, func(key string, at time.Time) bool { return !at.After(was.Is[key].At) })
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
type report struct {
	back, gone, not, bad names
	// refused are the keys of what the database hasn't taken from a newer backup, by the kind.
	refused map[string][]string
}

func (r *report) refuse(k kind, key string, is json.RawMessage) {
	if slices.Contains(r.refused[k.name], key) {
		return
	}
	if r.refused == nil {
		r.refused = map[string][]string{}
	}
	r.refused[k.name] = append(r.refused[k.name], key)
	r.bad.add(k, key, is, nil)
}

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
	if len(r.bad) > 0 {
		log.WarnContext(ctx, "this makes no sense in the newer backup, so it doesn't count", r.bad.attributes()...)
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
