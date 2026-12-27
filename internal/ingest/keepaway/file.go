// Package keepaway writes down, outside of the database, what keeps eyes and workers away from something: exclusions, ranges whose ports aren't
// scanned, gear that's to be left alone, eyes that were shut out, and so on. A restore leaves that file alone, and takes from it what somebody has
// said since the backup, before any eye gets a config or any worker a job. On a new host, it can come from a newer backup.
//
// It has the state as it is, and not a list of changes: whatever isn't written once is there the next time. Whether somebody has taken something
// away is what the log of changes says. That it's missing says nothing: the database can be an older one. There are no logins in the file.
package keepaway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// File is one for each organization, next to the journal of deleted devices.
type File struct {
	Dir string
	// patience is how long Restore waits for the disk. Default 10 seconds.
	patience time.Duration
	// nobody says that nobody can have said anything since the database was restored, because nothing has started yet.
	nobody bool
	// ending is what comes after the organization in its name. Default ".limits".
	ending string
}

// contents is what's in it, by the names of the kinds.
//
// Somebody can go back to an older version, and then to the newer one again. So what a version doesn't know stays in the file as it is. If a kind is
// to be written down in another way one day, it gets another name.
type contents struct {
	kinds  map[string]*section
	others map[string]json.RawMessage
}

// section is all there is of one kind, by its key. See kinds.
type section struct {
	// Checked is when the database last said the same.
	Checked time.Time `json:"checked"`
	// Clock is the latest time that the clock has ever shown. If it was ahead, a backup from then counts as newer than what people say after that,
	// unless that gets no earlier time.
	Clock time.Time `json:"clock"`
	// Restored is the newest restore of the database that this has been brought back into.
	Restored time.Time `json:"restored,omitzero"`
	// Restores are all that it knows of, by when it was brought back after them. An older version may have done others in between. A file from a version that
	// only noted the newest one has none, not even an empty list.
	Restores map[string]time.Time `json:"restores"`
	Is       map[string]entry     `json:"is"`
	// Gone is when somebody has taken something away. Only what's in here is taken away by a restore.
	Gone map[string]time.Time `json:"gone,omitempty"`
	// Nowhere has the places of those, unless something is there again. If a backup has another one there, somebody has taken that away as well.
	Nowhere map[string]time.Time `json:"nowhere,omitempty"`
}

type entry struct {
	// At is when this was new or different. For what has come out of a backup, that's when the backup was made.
	At time.Time       `json:"at"`
	Is json.RawMessage `json:"is"`
	// As is what a restore could make of it, if that's something else: the backup may not know the eye, say. Another backup can. Until somebody
	// changes it, Is counts.
	As json.RawMessage `json:"as,omitempty"`
	// Words is how often people have said something about it in the log of changes that the backup had. One more is a new word, whatever the clock says.
	Words int `json:"words,omitempty"`
	// Behind says that the clock had gone back when this was noted. A backup can seem to be from after it, and be from before. So whatever is stricter counts
	// then.
	Behind bool `json:"behind,omitempty"`
	// Lost says that the database doesn't have it, though nobody has taken it away. That's so after a restore, if the backup doesn't have what it's
	// about. Another backup can.
	Lost bool `json:"lost,omitempty"`
}

// checkedEvery is how old Checked gets if nothing changes. A restore only has reading go on by itself if the file was checked until shortly before
// the old installation has stopped.
const checkedEvery = 5 * time.Minute

var (
	// errNotReplayed means that the database was restored by a version that doesn't know the file, or a part of it. What's missing there mustn't be
	// written down before it's back. The next start sees to that, see Restore.
	errNotReplayed = errors.New("keepaway: the database was restored, and what keeps eyes and workers away hasn't been brought back yet; that happens when the installation starts again")
	// errDamaged means that there's a file, and nobody can make sense of it.
	errDamaged = errors.New("keepaway: the file is damaged")
	// errSlow means that the disk doesn't answer.
	errSlow = errors.New("keepaway: the disk with what keeps eyes and workers away doesn't answer")
	// errNothingDone means that there's a file, and that it was left alone after a restore, which mustn't be.
	errNothingDone = errors.New("keepaway: the database was restored, and nobody has compared it with what keeps eyes and workers away")
)

// damaged is what a file ends in that was put aside because of that.
const damaged = ".damaged"

func (f File) name(org string) (string, error) {
	return (deletion.Journal{Dir: f.Dir}).Beside(org, cmp.Or(f.ending, ".limits"))
}

// remove deletes it, if it's there.
func (f File) remove(org string) error {
	name, err := f.name(org)
	if err != nil {
		return err
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keepaway: %w", err)
	}
	return nil
}

// read returns what's in the file. ok is false if there's none. If it can't be read, that's an error, and nobody may write a new one: the next time,
// it may be there again.
//
// If limit isn't zero, that's how long to wait for the disk. Whoever goes on trying needs none: each try that's given up would go on waiting.
func (f File) read(org string, limit time.Duration) (name string, is contents, ok bool, err error) {
	is = contents{kinds: map[string]*section{}, others: map[string]json.RawMessage{}}
	if name, err = f.name(org); err != nil {
		return "", is, false, err
	}
	raw, err := readFile(name, limit)
	if errors.Is(err, fs.ErrNotExist) {
		return name, is, false, nil
	} else if err != nil {
		return name, is, false, fmt.Errorf("keepaway: reading what keeps eyes and workers away: %w", err)
	}
	if err := json.Unmarshal(raw, &is.others); err != nil {
		return name, is, false, fmt.Errorf("%w: %s: %w", errDamaged, name, err)
	}
	if len(is.others) == 0 { // null, or nothing at all: nobody writes that
		return name, is, false, fmt.Errorf("%w: %s: there's nothing in it", errDamaged, name)
	}
	for _, k := range kinds {
		part, there := is.others[k.name]
		if !there {
			continue
		}
		s := &section{}
		if err := json.Unmarshal(part, s); err != nil {
			return name, is, false, fmt.Errorf("%w: %s, %s: %w", errDamaged, name, k.name, err)
		}
		is.kinds[k.name] = s
		delete(is.others, k.name)
	}
	return name, is, true, nil
}

func readFile(name string, limit time.Duration) ([]byte, error) {
	if limit <= 0 {
		return os.ReadFile(name) //nolint:gosec // it was checked
	}
	type result struct {
		raw []byte
		err error
	}
	got := make(chan result, 1)
	go func() {
		raw, err := os.ReadFile(name) //nolint:gosec // it was checked
		got <- result{raw, err}
	}()
	select {
	case r := <-got:
		return r.raw, r.err
	case <-time.After(limit):
		return nil, errSlow
	}
}

// readOrPutAside is read, but a damaged file is out of the way after it, for somebody to look at, and it's as if there were none.
func (f File) readOrPutAside(org string, limit time.Duration) (name string, is contents, ok, aside bool, err error) {
	if name, is, ok, err = f.read(org, limit); !errors.Is(err, errDamaged) {
		return name, is, ok, false, err
	}
	now := time.Now()
	if err := errors.Join(os.Rename(name, name+damaged), os.Chtimes(name+damaged, now, now)); err != nil {
		return name, is, false, false, fmt.Errorf("keepaway: putting a damaged file aside: %w", err)
	}
	return name, contents{kinds: map[string]*section{}, others: map[string]json.RawMessage{}}, false, true, nil
}

func (c contents) write(name string) error {
	all := map[string]any{}
	for name, raw := range c.others {
		all[name] = raw
	}
	for name, s := range c.kinds {
		all[name] = s
	}
	raw, err := json.Marshal(all)
	if err != nil {
		return fmt.Errorf("keepaway: %w", err)
	}
	if err := deletion.WriteWhole(name, append(raw, '\n')); err != nil {
		return fmt.Errorf("keepaway: writing down what keeps eyes and workers away: %w", err)
	}
	return nil
}

// Checked returns when the file was last the same as the database, or the zero time if there's no file.
func (f File) Checked(org string) (first time.Time, err error) {
	_, is, _, err := f.read(org, 0)
	for _, s := range is.kinds {
		if first.IsZero() || s.Checked.Before(first) {
			first = s.Checked
		}
	}
	return first, err
}

// Damaged returns when a file was last put aside because nobody could make sense of it, or the zero time.
func (f File) Damaged(org string) (time.Time, error) {
	name, err := f.name(org)
	if err != nil {
		return time.Time{}, err
	}
	info, err := os.Stat(name + damaged)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	} else if err != nil {
		return time.Time{}, fmt.Errorf("keepaway: %w", err)
	}
	return info.ModTime(), nil
}

// Sync writes down how it is now. Whoever changes any of it calls this once that's committed, and so does ingest every few minutes, in case that
// failed.
func (f File) Sync(ctx context.Context, pool *pgxpool.Pool, org string) error {
	return f.sync(ctx, pool, org, false, nil)
}

// sync is Sync, and replayed says that whatever a restore has lost was just brought back. other is what that has come from, if it was no file of this
// host's own, and there's none yet.
func (f File) sync(ctx context.Context, pool *pgxpool.Pool, org string, replayed bool, other *contents) error {
	if f.Dir == "" {
		return nil
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := settle(ctx, tx); err != nil {
			return err
		}
		// One at a time, from reading to writing. Otherwise, whoever has read first could write last.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('keep away ' || $1, 0))`, org); err != nil {
			return fmt.Errorf("keepaway: waiting for whoever writes it down: %w", err)
		}
		name, was, ok, _, err := f.readOrPutAside(org, 0)
		if err != nil {
			return err
		}
		all, err := restoresOf(ctx, tx, org)
		if err != nil {
			return err
		}
		var checked time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&checked); err != nil {
			return fmt.Errorf("keepaway: %w", err)
		}
		if !ok && other != nil {
			was = *other
		}
		// If the clock was ahead once, the log of changes has times from then.
		var logged time.Time
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(at), 'epoch') FROM audit_log WHERE org_id = $1`, org).Scan(&logged); err != nil {
			return fmt.Errorf("keepaway: %w", err)
		}
		is, changed := contents{kinds: map[string]*section{}, others: was.others}, !ok
		for _, k := range kinds {
			s := was.kinds[k.name]
			last := all.unknownTo(s)
			last.nobody = f.nobody
			if last.unknown && s != nil && !replayed {
				return errNotReplayed
			}
			next, err := k.look(ctx, tx, org, s, last, logged)
			if err != nil {
				return err
			}
			if !ok || s == nil { // whatever the log of changes has from before the file, or from before this kind was in there
				if err := k.takenBefore(ctx, tx, org, next); err != nil {
					return err
				}
			}
			next.Checked, next.Restored, next.Clock, next.Restores = checked.UTC(), last.at.UTC(), checked.UTC(), map[string]time.Time{}
			if s != nil {
				next.Clock = later(next.Clock, s.Clock)
				maps.Copy(next.Restores, s.Restores)
			}
			for n, name := range all.names() {
				if _, known := next.Restores[name]; known {
					continue
				}
				next.Restores[name] = checked.UTC()
				if !ok && n < len(all)-1 { // that was on another host, which has looked at its own file then
					next.Restores[name] = all[n].At.UTC()
				}
			}
			same, err := next.same(s)
			if err != nil {
				return err
			}
			changed = changed || !same || checked.Sub(s.Checked) >= checkedEvery || checked.Before(s.Checked)
			is.kinds[k.name] = next
		}
		if !changed {
			return nil
		}
		return is.write(name)
	})
}

// same says whether another section has the same in it, whenever that was checked.
func (s *section) same(other *section) (bool, error) {
	if other == nil {
		return false, nil
	}
	a, b := *s, *other
	a.Checked, b.Checked, a.Clock, b.Clock = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	x, xerr := json.Marshal(a)
	y, yerr := json.Marshal(b)
	return bytes.Equal(x, y), errors.Join(xerr, yerr)
}

// newest is the newest time in it.
func (s *section) newest() (at time.Time) {
	at = s.Clock
	for _, e := range s.Is {
		at = later(at, e.At)
	}
	for _, gone := range s.Gone {
		at = later(at, gone)
	}
	return at
}

// partly says whether a restore could only bring back a part of something in it.
func (s *section) partly() bool {
	for _, e := range s.Is {
		if e.As != nil {
			return true
		}
	}
	return false
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// restore is what has become of an installation since a part of the file was written. All of it is zero if it was never restored.
type restore struct {
	// at is when the newest one was, and backup when the backup was made. If the file doesn't know several, an older version has done them, and nobody has
	// looked at the file in between. Then it's the oldest of their backups: whatever was made of that since doesn't know what people had said before.
	at, backup time.Time
	// since is when people could say something in this database again, and nobody says that they haven't yet: nothing has started.
	since  time.Time
	nobody bool
	// sure says that the clock was right, as far as anybody can tell.
	sure bool
	// unknown says that the file doesn't know it, and several that there's more than one that it doesn't know.
	unknown, several bool
}

// longAgo is when a backup was made if nobody knows. Then whatever the file has is newer, unless the backup's own log of changes has it later.
var longAgo = time.Unix(0, 0).UTC()

// restores are all that the database knows of, the newest one last.
type restores []struct {
	At, Backup time.Time
	// ID is empty if an older version has done it. Two can have the same time, if the clock was ahead once.
	ID string
}

func restoresOf(ctx context.Context, tx pgx.Tx, org string) (restores, error) {
	rows, _ := tx.Query(ctx, `SELECT restored_at, backup_from, coalesce(replay_id::text, '') FROM restores WHERE org_id = $1 ORDER BY restored_at, replay_id NULLS FIRST`, org)
	all := restores{}
	var at, backup time.Time
	var id string
	if _, err := pgx.ForEachRow(rows, []any{&at, &backup, &id}, func() error {
		all = append(all, struct {
			At, Backup time.Time
			ID         string
		}{at, backup, id})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("keepaway: reading when the database was restored: %w", err)
	}
	return all, nil
}

// names are what the file calls them.
func (all restores) names() []string {
	names := []string{}
	for _, r := range all {
		names = append(names, strings.TrimSpace(r.At.UTC().Format(time.RFC3339Nano)+" "+r.ID))
	}
	return names
}

// unknownTo returns what has become of the database since a part of the file was written, or if there's no such part yet.
func (all restores) unknownTo(s *section) (r restore) {
	if len(all) == 0 {
		return r
	}
	last := len(all) - 1
	var news restores
	switch {
	case s == nil:
		news = all[last:]
	case s.Restores != nil:
		names := all.names()
		if _, known := s.Restores[names[last]]; known {
			break
		}
		for n, name := range names {
			// A backup from between an older version's restore and the next start of this one doesn't have what was brought back then.
			if at, known := s.Restores[name]; !known || at.After(all[last].Backup) {
				news = append(news, all[n])
			}
		}
	case !s.Restored.Equal(all[last].At):
		for _, one := range all {
			if one.At.After(s.Restored) {
				news = append(news, one)
			}
		}
		if news == nil {
			news = all[last:]
		}
	}
	r = restore{at: all[last].At, sure: true, unknown: len(news) > 0, several: len(news) > 1}
	if !r.unknown {
		news = all[last:]
	}
	for n, one := range news {
		r.sure = r.sure && !one.Backup.After(one.At) // nobody restores a backup from the future, so the clock was wrong at one of the two
		if since := later(one.At, one.Backup); n == 0 || since.Before(r.since) {
			r.since = since
		}
		if n == 0 || one.Backup.Before(r.backup) {
			r.backup = one.Backup
		}
	}
	if !r.sure {
		r.backup = longAgo
	}
	return r
}

// look returns what to write down for one kind. was is what the file has, or nil, and last what has become of the database since that was written. logged
// is the latest time in the log of changes.
func (k kind) look(ctx context.Context, tx pgx.Tx, org string, was *section, last restore, logged time.Time) (*section, error) {
	if was == nil {
		was = &section{}
	}
	now, err := k.all(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	var missing []string
	for key := range was.Is {
		if _, there := now[key]; !there {
			missing = append(missing, key)
		}
	}
	h := how{}
	if h.taken, err = k.logged(ctx, tx, org, k.takes, time.Time{}, missing, false); err != nil {
		return nil, err
	}
	if last.unknown {
		h.backup = last.backup
	}
	if last.unknown || logged.After(was.Checked) {
		if h.knows, err = k.knows(ctx, tx, org, now); err != nil {
			return nil, err
		}
	}
	if last.unknown || was.partly() {
		if h.words, err = k.words(ctx, tx, org, now); err != nil {
			return nil, err
		}
	}
	if last.unknown {
		if h.said, err = k.saidSince(ctx, tx, org, was, last, now); err != nil {
			return nil, err
		}
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&h.at); err != nil {
		return nil, fmt.Errorf("keepaway: %w", err)
	}
	// The clock can have gone back. What's new is newer than all that's there, all the same.
	newest := later(logged, was.newest())
	h.at, h.behind = later(h.at, newest).UTC(), newest.After(h.at)
	next := k.merge(was, now, h)
	if last.unknown && k.name == singleDevices.name {
		if err := next.keepDeviceRefusals(); err != nil {
			return nil, err
		}
	}
	return next, nil
}

// A schedule can wait in Is while the restored database has an independent
// refusal in As. The next restore only replays Is. Keep both restrictions,
// without importing permission from the backup or dating either one anew.
func (s *section) keepDeviceRefusals() error {
	for id, e := range s.Is {
		if e.As == nil {
			continue
		}
		saved, restored := fields(e.Is), fields(e.As)
		stricter := singleDevices.stricter(saved, restored)
		// A waiting refusal can be all that remembers where to apply it,
		// even when the two decisions otherwise agree.
		places, _ := saved["places"].([]any)
		previous, _ := restored["places"].([]any)
		if len(places) == 0 && len(previous) > 0 && singleDevices.stricter(nil, restored) != nil {
			if stricter == nil {
				stricter = saved
			}
			stricter["places"] = previous
		}
		if stricter == nil {
			continue
		}
		raw, err := json.Marshal(stricter)
		if err != nil {
			return fmt.Errorf("keepaway: keeping a device refusal after restore: %w", err)
		}
		e.Is = raw
		s.Is[id] = e
	}
	return nil
}

// how is how the database has got to be as it is.
type how struct {
	// at is now: everything that was read is from before this. If a backup was made in between, the file counts, and it's the same.
	at time.Time
	// behind says that the clock shows less than it has before.
	behind bool
	// backup is when the backup was made that the database was restored from since the file was written, or zero.
	backup time.Time
	// said is what people have changed since the last restore, and taken what they have last taken away, whenever that was: the file may not know it.
	said, taken map[string]time.Time
	// knows is when people have last said something about it by the backup's log of changes. That's later than in the file if the disk was away.
	knows map[string]time.Time
	// words is how often they've said something about it, by the log of changes that's there now.
	words map[string]int
}

// takenAway says whether people have taken it away since the file has it. Without a restore, there's no doubt about that if the log of changes has it at
// all: the times can come from two clocks. After one, the same one can have been there again, and somebody can have changed it.
func (e entry) takenAway(taken map[string]time.Time, key string, restored bool) (at time.Time, is bool) {
	at, is = taken[key]
	return at, is && (at.After(e.At) || !restored && !e.Lost)
}

// merge returns what to write down for one kind: was is what the file has, and now what the database has.
func (k kind) merge(was *section, now map[string]json.RawMessage, h how) *section {
	is := &section{Is: map[string]entry{}, Gone: map[string]time.Time{}, Nowhere: map[string]time.Time{}}
	maps.Copy(is.Nowhere, was.Nowhere)
	restored := !h.backup.IsZero()
	for key, value := range now {
		e, known := was.Is[key]
		_, said := h.said[key]
		if !restored && e.As != nil {
			said = h.words[key] > e.Words || !k.saidAt(value).Equal(k.saidAt(e.As))
		}
		again := k.madeAgainAt(was, value, now)
		gone, taken := was.Gone[key]
		switch {
		case taken && k.fallen != nil && restored && !said && gone.After(h.backup):
			e = entry{At: gone, Is: k.fallen(value), As: value, Words: h.words[key]}
		case restored && !said && again.After(h.backup) && (!known || again.After(e.At)):
			// Somebody has made it again since the backup, so it's as that one says, see inPlaceOf. That's the newest word on it, and the other one goes.
			e = entry{At: later(again, k.saidAt(value)).UTC(), Is: value}
		case known && sameAs(e.Is, value):
			// If the disk was away, somebody can have changed it, and changed it back.
			e = entry{At: later(e.At, h.knows[key]).UTC(), Is: value, Behind: e.Behind}
		case known && !restored && e.As != nil && !said:
			// Nobody has said anything about it since the restore. If it's different all the same, we've done that ourselves, unless somebody has entered
			// a login again. Then a backup from before that is an older one.
			if k.again != nil {
				if is, again := k.again(e.Is, e.As, value); again {
					e.Is, e.At, e.Behind = is, h.at, h.behind
				}
			}
			e.As = value
		case known && restored && !said && (e.At.After(h.backup) || e.Behind) && !h.knows[key].After(e.At):
			// The backup couldn't take all of it. That's no newer word on it.
			e.As, e.Words, e.Lost = value, h.words[key], false
		case restored && !said:
			e = entry{At: later(later(h.backup, k.saidAt(value)), h.knows[key]).UTC(), Is: value} // a restore can have put it there
		default:
			e = entry{At: h.at, Is: value, Behind: h.behind}
		}
		is.Is[key] = e
	}
	for key, gone := range was.Gone {
		if _, back := now[key]; !back {
			is.Gone[key] = gone
		}
	}
	for key, e := range was.Is {
		if _, there := now[key]; there {
			continue
		}
		switch at, taken := e.takenAway(h.taken, key, restored); {
		case k.replaced != nil && k.replaced(e.Is, now):
			// The backup knew the same device under another ID. Its row can
			// look unchanged even though the file repeated the refusal later.
			// Keep that date on each recipient before dropping the old ID.
			if !restored || taken || k.stricter(nil, fields(e.Is)) == nil {
				continue
			}
			for id, value := range now {
				to := is.Is[id]
				if e.At.Before(to.At) || e.At.Equal(to.At) && !e.Behind {
					continue
				}
				if !k.replaced(e.Is, map[string]json.RawMessage{id: value}) || k.stricter(nil, fields(value)) == nil {
					continue
				}
				to.At, to.Behind = e.At, e.Behind
				is.Is[id] = to
			}
		case taken && restored:
			is.gone(k, key, e, at.UTC())
		case taken && !k.vanishes, (len(k.takes) == 0 || k.vanishes) && !k.stays && !restored && !e.Lost:
			is.gone(k, key, e, h.at)
		case !k.another(e.Is, now):
			e.As, e.Lost = nil, true
			is.Is[key] = e
		}
	}
	for _, value := range now {
		delete(is.Nowhere, k.placeOf(value))
	}
	return is
}

// gone notes that somebody has taken it away.
func (s *section) gone(k kind, key string, e entry, at time.Time) {
	s.Gone[key] = at
	if place := k.placeOf(e.Is); place != "" && len(k.takes) > 0 { // otherwise, it can also have gone with something else
		s.Nowhere[place] = at
	}
}

// sameAs says whether two values are the same, in whatever order they're written.
func sameAs(a, b json.RawMessage) bool {
	return bytes.Equal(a, b) || len(a) == len(b) && reflect.DeepEqual(fields(a), fields(b)) && fields(a) != nil
}

// another says whether something else has taken the place of what was lost. If somebody takes that away, the lost one mustn't come back.
func (k kind) another(is json.RawMessage, now map[string]json.RawMessage) bool {
	if len(k.place) == 0 {
		return false
	}
	its := k.placeOf(is)
	for _, other := range now {
		if k.placeOf(other) == its {
			return true
		}
	}
	return false
}

// madeAgainAt is when somebody has last said something about what the file has in the same place, if the database doesn't have that one.
func (k kind) madeAgainAt(was *section, value json.RawMessage, now map[string]json.RawMessage) (at time.Time) {
	place := k.placeOf(value)
	for key, e := range was.Is {
		if _, there := now[key]; !there && place != "" && k.placeOf(e.Is) == place {
			at = later(at, e.At)
		}
	}
	return at
}

// placeOf is where it is, or nothing if it doesn't say so.
func (k kind) placeOf(is json.RawMessage) string {
	var all map[string]json.RawMessage
	if json.Unmarshal(is, &all) != nil {
		return ""
	}
	var place []byte
	for _, field := range k.place {
		if all[field] == nil {
			return ""
		}
		place = append(append(place, all[field]...), ' ')
	}
	return string(place)
}

// settle has the database write times and lengths of time the same way for everybody, and not wait forever.
func settle(ctx context.Context, tx pgx.Tx) error {
	for _, sql := range []string{`SET LOCAL timezone = 'UTC'`, `SET LOCAL intervalstyle = 'postgres'`, `SET LOCAL datestyle = 'ISO'`, `SET LOCAL bytea_output = 'hex'`, `SET LOCAL lock_timeout = '20s'`} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			return fmt.Errorf("keepaway: %w", err)
		}
	}
	return nil
}
