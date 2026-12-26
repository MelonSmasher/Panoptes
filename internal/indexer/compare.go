package indexer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// Triggers can get lost, such as with NATS's disk, and the index with OpenSearch's. So the index is compared with the database once
// a day: which devices each of them has, and at which version. That's cheap, and says nothing about a document that's wrong at the
// right version.
//
// Whatever changes meanwhile looks different at first. So what differs is looked at again some minutes later, against the version
// that it had at first. What's still behind gets an ordinary trigger, so a device that can't be indexed holds up nobody else, and
// one that brings down this program is put aside. Whether that helped, another comparison finds out an hour later. Nothing about
// devices changes in the database.

const (
	// compareClass is like lockClass, for whoever compares the index with the database.
	compareClass int32 = 0x696e6479
	// usually is how long after one comparison the next is due, once it's a quiet hour. After overdue, it's due at any hour, and
	// doesn't wait until everything has been caught up with.
	usually = 20 * time.Hour
	overdue = 48 * time.Hour
	// awayFor is how long searches may not work before people are told.
	awayFor = time.Hour
	// forgotten is after how long OpenSearch has certainly forgotten what was deleted: keepDeletes, and a bit.
	forgotten = 65 * time.Minute
	// rounds is how many comparisons in a row may find something before the next one waits for the night. Those that begin within
	// oneNight of each other are in a row.
	rounds   = 3
	oneNight = 4 * time.Hour
	// comparePage is how many devices are looked at together.
	comparePage = 1000
)

// quietHour says when a comparison bothers nobody, by the time of the host.
func quietHour(t time.Time) bool { return t.Hour() >= 2 && t.Hour() < 5 }

// lag is how a device in the index differs from the one in the database.
type lag int

const (
	upToDate lag = iota
	missing      // it has no document
	old          // its document is of an older version
	extra        // it has a document, and shouldn't
	ahead        // its document is of a later version than the database has, which is from a backup
)

// lagOf compares a document's version, or 0 if there's none, with a device. known says that the database has the device.
func lagOf(version int64, s State, known bool) lag {
	switch {
	case !known || s.Gone:
		if version > 0 {
			return extra
		}
	case version == 0:
		return missing
	case version < s.Version:
		return old
	case version > s.Version:
		return ahead
	}
	return upToDate
}

// sight is what the first look at a device found.
type sight struct {
	lag     lag
	version int64 // the database's
}

// Comparison is what one of the index with the database has found.
type Comparison struct {
	// Devices is how many there are that belong into the index.
	Devices int64
	// Missing, Old and Extra are how many it lacked, had as they once were, and had without there being such a device.
	Missing, Old, Extra int64
	// Ahead is how many it had at a later version than the database. Then the database is from a backup, and the index was
	// built again.
	Ahead int64
	// Again is how many of them had been put right a day before, and differed again.
	Again int64
}

func (c Comparison) differing() int64 { return c.Missing + c.Old + c.Extra }

// worthTelling reports whether people have to hear of it. A few devices are put right without a word.
func (c Comparison) worthTelling() bool {
	return c.Ahead == 0 && (c.Again > 0 || c.differing() > 20 && c.differing()*100 > c.Devices)
}

var (
	errBusy  = errors.New("indexer: another process is building the search index")
	errMoved = errors.New("indexer: the search index was built again while it was compared")
	// errBehind means that a comparison has to wait.
	errBehind = errors.New("indexer: changes are still on their way to the search index")
)

// guard notices when searches don't work for long, and compares the index with the database when that's due.
func (x *Indexer) guard(ctx context.Context) {
	last := ""
	for ctx.Err() == nil {
		pause := x.cfg.Check
		switch err := x.look(ctx); {
		case ctx.Err() != nil:
			return
		case errors.Is(err, errBehind), errors.Is(err, errMoved), errors.Is(err, errBusy):
			x.log.DebugContext(ctx, "the comparison of the search index with the database waits", "reason", err)
		case err != nil:
			pause = max(pause, x.cfg.RetryMax)
			if err.Error() != last {
				x.log.WarnContext(ctx, "couldn't compare the search index with the database; trying again", "error", err)
			}
			last = err.Error()
		default:
			last = ""
		}
		wait(ctx, pause, nil)
	}
}

// look does what guard does, once, unless another process is at it.
func (x *Indexer) look(ctx context.Context) error {
	lock, err := db.TryLock(ctx, x.pool, "$1, hashtext($2)", compareClass, x.cfg.Alias)
	if lock == nil || err != nil {
		return err
	}
	defer lock.Release(ctx)
	all, err := x.indices(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	problem := ""
	switch {
	case err != nil:
		problem = NoAnswer
	case !slices.ContainsFunc(all, func(i index) bool { return i.live }):
		problem = NoIndex
	default:
		// An index can be listed although its data is lost.
		if err := x.os.Do(ctx, http.MethodPost, "/"+x.cfg.Alias+"/_search?allow_partial_search_results=false", hostindex.Object{"size": 0}, nil); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			x.log.DebugContext(ctx, "a search that finds nothing in particular failed", "error", err)
			problem = NoSearch
		}
	}
	if err := x.away(ctx, problem); err != nil || problem != "" {
		return err
	}
	c, err := x.consumer(ctx)
	if err != nil {
		return err
	}
	made := c.CachedInfo().Created.UTC().Truncate(time.Microsecond)
	s, err := x.standing(ctx, made)
	if err != nil {
		return err
	}
	name := x.settled(all)
	if now := time.Now(); name == "" || !s.due(now, made) {
		return nil
	}
	return x.compare(ctx, lock, name, made, s)
}

// settled returns the index to compare, or "" while one is being built, or if it's another version's.
func (x *Indexer) settled(all []index) string {
	name := ""
	for _, i := range all {
		switch {
		case !i.live && !i.target:
		case i.live && i.target && !i.unchecked && i.format == x.format && name == "":
			name = i.name
		default:
			return ""
		}
	}
	return name
}

// compare compares an index with the database, puts right what differs, and has people told if that's a lot.
func (x *Indexer) compare(ctx context.Context, lock *db.Lock, name string, made time.Time, s standing) error {
	started := time.Now()
	hold := started.Sub(s.last()) < overdue
	if err := x.caughtUp(ctx, hold); err != nil {
		return err
	}
	devices, found, err := x.firstLook(ctx, lock, name)
	if err != nil {
		return err
	}
	x.step("looked")
	lags := map[Key]lag{}
	if len(found) > 0 {
		wait(ctx, x.cfg.Settle, nil)
		if err := x.caughtUp(ctx, hold); err != nil {
			return err
		}
		if lags, err = x.secondLook(ctx, lock, name, found); err != nil {
			return err
		}
	}
	all, err := x.indices(ctx)
	if err != nil {
		return err
	}
	if x.settled(all) != name {
		return errMoved
	}
	c := Comparison{Devices: devices}
	for _, l := range lags {
		switch l {
		case missing:
			c.Missing++
		case old:
			c.Old++
		case extra:
			c.Extra++
		case ahead:
			c.Ahead++
		}
	}
	if err := lock.Held(ctx); err != nil {
		return err
	}
	next, err := x.record(ctx, &c, lags, s, made)
	if err != nil {
		return err
	}
	x.step("recorded")
	log := x.log.With("index", name, "devices", c.Devices, "missing", c.Missing, "old", c.Old, "extra", c.Extra, "ahead", c.Ahead, "again", c.Again,
		"took", time.Since(started).Round(time.Millisecond))
	switch {
	case c.Ahead > 0:
		log.WarnContext(ctx, "the search index is newer than the database, as after a backup was restored; building it again")
		if err := x.rebuild(ctx); err != nil {
			return err
		}
		return x.rebuilt(ctx, *next)
	case len(lags) > 0:
		log.WarnContext(ctx, "the search index differed from the database; putting that right", "compared_again_at", next)
		return x.dropExtra(ctx, lock, name, lags)
	}
	log.InfoContext(ctx, "compared the search index with the database")
	return nil
}

// caughtUp returns errBehind while many changes haven't got to the index. If hold isn't set, they've had long enough.
func (x *Indexer) caughtUp(ctx context.Context, hold bool) error {
	if !hold {
		return ctx.Err()
	}
	c, err := x.consumer(ctx)
	if err != nil {
		return err
	}
	if info := c.CachedInfo(); info.NumPending+uint64(max(info.NumAckPending, 0)) > uint64(x.cfg.Batch) { //nolint:gosec // it's positive
		return errBehind
	}
	var behind bool
	if err := x.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox WHERE subject LIKE 'idx.%' AND created_at < now() - interval '1 minute')
		OR EXISTS (SELECT 1 FROM single_caught_up WHERE seen < now() - interval '5 minutes')`).Scan(&behind); err != nil {
		return fmt.Errorf("indexer: asking what's on its way to the index: %w", err)
	}
	if behind {
		return errBehind
	}
	return nil
}

// firstLook goes through everything, and returns how many devices there are, and which may differ.
func (x *Indexer) firstLook(ctx context.Context, lock *db.Lock, name string) (devices int64, found map[Key]sight, err error) {
	found = map[Key]sight{}
	pause := func() error {
		wait(ctx, x.cfg.Pause, nil)
		return lock.Held(ctx)
	}
	// Documents are read before the devices, so none is of a later version than what was in the database by then.
	if err := x.documents(ctx, name, func(keys []Key, versions map[Key]int64) error {
		states, err := x.states(ctx, keys)
		if err != nil {
			return err
		}
		for _, k := range keys {
			s, known := states[k]
			if l := lagOf(versions[k], s, known); l != upToDate {
				found[k] = sight{l, s.Version}
			}
		}
		return pause()
	}); err != nil {
		return 0, nil, err
	}
	for after := (Key{}); ; {
		page, err := x.src.Current(ctx, after, comparePage)
		if err != nil {
			return 0, nil, err
		}
		if len(page) == 0 {
			return devices, found, nil
		}
		devices += int64(len(page))
		after = page[len(page)-1].Key
		keys := make([]Key, len(page))
		for i, s := range page {
			keys[i] = s.Key
		}
		versions, err := x.versions(ctx, name, keys)
		if err != nil {
			return 0, nil, err
		}
		for _, s := range page {
			if versions[s.Key] == 0 {
				found[s.Key] = sight{missing, s.Version}
			}
		}
		if err := pause(); err != nil {
			return 0, nil, err
		}
	}
}

// secondLook returns which devices still differ from what they were at the first look.
func (x *Indexer) secondLook(ctx context.Context, lock *db.Lock, name string, found map[Key]sight) (map[Key]lag, error) {
	lags := map[Key]lag{}
	for keys := range slices.Chunk(slices.SortedFunc(maps.Keys(found), Key.compare), comparePage) {
		versions, err := x.versions(ctx, name, keys)
		if err != nil {
			return nil, err
		}
		states, err := x.states(ctx, keys)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			s, known := states[k]
			was := found[k]
			switch l := lagOf(versions[k], s, known); l {
			case missing, old:
				// Whatever has changed since may still be on its way.
				if versions[k] < was.version && was.lag != extra {
					lags[k] = l
				}
			case extra:
				if was.lag == extra {
					lags[k] = l
				}
			case ahead:
				lags[k] = l
			}
		}
		wait(ctx, x.cfg.Pause, nil)
		if err := lock.Held(ctx); err != nil {
			return nil, err
		}
	}
	return lags, nil
}

// dropExtra removes the documents that nothing belongs to. A trigger wouldn't do that for a device that the database doesn't know.
func (x *Indexer) dropExtra(ctx context.Context, lock *db.Lock, name string, lags map[Key]lag) error {
	var all []Key
	for k, l := range lags {
		if l == extra {
			all = append(all, k)
		}
	}
	slices.SortFunc(all, Key.compare)
	for keys := range slices.Chunk(all, comparePage) {
		if err := lock.Held(ctx); err != nil {
			return err
		}
		if err := x.patiently(ctx, "removing what's gone from the search index", func() error {
			versions, err := x.versions(ctx, name, keys)
			if err != nil {
				return err
			}
			_, err = x.drop(ctx, name, keys, versions)
			return err
		}); err != nil {
			return err
		}
		wait(ctx, x.cfg.Pause, nil)
	}
	return nil
}

// rebuild builds a new index, although there's one of the right format.
func (x *Indexer) rebuild(ctx context.Context) error {
	lock, err := x.tryLock(ctx)
	if err != nil {
		return err
	}
	if lock == nil {
		return errBusy
	}
	defer lock.Release(ctx)
	all, err := x.indices(ctx)
	if err != nil {
		return err
	}
	return x.build(ctx, lock, all)
}

// rebuilt notes that the index was built again, which was due since todo. If people have heard that something is wrong, it's compared
// once more, to tell them that all is well.
func (x *Indexer) rebuilt(ctx context.Context, todo time.Time) error {
	if _, err := x.pool.Exec(ctx, `UPDATE search_comparison SET rebuilt_at = $2,
		requested_at = CASE WHEN requested_at IS DISTINCT FROM $1 THEN requested_at WHEN told <> '' THEN $2 END`, todo, time.Now()); err != nil {
		return fmt.Errorf("indexer: noting that the index was built again: %w", err)
	}
	return nil
}

// states returns what the database has of these devices.
func (x *Indexer) states(ctx context.Context, keys []Key) (map[Key]State, error) {
	list, err := x.src.States(ctx, keys)
	if err != nil {
		return nil, err
	}
	states := make(map[Key]State, len(list))
	for _, s := range list {
		states[s.Key] = s
	}
	return states, nil
}

// versions returns the versions of these devices' documents in an index, as they are at this moment. Whoever has none isn't in it.
func (x *Indexer) versions(ctx context.Context, name string, keys []Key) (map[Key]int64, error) {
	versions := make(map[Key]int64, len(keys))
	if len(keys) == 0 {
		return versions, nil
	}
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = DocumentID(k)
	}
	var answer struct {
		Docs []struct {
			Found   bool  `json:"found"`
			Version int64 `json:"_version"`
			Error   *struct {
				Type, Reason string
			} `json:"error"`
		} `json:"docs"`
	}
	if err := x.os.Do(ctx, http.MethodPost, "/"+name+"/_mget?_source=false", hostindex.Object{"ids": ids}, &answer); err != nil {
		return nil, err
	}
	if len(answer.Docs) != len(keys) {
		return nil, fmt.Errorf("indexer: %d answers about %d documents", len(answer.Docs), len(keys))
	}
	for i, d := range answer.Docs {
		if d.Error != nil {
			return nil, fmt.Errorf("indexer: reading a document's version: %s: %s", d.Error.Type, d.Error.Reason)
		}
		if d.Found {
			versions[keys[i]] = d.Version
		}
	}
	return versions, nil
}

// drop removes the documents of those devices that are gone, and returns how many.
func (x *Indexer) drop(ctx context.Context, name string, keys []Key, versions map[Key]int64) (int, error) {
	states, err := x.states(ctx, keys)
	if err != nil {
		return 0, err
	}
	var writes []opensearch.Write
	for _, k := range keys {
		// A device that doesn't exist at all is one that a restored database has forgotten.
		if s, ok := states[k]; (!ok || s.Gone) && versions[k] > 0 {
			writes = append(writes, opensearch.Write{Index: name, ID: DocumentID(k), Version: max(s.Version, versions[k]+1)})
		}
	}
	if len(writes) == 0 {
		return 0, nil
	}
	return len(writes), errors.Join(x.os.Bulk(ctx, writes)...)
}

func (k Key) compare(other Key) int {
	return cmp.Or(cmp.Compare(k.OrgID, other.OrgID), cmp.Compare(k.DeviceID, other.DeviceID))
}

// standing is what's known of earlier comparisons.
type standing struct {
	since               time.Time // when somebody first thought of comparing
	requested, finished *time.Time
	queue               *time.Time // when the queue of triggers was made
	rounds              int        // how many in a row have found something
}

// soon reports whether the last comparison was in the same night, or so.
func (s standing) soon(now time.Time) bool {
	return s.finished != nil && !s.finished.After(now) && now.Sub(*s.finished) < oneNight
}

func (s standing) last() time.Time {
	if s.finished != nil {
		return *s.finished
	}
	return s.since
}

// due reports whether to compare now. made is when the queue of triggers was made. If that's another one than the last time, NATS
// has lost its data, and triggers with it.
func (s standing) due(now, made time.Time) bool {
	// It can be meant for later. If that's far off, the clock was ahead.
	if s.requested != nil && (now.After(*s.requested) || s.requested.Sub(now) > 2*forgotten) || s.queue != nil && !s.queue.Equal(made) {
		return true
	}
	since := now.Sub(s.last())
	return since < -time.Hour || since >= overdue || since >= usually && quietHour(now) // the first is after the clock was ahead
}

func (x *Indexer) standing(ctx context.Context, made time.Time) (s standing, err error) {
	if err := x.pool.QueryRow(ctx, `
		INSERT INTO search_comparison AS c (singleton, queue_made_at) VALUES (true, $1)
		ON CONFLICT (singleton) DO UPDATE SET queue_made_at = coalesce(c.queue_made_at, EXCLUDED.queue_made_at)
		RETURNING since, requested_at, finished_at, queue_made_at, rounds`, made).Scan(&s.since, &s.requested, &s.finished, &s.queue, &s.rounds); err != nil {
		return s, fmt.Errorf("indexer: reading when the index was last compared: %w", err)
	}
	return s, nil
}

// record writes down what a comparison found, fills in Again, has devices indexed again, and has people told. All of that happens or
// nothing. next is when to compare again, if that's soon: now if the index has to be built again, and later if it has to be seen
// whether the rest is right by then.
//
// A request that was made during this comparison stays. Comparing timestamps by order would keep one from a clock that was ahead,
// making the comparison run every minute.
func (x *Indexer) record(ctx context.Context, c *Comparison, lags map[Key]lag, s standing, made time.Time) (next *time.Time, err error) {
	err = pgx.BeginFunc(ctx, x.pool, func(tx pgx.Tx) error {
		now := time.Now().UTC().Truncate(time.Microsecond)
		round := 0
		if next = nil; len(lags) > 0 {
			if round = 1; s.soon(now) {
				round += s.rounds
			}
			if later := now.Add(forgotten); c.Ahead > 0 {
				next = &now
			} else if round < rounds {
				next = &later
			}
		}
		var keys []Key
		if c.Ahead == 0 { // or else it's about the backup, and not about single devices
			keys = slices.SortedFunc(maps.Keys(lags), Key.compare)
		}
		// Of one that somebody has deleted, nothing is kept.
		orgs, ids := split(keys)
		rows, _ := tx.Query(ctx, `SELECT d.org_id, d.device_id FROM devices d JOIN unnest($1::text[], $2::text[]) n (org_id, device_id) USING (org_id, device_id)
			ORDER BY d.org_id COLLATE "C", d.device_id COLLATE "C" FOR KEY SHARE OF d`, orgs, ids)
		keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Key])
		if err != nil {
			return err
		}
		orgs, ids = split(keys)
		// The next comparison of the same night only shows that they've been put right. If they differ again the next night, that counts.
		if !s.soon(now) {
			if _, err := tx.Exec(ctx, `DELETE FROM search_differences WHERE (org_id, device_id) NOT IN (SELECT * FROM unnest($1::text[], $2::text[]))`, orgs, ids); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO search_differences (org_id, device_id, since) SELECT *, $3 FROM unnest($1::text[], $2::text[]) ON CONFLICT DO NOTHING`,
			orgs, ids, now); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM search_differences JOIN unnest($1::text[], $2::text[]) n (org_id, device_id) USING (org_id, device_id)
			WHERE since <= $3`, orgs, ids, now.Add(-usually)).Scan(&c.Again); err != nil {
			return err
		}
		if err := x.trigger(ctx, tx, slices.DeleteFunc(keys, func(k Key) bool { return lags[k] == extra })); err != nil {
			return err
		}
		var told string
		if err := tx.QueryRow(ctx, `
			UPDATE search_comparison SET finished_at = $1, devices = $2, missing = $3, old = $4, extra = $5, ahead = $6, again = $7, queue_made_at = $8,
				requested_at = CASE WHEN requested_at IS DISTINCT FROM $9 THEN requested_at ELSE $10 END, rounds = $11
			RETURNING told`, now, c.Devices, c.Missing, c.Old, c.Extra, c.Ahead, c.Again, made, s.requested, next, round).Scan(&told); err != nil {
			return err
		}
		switch {
		case c.worthTelling() && told == "":
			return x.tell(ctx, tx, now, differs, c, "", time.Time{})
		case len(lags) == 0 && told != "":
			return x.tell(ctx, tx, now, "", nil, "", time.Time{})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("indexer: writing down what differs: %w", err)
	}
	return next, nil
}

// trigger has devices indexed again. It leaves out those whose trigger was put aside because it kept bringing down this program: it
// would do so again, and people have been told.
func (x *Indexer) trigger(ctx context.Context, tx pgx.Tx, keys []Key) error {
	subjects := make([]string, len(keys))
	for i, k := range keys {
		subjects[i] = wire.IndexSubject(k.OrgID, k.DeviceID)
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT subject FROM bus_set_aside WHERE stream = $1 AND subject = ANY($2)`, relay.StreamIndex, subjects)
	aside, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	b := &outbox.Batch{}
	for i, k := range keys {
		if !slices.Contains(aside, subjects[i]) {
			b.IndexDevice(k.OrgID, k.DeviceID)
		}
	}
	return b.Write(ctx, tx)
}
