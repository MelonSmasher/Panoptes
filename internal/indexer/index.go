package indexer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

// index is one of the indices this program looks after.
type index struct {
	name   string
	number int
	// live means that searches use it, and target that writes go to it.
	live, target bool
	// format is the one it was created for.
	format string
	// unchecked means that it hasn't been checked for deleted devices since it was built.
	unchecked bool
}

// indices lists them, the newest first.
func (x *Indexer) indices(ctx context.Context) ([]index, error) {
	var found map[string]struct {
		Aliases  map[string]struct{} `json:"aliases"`
		Mappings struct {
			Meta struct {
				Format string `json:"format"`
			} `json:"_meta"`
		} `json:"mappings"`
		Settings struct {
			Index struct {
				KeepDeletes string `json:"gc_deletes"`
			} `json:"index"`
		} `json:"settings"`
	}
	path := "/" + x.cfg.Alias + "-v*?expand_wildcards=all"
	if err := x.os.Do(ctx, http.MethodGet, path, nil, &found); err != nil {
		return nil, err
	}
	var all []index
	for name, f := range found {
		n := x.number(name)
		if n == 0 {
			continue
		}
		_, live := f.Aliases[x.cfg.Alias]
		_, target := f.Aliases[x.writeAlias()]
		all = append(all, index{
			name: name, number: n, live: live, target: target,
			format: f.Mappings.Meta.Format, unchecked: f.Settings.Index.KeepDeletes == keepDeletesBuilding,
		})
	}
	slices.SortFunc(all, func(a, b index) int { return cmp.Compare(b.number, a.number) })
	return all, nil
}

// targets lists the indices that writes go to. There are two while a new one is being built,
// and none before the first one.
func (x *Indexer) targets(ctx context.Context) ([]string, error) {
	var found map[string]any
	err := x.os.Do(ctx, http.MethodGet, "/_alias/"+x.writeAlias(), nil, &found)
	if err != nil && !opensearch.NotFound(err) {
		return nil, err
	}
	var names []string
	for name := range found {
		if x.number(name) > 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// maintain makes sure that there's an index for this program, and removes old ones.
//
// It compares the index's format with its own only until it has found or built the right one.
// While an upgrade replaces one process after another, an old one would otherwise undo what
// a new one has built.
func (x *Indexer) maintain(ctx context.Context) {
	upgrade, failures, waiting := true, 0, false
	for ctx.Err() == nil {
		ok, err := x.ensure(ctx, upgrade)
		pause := x.cfg.Check
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			failures++
			pause = x.backoff(failures)
			x.log.WarnContext(ctx, "looking after the search index failed", "error", err, "retry_in", pause)
		case !ok:
			failures, pause = 0, min(x.cfg.Check, 5*x.cfg.RetryMin)
			if !waiting {
				x.log.InfoContext(ctx, "another process is building the search index")
			}
		default:
			failures, upgrade = 0, false
			x.step("ensured")
		}
		waiting = err == nil && !ok
		wait(ctx, pause, x.missing)
	}
}

// ensure makes sure that there's a complete index, which has this program's format if
// upgrade is set. It returns false if another process is working on that.
func (x *Indexer) ensure(ctx context.Context, upgrade bool) (bool, error) {
	good := func(all []index) *index {
		for i := range all {
			if all[i].live && all[i].target && (!upgrade || all[i].format == x.format) {
				return &all[i]
			}
		}
		return nil
	}
	all, err := x.indices(ctx)
	if err != nil {
		return false, err
	}
	extra := func(i index) bool { return i.target && !i.live }
	if g := good(all); g != nil && !g.unchecked && !slices.ContainsFunc(all, extra) {
		return true, x.clean(ctx, all)
	}
	lock, err := x.tryLock(ctx)
	if lock == nil || err != nil {
		return false, err
	}
	defer lock.Release(ctx)
	// Nobody else is building now. Whatever isn't finished was left behind.
	if all, err = x.indices(ctx); err != nil {
		return false, err
	}
	for i := range all {
		if extra(all[i]) {
			x.log.WarnContext(ctx, "giving up a search index that was never finished", "index", all[i].name)
			if err := x.move(ctx, action("remove", all[i].name, x.writeAlias())); err != nil {
				return false, err
			}
			all[i].target = false
		}
	}
	if g := good(all); g != nil {
		if g.unchecked {
			return true, x.finish(ctx, g.name)
		}
		return true, nil
	}
	return true, x.build(ctx, lock, all)
}

// clean removes indices that have been out of use for a while.
func (x *Indexer) clean(ctx context.Context, all []index) error {
	now := time.Now()
	unused := map[string]time.Time{}
	var problems []error
	for _, i := range all {
		if i.live || i.target {
			continue
		}
		since, seen := x.unused[i.name]
		if !seen {
			since = now
		}
		unused[i.name] = since
		if now.Sub(since) < x.cfg.Grace {
			continue
		}
		err := x.os.Do(ctx, http.MethodDelete, "/"+i.name, nil, nil)
		if err != nil && !opensearch.NotFound(err) {
			problems = append(problems, err)
			continue
		}
		x.log.InfoContext(ctx, "removed an old search index", "index", i.name)
		delete(unused, i.name)
	}
	x.unused = unused
	return errors.Join(problems...)
}

func action(verb, index, alias string) hostindex.Object {
	args := hostindex.Object{"index": index, "alias": alias}
	if verb == "remove" {
		args["must_exist"] = true // or else the whole request fails
	}
	return hostindex.Object{verb: args}
}

// move changes aliases, all in one step.
func (x *Indexer) move(ctx context.Context, actions ...hostindex.Object) error {
	return x.os.Do(ctx, http.MethodPost, "/_aliases", hostindex.Object{"actions": actions}, nil)
}

// lockClass is the first half of the advisory lock for building an index. The second is a
// hash of the alias.
const lockClass int32 = 0x696e6478

// tryLock takes the lock for building an index. It returns nil if another process has it.
func (x *Indexer) tryLock(ctx context.Context) (*db.Lock, error) {
	lock, err := db.TryLock(ctx, x.pool, "$1, hashtext($2)", lockClass, x.cfg.Alias)
	if err != nil {
		return nil, fmt.Errorf("indexer: the lock for building an index: %w", err)
	}
	return lock, nil
}

// build makes a new index and moves searches over to it.
func (x *Indexer) build(ctx context.Context, lock *db.Lock, all []index) error {
	next := 1
	if len(all) > 0 {
		next = all[0].number + 1
	}
	name := x.cfg.Alias + "-v" + strconv.Itoa(next)
	log := x.log.With("index", name, "format", x.format)
	log.InfoContext(ctx, "building a search index")
	started := time.Now()

	body := x.body()
	body["mappings"].(hostindex.Object)["_meta"] = hostindex.Object{"format": x.format}
	body["aliases"] = hostindex.Object{x.writeAlias(): hostindex.Object{}}
	var created struct {
		Ready bool `json:"shards_acknowledged"`
	}
	if err := x.os.Do(ctx, http.MethodPut, "/"+name, body, &created); err != nil {
		return err
	}
	if !created.Ready {
		return fmt.Errorf("indexer: OpenSearch hasn't found room for %s", name)
	}
	x.step("created")

	devices, err := x.copy(ctx, lock, name)
	if err != nil {
		return err
	}
	x.step("copied")
	if err := x.os.Do(ctx, http.MethodPost, "/"+name+"/_refresh", nil, nil); err != nil {
		return err
	}
	if err := x.swap(ctx, lock, name); err != nil {
		return err
	}
	x.step("swapped")
	log.InfoContext(ctx, "built a search index", "devices", devices, "took", time.Since(started).Round(time.Millisecond))

	return x.finish(ctx, name)
}

// copy writes every device to a new index.
func (x *Indexer) copy(ctx context.Context, lock *db.Lock, name string) (int, error) {
	total := 0
	for after := (Key{}); ; {
		// Without the lock, another process has already given this index up.
		if err := lock.Held(ctx); err != nil {
			return total, err
		}
		var page []Device
		if err := x.patiently(ctx, "reading devices", func() (err error) {
			page, err = x.src.Page(ctx, after, x.cfg.Page)
			return err
		}); err != nil {
			return total, err
		}
		if len(page) == 0 {
			return total, nil
		}
		x.step("read")
		total += len(page)
		after = page[len(page)-1].Key
		if err := x.patiently(ctx, "copying devices", func() error {
			failed := x.store(ctx, []string{name}, page)
			page = slices.DeleteFunc(page, func(d Device) bool { return failed[d.Key] == nil })
			for _, err := range failed {
				return fmt.Errorf("%d devices: %w", len(failed), err)
			}
			return nil
		}); err != nil {
			return total, err
		}
	}
}

// patiently tries something a few times, for as long as an ordinary restart of Postgres or
// OpenSearch takes.
func (x *Indexer) patiently(ctx context.Context, what string, do func() error) error {
	const tries = 8
	for n := 1; ; n++ {
		err := do()
		if err == nil || ctx.Err() != nil {
			return err
		}
		if n == tries {
			return fmt.Errorf("indexer: %s: %w", what, err)
		}
		pause := x.backoff(n)
		x.log.WarnContext(ctx, what+" failed", "error", err, "retry_in", pause)
		wait(ctx, pause, nil)
	}
}

// swap points searches to a new index, and stops writing to the one before it.
func (x *Indexer) swap(ctx context.Context, lock *db.Lock, name string) error {
	if err := lock.Held(ctx); err != nil {
		return err
	}
	all, err := x.indices(ctx)
	if err != nil {
		return err
	}
	intact := false
	actions := []hostindex.Object{action("add", name, x.cfg.Alias)}
	for _, i := range all {
		if i.name == name {
			// If it was deleted meanwhile, the next write made a new one that has neither the
			// mapping nor the first devices.
			intact = i.target && i.format == x.format
			continue
		}
		if i.live {
			actions = append(actions, action("remove", i.name, x.cfg.Alias))
		}
		if i.target {
			actions = append(actions, action("remove", i.name, x.writeAlias()))
		}
	}
	if !intact {
		return fmt.Errorf("indexer: %s isn't the index it was when it was created", name)
	}
	return x.move(ctx, actions...)
}

// finish removes devices from a new index that were deleted while it was being built.
// Nothing that's still under way can bring them back: the last copy was written before this.
//
// Changing the setting is what marks the index as checked. Until then, ensure calls this
// again, whatever happened to the process that built it.
func (x *Indexer) finish(ctx context.Context, name string) error {
	if err := x.patiently(ctx, "checking for deleted devices", func() error { return x.recheck(ctx, name) }); err != nil {
		return err
	}
	settings := hostindex.Object{"index.gc_deletes": keepDeletes}
	return x.patiently(ctx, "changing the index's settings", func() error {
		return x.os.Do(ctx, http.MethodPut, "/"+name+"/_settings", settings, nil)
	})
}

// recheck compares every document in an index with the source, and deletes the ones whose
// device is gone.
func (x *Indexer) recheck(ctx context.Context, name string) error {
	if err := x.os.Do(ctx, http.MethodPost, "/"+name+"/_refresh", nil, nil); err != nil {
		return err
	}
	const keep = "2m" // for one page
	var page struct {
		ScrollID string `json:"_scroll_id"`
		Hits     struct {
			Hits []struct {
				ID      string `json:"_id"`
				Version int64  `json:"_version"`
			} `json:"hits"`
		} `json:"hits"`
	}
	err := x.os.Do(ctx, http.MethodPost, "/"+name+"/_search?scroll="+keep, hostindex.Object{
		"size": 1000, "_source": false, "version": true, "sort": []string{"_doc"},
	}, &page)
	defer func() {
		if page.ScrollID != "" {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = x.os.Do(ctx, http.MethodDelete, "/_search/scroll", hostindex.Object{"scroll_id": page.ScrollID}, nil)
		}
	}()
	deleted := 0
	for err == nil && len(page.Hits.Hits) > 0 {
		versions := map[Key]int64{}
		var keys []Key
		for _, h := range page.Hits.Hits {
			k, ok := parseDocumentID(h.ID)
			if !ok {
				return fmt.Errorf("indexer: %s has a document %q, which no indexer made", name, h.ID)
			}
			keys, versions[k] = append(keys, k), h.Version
		}
		states, err := x.src.States(ctx, keys)
		if err != nil {
			return err
		}
		current := map[Key]State{}
		for _, s := range states {
			current[s.Key] = s
		}
		var writes []opensearch.Write
		for _, k := range keys {
			// A device that doesn't exist at all is one that a restored database has forgotten.
			if s, ok := current[k]; !ok || s.Gone {
				writes = append(writes, opensearch.Write{Index: name, ID: DocumentID(k), Version: max(s.Version, versions[k]+1)})
			}
		}
		if len(writes) > 0 {
			if err := errors.Join(x.os.Bulk(ctx, writes)...); err != nil {
				return err
			}
			deleted += len(writes)
		}
		id := page.ScrollID
		page.Hits.Hits = nil // or else decoding would write over the old ones
		if err := x.os.Do(ctx, http.MethodPost, "/_search/scroll", hostindex.Object{"scroll": keep, "scroll_id": id}, &page); err != nil {
			return err
		}
	}
	if deleted > 0 {
		x.log.InfoContext(ctx, "removed deleted devices from the new search index", "index", name, "devices", deleted)
	}
	return err
}
