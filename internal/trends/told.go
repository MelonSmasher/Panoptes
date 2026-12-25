package trends

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

const (
	// askAtOnce is how many devices one answer of the index has.
	askAtOnce = 5000
	// slow is how long the index can be behind before somebody should hear of it.
	slow = 30 * time.Minute
)

// told is what the index was told of by the time that a day was over. It's all that's remembered from one
// look to the next. Whatever else there is to know is looked up anew each time, so the order in which things
// happen in between doesn't matter.
type told struct {
	day Day
	// first has the devices that weren't gone at the first look, with their versions then.
	first map[string]int64
	// into has those that were merged since, and the one that each is part of now. from is the version that
	// this one had when that was noticed, so with everything that the other one had.
	into  map[string]string
	from  map[string]int64
	since time.Time
	said  bool
}

// standing is what Postgres says about a device.
type standing struct {
	version int64
	gone    bool // merged or retired
	// into is the one that it's part of, if it was merged. That one isn't merged itself.
	into string
	// refused is the last version that OpenSearch refused for good. Searches don't find the device as it is,
	// and people see that on its page, so nobody waits for it.
	refused int64
}

// indexed reports whether searches find everything that the index was told of when yesterday was over, and
// everybody had told of it, and nobody who's gone. If it was down, it gets to hear of the devices one after
// the other, in no certain order, while others go on being seen.
//
// So this asks about each device. A number can't tell: whoever turned up since midnight would stand in for
// somebody who's missing. Every change to a device gives it another version, in the transaction that also
// tells the index, and the index has that version.
func (c *Counter) indexed(ctx context.Context, org string, now time.Time) (bool, error) {
	if c.Search == nil {
		return false, nil // whoever counts says so
	}
	ctx, cancel := context.WithTimeout(ctx, countTime)
	defer cancel()
	// The index comes first. Then Postgres knows of everything that the index could have heard of.
	found, err := c.documents(ctx, org)
	if err != nil {
		return false, err
	}
	t := c.told[org]
	if t == nil || t.day != DayOf(now)-1 {
		t = &told{day: DayOf(now) - 1, since: now}
	}
	devices, err := c.standings(ctx, org, t.first, found)
	if err != nil {
		return false, err
	}
	behind := t.look(found, devices)
	if c.told == nil {
		c.told = map[string]*told{}
	}
	c.told[org] = t
	if len(behind) > 0 && !t.said && now.Sub(t.since) >= slow {
		t.said = true
		c.Log.WarnContext(ctx, "the search index is behind, so yesterday's searches can't be counted for the last time yet", "organization", org,
			"devices", len(behind), "such_as", slices.Min(behind))
	}
	return len(behind) == 0, nil
}

// look compares what searches find with what they should, and returns the devices that keep the day open.
// found has the version of each document. devices has whoever isn't gone, and on top of that everybody in
// found and in t.first.
//
// Two things have to be so. Nobody who's gone is found. And everybody who was there at the first look is
// found, at least as they were then, or whoever they're part of by now is, with what they had. Nobody has to
// be there who's new since then. So this ends, however much is going on.
func (t *told) look(found map[string]int64, devices map[string]standing) (behind []string) {
	if t.first == nil {
		t.first, t.into, t.from = map[string]int64{}, map[string]string{}, map[string]int64{}
		for id, d := range devices {
			if !d.gone {
				t.first[id] = d.version
			}
		}
	}
	for id := range found {
		if d, known := devices[id]; !known || d.gone { // unknown after an older backup was restored
			behind = append(behind, id)
		}
	}
	for id := range t.first {
		if into := devices[id].into; into != "" && t.into[id] != into {
			t.into[id], t.from[into] = into, max(t.from[into], devices[into].version)
		}
	}
	for id, version := range t.first {
		if into := t.into[id]; into != "" {
			id, version = into, 0
		}
		version = max(version, t.from[id])
		d := devices[id]
		if d.gone || d.refused >= version {
			continue
		}
		if is, ok := found[id]; !ok || is < version {
			behind = append(behind, id)
		}
	}
	return behind
}

// documents returns the devices that searches find, with their versions. That's as many as there are, and
// not as many as there have ever been: devices are never removed from Postgres.
func (c *Counter) documents(ctx context.Context, org string) (map[string]int64, error) {
	body := hostindex.Object{
		"size": askAtOnce, "_source": false, "version": true, "track_total_hits": false, "query": hostindex.Object{"term": hostindex.Object{"org_id": org}},
		"sort": []hostindex.Object{{"_id": "asc"}}, // which never changes, so nobody is left out or comes twice
	}
	path := "/" + cmp.Or(c.Index, indexer.Alias) + "/_search?allow_partial_search_results=false&filter_path=hits.hits._id,hits.hits._version"
	found := map[string]int64{}
	for {
		var answer struct {
			Hits struct {
				Hits []struct {
					ID      string `json:"_id"`
					Version int64  `json:"_version"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := c.Search.Do(ctx, http.MethodPost, path, body, &answer); err != nil {
			return nil, fmt.Errorf("trends: looking at who's in the index: %w", err)
		}
		hits := answer.Hits.Hits
		for _, h := range hits {
			found[strings.TrimPrefix(h.ID, indexer.DocumentID(indexer.Key{OrgID: org}))] = h.Version
		}
		if len(hits) < askAtOnce {
			return found, nil
		}
		body["search_after"] = []string{hits[len(hits)-1].ID}
	}
}

// standings returns what Postgres says about everybody who isn't gone, about these others, and about whoever
// those are part of, all as of one moment.
func (c *Counter) standings(ctx context.Context, org string, others ...map[string]int64) (map[string]standing, error) {
	devices := map[string]standing{}
	read := func(q db.Querier, condition string, args ...any) error {
		rows, _ := q.Query(ctx, `
			SELECT d.device_id, d.version, d.status IN ('merged', 'retired'), coalesce(a.new_device_id, ''), coalesce(g.version, 0)
			FROM devices d LEFT JOIN device_aliases a ON a.org_id = d.org_id AND a.old_device_id = d.device_id AND d.status = 'merged'
			LEFT JOIN search_gaps g ON g.org_id = d.org_id AND g.device_id = d.device_id AND g.lacks = 'all'
			WHERE d.org_id = $1 AND `+condition, append([]any{org}, args...)...)
		var id string
		var s standing
		if _, err := pgx.ForEachRow(rows, []any{&id, &s.version, &s.gone, &s.into, &s.refused}, func() error { devices[id] = s; return nil }); err != nil {
			return fmt.Errorf("trends: looking at what the index was told: %w", err)
		}
		return nil
	}
	err := pgx.BeginTxFunc(ctx, c.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := read(tx, `d.status NOT IN ('merged', 'retired')`); err != nil {
			return err
		}
		more := func(ids map[string]bool) error {
			if len(ids) == 0 {
				return nil
			}
			return read(tx, `d.device_id = ANY ($2)`, slices.Collect(maps.Keys(ids)))
		}
		gone, into := map[string]bool{}, map[string]bool{}
		for _, some := range others {
			for id := range some {
				if _, ok := devices[id]; !ok {
					gone[id] = true
				}
			}
		}
		if err := more(gone); err != nil {
			return err
		}
		for id := range gone {
			if to := devices[id].into; to != "" {
				if _, ok := devices[to]; !ok {
					into[to] = true // it's retired
				}
			}
		}
		return more(into)
	})
	if err != nil {
		return nil, fmt.Errorf("trends: %w", err)
	}
	return devices, nil
}
