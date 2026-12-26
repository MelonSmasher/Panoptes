//go:build integration

package indexer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

// comparing is a rig whose devices are in Postgres, d0001 and so on, all at version 5.
type comparing struct {
	*rig
	x *Indexer
}

func newComparing(t *testing.T, devices int) *comparing {
	t.Helper()
	c := &comparing{rig: newRig(t)}
	exec(t, c.db.App, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(t, c.db.App, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || lpad(i::text, 4, '0'), 5, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, $1::integer) i`, devices)
	c.x = c.another()
	if ok, err := c.x.ensure(t.Context(), true); !ok || err != nil {
		t.Fatalf("building the index: %v, %v", ok, err)
	}
	return c
}

// another is one more indexer. It does nothing by itself.
func (c *comparing) another() *Indexer {
	c.t.Helper()
	cfg := quick
	cfg.Alias, cfg.Settle, cfg.Pause = c.alias, 10*time.Millisecond, time.Millisecond
	x, err := New(NewPostgres(c.db.App), c.db.App, c.client(c.gate), c.nc, cfg, slog.New(slog.NewTextHandler(c.t.Output(), nil)))
	if err != nil {
		c.t.Fatal(err)
	}
	return x
}

// remove deletes documents. OpenSearch remembers that.
func (c *comparing) remove(ids ...string) {
	c.t.Helper()
	for _, id := range ids {
		if err := c.os.Do(c.t.Context(), http.MethodDelete, "/"+c.alias+"/_doc/acme."+id, nil, nil); err != nil {
			c.t.Fatal(err)
		}
	}
}

// lose has documents disappear as with a disk, so that nothing remembers them.
func (c *comparing) lose(ids ...string) {
	c.t.Helper()
	if err := c.os.Do(c.t.Context(), http.MethodPut, "/"+c.alias+"/_settings", map[string]string{"index.gc_deletes": "0s"}, nil); err != nil {
		c.t.Fatal(err)
	}
	c.remove(ids...)
	time.Sleep(500 * time.Millisecond) // its clock for this isn't finer than 200 ms
	c.refreshed()
}

// refreshed has searches see what's been written.
func (c *comparing) refreshed() {
	c.t.Helper()
	if err := c.os.Do(c.t.Context(), http.MethodPost, "/"+c.alias+"/_refresh", nil, nil); err != nil {
		c.t.Fatal(err)
	}
}

// compared has the index compared now, and returns how many were missing, old, extra, ahead and had differed before.
func (c *comparing) compared() string {
	c.t.Helper()
	if err := AskToCompare(c.t.Context(), c.db.App); err != nil {
		c.t.Fatal(err)
	}
	if err := c.x.look(c.t.Context()); err != nil {
		c.t.Fatal(err)
	}
	return c.last()
}

// again has it compared again, which was meant for later.
func (c *comparing) again() string {
	c.t.Helper()
	exec(c.t, c.db.App, `UPDATE search_comparison SET requested_at = now() - interval '1 minute' WHERE requested_at IS NOT NULL`)
	if err := c.x.look(c.t.Context()); err != nil {
		c.t.Fatal(err)
	}
	return c.last()
}

// tomorrow makes it a day later.
func (c *comparing) tomorrow() {
	c.t.Helper()
	exec(c.t, c.db.App, `UPDATE search_differences SET since = since - interval '1 day'`)
	exec(c.t, c.db.App, `UPDATE search_comparison SET finished_at = finished_at - interval '1 day'`)
}

// triggers takes the devices out of the outbox that are to be indexed again.
func (c *comparing) triggers() (keys []Key) {
	c.t.Helper()
	rows, _ := c.db.App.Query(c.t.Context(), `DELETE FROM outbox WHERE subject LIKE 'idx.%' RETURNING split_part(subject, '.', 2), split_part(subject, '.', 3)`)
	keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Key])
	if err != nil {
		c.t.Fatal(err)
	}
	slices.SortFunc(keys, Key.compare)
	return slices.Compact(keys)
}

// indexed has them indexed, as happens within seconds.
func (c *comparing) indexed() {
	c.t.Helper()
	keys := c.triggers()
	if len(keys) == 0 {
		c.t.Error("nothing is to be indexed again")
		return
	}
	if failed, err := c.another().refresh(c.t.Context(), keys); err != nil || len(failed) > 0 {
		c.t.Fatal(failed, err)
	}
}

func (c *comparing) last() (s string) {
	c.t.Helper()
	if err := c.db.App.QueryRow(c.t.Context(), `SELECT concat_ws(' ', missing, old, extra, ahead, again) || CASE WHEN finished_at IS NULL THEN ', never' ELSE '' END
		|| CASE WHEN requested_at IS NOT NULL THEN ', to do' ELSE '' END FROM search_comparison`).Scan(&s); err != nil {
		c.t.Fatal(err)
	}
	return s
}

// right checks that the index has what the database has.
func (c *comparing) right() {
	c.t.Helper()
	rows, _ := c.db.App.Query(c.t.Context(), `SELECT device_id, version FROM devices WHERE status <> 'retired'`)
	want := map[string]int64{}
	var id string
	var version int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &version}, func() error { want[id] = version; return nil }); err != nil {
		c.t.Fatal(err)
	}
	docs, err := c.documents(c.alias)
	if err != nil {
		c.t.Fatal(err)
	}
	got := map[string]int64{}
	for id, d := range docs {
		got[id] = d.Version
	}
	if diff := cmp.Diff(want, got); diff != "" {
		c.t.Errorf("the index doesn't have what the database has (-want +got):\n%.3000s", diff)
	}
}

// told returns what people have heard.
func (c *comparing) told(want ...string) {
	c.t.Helper()
	rows, _ := c.db.App.Query(c.t.Context(), `SELECT event FROM events ORDER BY occurred_at, event_id`)
	raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		c.t.Fatal(err)
	}
	var got []string
	for _, raw := range raws {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(raw, ev); err != nil {
			c.t.Fatal(err)
		}
		switch s := ev.GetSearchUnreliable(); {
		case ev.GetSearchReliable() != nil:
			got = append(got, "reliable")
		case s.GetProblem() != "":
			got = append(got, s.GetProblem())
		default:
			got = append(got, fmt.Sprint("wrong: ", s.GetMissing(), " ", s.GetOld(), " ", s.GetExtra(), " of ", s.GetDevices(), ", again ", s.GetAgain()))
		}
	}
	if !slices.Equal(got, want) {
		c.t.Errorf("people heard %q, want %q", got, want)
	}
	var published int
	if err := c.db.App.QueryRow(c.t.Context(), `SELECT count(*) FROM outbox WHERE subject LIKE 'evt.acme.search.%'`).Scan(&published); err != nil || published != len(want) {
		c.t.Errorf("%d events are published, %v, want %d", published, err, len(want))
	}
}

func TestIntegrationComparing(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 1000)
	if got := c.compared(); got != "0 0 0 0 0" {
		t.Errorf("a new index differs: %s", got)
	}
	c.lose("d0001", "d0002", "d0003", "d0004", "d0005", "d0006", "d0007", "d0008", "d0009", "d0010")
	exec(t, c.db.App, `UPDATE devices SET version = 6 WHERE device_id BETWEEN 'd0011' AND 'd0020'`)
	exec(t, c.db.App, `UPDATE devices SET version = 6, status = 'retired' WHERE device_id BETWEEN 'd0021' AND 'd0023'`)
	var writes []opensearch.Write
	for i := range 7 {
		k := Key{"acme", fmt.Sprint("unknown", i)}
		doc, err := Project(Device{State: State{Key: k, Version: 9}}).encode()
		if err != nil {
			t.Fatal(err)
		}
		writes = append(writes, opensearch.Write{Index: c.alias, ID: DocumentID(k), Version: 9, Doc: doc})
	}
	if err := errors.Join(c.os.Bulk(t.Context(), writes)...); err != nil {
		t.Fatal(err)
	}
	c.refreshed()
	const all = `SELECT md5(string_agg(d.xmin::text || d::text, ',' ORDER BY device_id)) FROM devices d`
	sum := func() (s string) {
		if err := c.db.App.QueryRow(t.Context(), all).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := sum()
	if got := c.compared(); got != "10 10 10 0 0, to do" {
		t.Errorf("found %s", got)
	}
	c.indexed()
	c.right()
	if sum() != before {
		t.Error("it changed devices in the database")
	}
	c.told("wrong: 10 10 10 of 997, again 0")
	if got := c.compared(); got != "0 0 0 0 0" {
		t.Errorf("afterwards: %s", got)
	}
	c.told("wrong: 10 10 10 of 997, again 0", "reliable")
}

// A few that differ are put right without a word, unless it's the same ones the next day.
func TestIntegrationComparingAgain(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.lose("d0001", "d0002")
	if got := c.compared(); got != "2 0 0 0 0, to do" {
		t.Errorf("the first day: %s", got)
	}
	c.indexed()
	c.tomorrow()
	c.lose("d0003")
	if got := c.compared(); got != "1 0 0 0 0, to do" {
		t.Errorf("another one the next day: %s", got)
	}
	c.indexed()
	if got := c.again(); got != "0 0 0 0 0" {
		t.Errorf("an hour later: %s", got)
	}
	c.told()
	c.tomorrow()
	c.lose("d0003", "d0004")
	if got := c.compared(); got != "2 0 0 0 1, to do" {
		t.Errorf("the same one the day after: %s", got)
	}
	c.indexed()
	c.told("wrong: 2 0 0 of 100, again 1")
	c.tomorrow()
	c.lose("d0003")
	c.compared()
	c.indexed()
	c.told("wrong: 2 0 0 of 100, again 1") // which they know
	c.right()
}

// choking is a source that fails if it's asked for one device, whatever else it's asked for.
type choking struct {
	Source
	on string
}

func (s choking) Devices(ctx context.Context, keys []Key) ([]Device, error) {
	if slices.ContainsFunc(keys, func(k Key) bool { return k.DeviceID == s.on }) {
		return nil, errors.New("a test")
	}
	return s.Source.Devices(ctx, keys)
}

// A device that can't be indexed costs only itself. If its trigger was put aside because it brings down this program, it's left alone.
func TestIntegrationComparingWithOneBadDevice(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 150)
	var lost []string
	for i := range 100 {
		lost = append(lost, fmt.Sprintf("d%04d", i+1))
	}
	c.lose(lost...)
	good := c.x.src
	c.x.src = choking{good, "d0050"}
	if got := c.compared(); got != "100 0 0 0 0, to do" {
		t.Errorf("found %s", got)
	}
	ctx, stop := context.WithCancel(t.Context())
	var g sync.WaitGroup
	g.Go(func() { c.x.consume(ctx) })
	for _, k := range c.triggers() {
		c.trigger(k)
	}
	c.eventually("all others are there", func() bool {
		docs, err := c.documents(c.alias)
		_, bad := docs["d0050"]
		return err == nil && len(docs) == 149 && !bad
	})
	stop()
	g.Wait()
	if got := c.again(); got != "1 0 0 0 0, to do" {
		t.Errorf("an hour later: %s", got)
	}
	if got := c.triggers(); !slices.Equal(got, []Key{{"acme", "d0050"}}) {
		t.Errorf("then it indexes %v", got)
	}

	exec(t, c.db.App, `INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data) VALUES ('acme', 'IDX', 1, now(), 'idx.acme.d0050', '', 3, '')`)
	if got := c.again(); got != "1 0 0 0 0" {
		t.Errorf("the third time, it goes on: %s", got)
	}
	if got := c.triggers(); len(got) > 0 {
		t.Errorf("it brings this program down again: %v", got)
	}
	c.told("wrong: 100 0 0 of 150, again 0") // and not that all is well

	exec(t, c.db.App, `DELETE FROM bus_set_aside`)
	c.x.src = good
	c.tomorrow()
	c.compared()
	c.indexed()
	c.right()
	if got := c.again(); got != "0 0 0 0 0" {
		t.Errorf("once it can be indexed: %s", got)
	}
	c.told("wrong: 100 0 0 of 150, again 0", "reliable")
}

// OpenSearch refuses a document for a while after it was deleted, without an error that could be told from a late trigger's.
func TestIntegrationComparingWhatWasJustDeleted(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.remove("d0001")
	if got := c.compared(); got != "1 0 0 0 0, to do" {
		t.Errorf("found %s", got)
	}
	c.indexed()
	var soon bool
	if err := c.db.App.QueryRow(t.Context(), `SELECT requested_at BETWEEN now() + interval '1 hour' AND now() + interval '70 minutes' FROM search_comparison`).Scan(&soon); err != nil || !soon {
		t.Errorf("it isn't compared again in about an hour: %v", err)
	}
	if err := c.x.look(t.Context()); err != nil || c.last() != "1 0 0 0 0, to do" {
		t.Errorf("it doesn't wait for that: %s, %v", c.last(), err)
	}
	c.lose() // nothing more, but it forgets
	if got := c.again(); got != "1 0 0 0 0, to do" {
		t.Errorf("an hour later: %s", got)
	}
	c.indexed()
	c.right()
	if got := c.again(); got != "0 0 0 0 0" {
		t.Errorf("two hours later: %s", got)
	}
	c.told()

	// A retry scheduled before the clock was set back is due now, just once.
	exec(t, c.db.App, `UPDATE search_comparison SET requested_at = now() + interval '1 day'`)
	if err := c.x.look(t.Context()); err != nil || c.last() != "0 0 0 0 0" {
		t.Errorf("after the clock was set back: %s, %v", c.last(), err)
	}
}

// Somebody who asks during a comparison still gets a fresh look afterwards.
func TestIntegrationComparingOnRequest(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 1)
	c.x.step = func(at string) {
		if at == "looked" {
			if err := AskToCompare(t.Context(), c.db.App); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := c.compared(); got != "0 0 0 0 0, to do" {
		t.Errorf("the new request was lost: %s", got)
	}
	c.x.step = func(string) {}
	if err := c.x.look(t.Context()); err != nil || c.last() != "0 0 0 0 0" {
		t.Errorf("after the second look: %s, %v", c.last(), err)
	}
}

// Whatever changes meanwhile isn't wrong. It's only on its way.
func TestIntegrationComparingWhileThingsChange(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.lose("d0001")
	exec(t, c.db.App, `UPDATE devices SET version = 6 WHERE device_id IN ('d0002', 'd0003')`)
	c.x.step = func(at string) {
		if at != "looked" {
			return
		}
		if _, err := c.another().refresh(t.Context(), []Key{{"acme", "d0002"}, {"acme", "d0003"}}); err != nil {
			t.Error(err)
		}
		exec(t, c.db.App, `UPDATE devices SET version = 7 WHERE device_id IN ('d0003', 'd0004')`)
	}
	if got := c.compared(); got != "1 0 0 0 0, to do" {
		t.Errorf("found %s", got)
	}

	// While there's much to catch up with, it waits. But not forever.
	exec(t, c.db.App, `INSERT INTO outbox (id, org_id, subject, latest_only, shard, payload, created_at) VALUES ('1', 'acme', 'idx.acme.d0004', true, 1, '', now() - interval '3 minutes')`)
	if err := AskToCompare(t.Context(), c.db.App); err != nil {
		t.Fatal(err)
	}
	if err := c.x.look(t.Context()); !errors.Is(err, errBehind) {
		t.Errorf("while triggers wait: %v", err)
	}
	exec(t, c.db.App, `UPDATE search_comparison SET finished_at = finished_at - interval '49 hours'`)
	if err := c.x.look(t.Context()); err != nil {
		t.Errorf("after two days: %v", err)
	}
}

func TestIntegrationComparingWithoutOpenSearchHalfway(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.lose("d0001", "d0002")
	exec(t, c.db.App, `UPDATE devices SET version = 6, status = 'retired' WHERE device_id = 'd0003'`)
	if err := AskToCompare(t.Context(), c.db.App); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"looked", "recorded"} {
		c.x.step = func(is string) {
			if is == at {
				c.shut.Store(true)
			}
		}
		if err := c.x.look(t.Context()); err == nil {
			t.Fatalf("%s: it doesn't notice that OpenSearch is away", at)
		}
		c.shut.Store(false)
		want := map[string]string{"looked": "0 0 0 0 0, never, to do", "recorded": "2 0 1 0 0, to do"}[at]
		if got := c.last(); got != want {
			t.Errorf("%s: it says %s, want %s", at, got, want)
		}
	}
	c.x.step = func(string) {}
	c.indexed()
	if got := c.again(); got != "0 0 1 0 0, to do" {
		t.Errorf("later: %s", got)
	}
	c.right()
	if got := c.again(); got != "0 0 0 0 0" {
		t.Errorf("in the end: %s", got)
	}
	c.told()
}

func TestIntegrationTwoCompareAtOnce(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.lose("d0001")
	if err := AskToCompare(t.Context(), c.db.App); err != nil {
		t.Fatal(err)
	}
	var times atomic.Int32
	var g sync.WaitGroup
	for range 2 {
		x := c.another()
		x.step = func(at string) {
			if at == "recorded" {
				times.Add(1)
			}
		}
		g.Go(func() {
			if err := x.look(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	g.Wait()
	if n := times.Load(); n != 1 {
		t.Errorf("it was compared %d times", n)
	}
	c.indexed()
	c.right()
}

// Whoever loses the lock stops, because another process has started over.
func TestIntegrationComparingWithoutTheLock(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.lose("d0001")
	if err := AskToCompare(t.Context(), c.db.App); err != nil {
		t.Fatal(err)
	}
	c.x.step = func(at string) {
		switch at {
		case "looked":
			c.killLockHolder(compareClass)
			if err := c.another().look(t.Context()); err != nil {
				t.Errorf("the other process: %v", err)
			}
			c.indexed()
		case "recorded":
			t.Error("it goes on without the lock")
		}
	}
	if err := c.x.look(t.Context()); err == nil {
		t.Error("it doesn't notice that the lock is gone")
	}
	if got := c.last(); got != "1 0 0 0 0, to do" {
		t.Errorf("what the other one found is gone: %s", got)
	}
	c.right()
}

// OpenSearch refuses older versions than it has, so nothing else helps after an old backup.
func TestIntegrationComparingAfterABackup(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	exec(t, c.db.App, `UPDATE devices SET version = 3 WHERE device_id > 'd0050'`)
	if got := c.compared(); got != "0 0 0 50 0" {
		t.Errorf("found %s", got)
	}
	c.right()
	if live, targets, _ := c.names(c.x); !slices.Equal(live, []int{2}) || !slices.Equal(targets, []int{2}) {
		t.Errorf("live %v, targets %v", live, targets)
	}
	c.told()
	if got := c.compared(); got != "0 0 0 0 0" {
		t.Errorf("afterwards: %s", got)
	}
}

// If the index can't be built again, that's still to be done, and nobody hears that it was.
func TestIntegrationComparingAfterABackupWithoutRoom(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 100)
	c.lose("d0001", "d0002", "d0003", "d0004", "d0005", "d0006", "d0007", "d0008", "d0009", "d0010", "d0011", "d0012", "d0013", "d0014", "d0015", "d0016", "d0017", "d0018", "d0019", "d0020", "d0021")
	c.compared()
	c.triggers() // which don't come
	exec(t, c.db.App, `UPDATE devices SET version = 3 WHERE device_id > 'd0050'`)
	built := func() (yes bool) {
		t.Helper()
		if err := c.db.App.QueryRow(t.Context(), `SELECT coalesce(rebuilt_at >= finished_at, false) FROM search_comparison`).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	c.x.step = func(at string) {
		if at == "created" {
			c.shut.Store(true)
		}
	}
	for range 2 {
		if err := AskToCompare(t.Context(), c.db.App); err != nil {
			t.Fatal(err)
		}
		if err := c.x.look(t.Context()); err == nil {
			t.Error("it doesn't say that the index couldn't be built")
		}
		if got := c.last(); got != "21 0 0 50 0, to do" || built() {
			t.Errorf("without room: %s, built %t", got, built())
		}
		c.shut.Store(false)
		// maintain gives up what wasn't finished.
		if ok, err := c.another().ensure(t.Context(), true); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	c.x.step = func(string) {}
	if err := c.x.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !built() {
		t.Error("nothing says that it was built")
	}
	c.right()
	c.told("wrong: 21 0 0 of 100, again 0")
	if got := c.again(); got != "0 0 0 0 0" {
		t.Errorf("afterwards: %s", got)
	}
	c.told("wrong: 21 0 0 of 100, again 0", "reliable")
}

func TestIntegrationSearchesDoNotWork(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 10)
	look := func() {
		t.Helper()
		if err := c.x.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	later := func() {
		exec(t, c.db.App, `UPDATE search_comparison SET away_since = away_since - interval '61 minutes'`)
	}
	look()
	c.shut.Store(true)
	look()
	c.told()
	later()
	look()
	look()
	c.told(NoAnswer)
	c.shut.Store(false)
	look()
	c.told(NoAnswer, "reliable")
	if err := c.os.Do(t.Context(), http.MethodDelete, "/"+c.alias+"-v1", nil, nil); err != nil {
		t.Fatal(err)
	}
	look()
	later()
	look()
	c.told(NoAnswer, "reliable", NoIndex)
	if ok, err := c.x.ensure(t.Context(), true); !ok || err != nil {
		t.Fatal(ok, err)
	}
	look()
	c.told(NoAnswer, "reliable", NoIndex, "reliable")
}

// An index whose data is gone is still in the list of indices.
func TestIntegrationSearchesOfARedIndex(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 10)
	do := func(method, path string, body any) {
		t.Helper()
		if err := c.os.Do(t.Context(), method, path, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	look := func() {
		t.Helper()
		if err := c.x.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	red := func() bool {
		t.Helper()
		var health struct{ Status string }
		if err := c.os.Do(t.Context(), http.MethodGet, "/_cluster/health/"+c.alias+"-v1", nil, &health); err != nil {
			t.Fatal(err)
		}
		return health.Status == "red"
	}
	// OpenSearch gives a shard that it has a place in any case, but not a new one. So this is an index that nobody can read.
	name := "/" + c.alias + "-v1"
	do(http.MethodDelete, name, nil)
	body := c.x.body()
	body["mappings"].(hostindex.Object)["_meta"] = hostindex.Object{"format": c.x.format}
	body["aliases"] = hostindex.Object{c.x.writeAlias(): hostindex.Object{}, c.alias: hostindex.Object{}}
	settings := body["settings"].(hostindex.Object)
	settings["index.gc_deletes"], settings["index.routing.allocation.require._name"] = keepDeletes, "nobody"
	do(http.MethodPut, name+"?wait_for_active_shards=0", body)
	if !red() {
		t.Fatal("the index isn't red")
	}
	look()
	exec(t, c.db.App, `UPDATE search_comparison SET away_since = away_since - interval '61 minutes'`)
	look()
	c.told(NoSearch)

	// It can be read again, but has nothing in it.
	do(http.MethodPut, name+"/_settings", map[string]any{"index.routing.allocation.require._name": nil})
	c.eventually("the index has its place", func() bool { return !red() })
	look()
	c.told(NoSearch)
	if got := c.last(); got != "10 0 0 0 0, to do" {
		t.Errorf("afterwards: %s", got)
	}
	c.indexed()
	if got := c.again(); got != "0 0 0 0 0" {
		t.Errorf("an hour later: %s", got)
	}
	c.told(NoSearch, "reliable")
	c.right()
}

// All is well again only once a comparison has found nothing.
func TestIntegrationWhenAllIsWellAgain(t *testing.T) {
	t.Parallel()
	c := newComparing(t, 500)
	var lost []string
	for i := range 30 {
		lost = append(lost, fmt.Sprintf("d%04d", i+1))
	}
	c.lose(lost...)
	c.compared()
	many := "wrong: 30 0 0 of 500, again 0"
	c.told(many)
	look := func() {
		t.Helper()
		if err := c.x.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{many}
	for range 2 { // which are two outages, and not one
		c.shut.Store(true)
		look()
		exec(t, c.db.App, `UPDATE search_comparison SET away_since = away_since - interval '61 minutes'`)
		look()
		want = append(want, NoAnswer)
		c.told(want...)
		c.shut.Store(false)
		look()
		c.told(want...)
	}
	c.indexed()
	c.tomorrow()
	c.lose("d0040") // a single one, which nobody would hear of
	if got := c.compared(); got != "1 0 0 0 0, to do" {
		t.Errorf("the next night: %s", got)
	}
	c.told(want...)
	c.indexed()
	c.again()
	c.told(append(want, "reliable")...)
	c.right()
}
