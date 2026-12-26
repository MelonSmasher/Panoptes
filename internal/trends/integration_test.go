//go:build integration

package trends

import (
	"bytes"
	"cmp"
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/query/stored"
)

// world is the organization "acme" with the sites hq and lab, and a clock that only moves when a
// test moves it.
type world struct {
	t       *testing.T
	pool    *pgxpool.Pool
	vulns   *pgxpool.Pool
	owner   *pgxpool.Pool
	c       *Counter
	now     time.Time
	day     Day
	devices int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	d := dbtest.New(t)
	w := &world{t: t, pool: d.App, vulns: d.Vulndata(t), owner: d.Owner(t), day: mustDay("2026-12-22")}
	w.now = w.day.Start().Add(15 * time.Hour)
	w.c = &Counter{Pool: w.pool, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return w.now }}
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'Main Office', 'lan'), ('acme', 'lab', 'Lab', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'lab', 'West', 'lan')`)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.pool.Exec(w.t.Context(), sql, args...); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
}

// withIndex gives the world an index of its own.
func (w *world) withIndex() *world {
	w.t.Helper()
	address := os.Getenv("PANOPTES_TEST_OS")
	if address == "" {
		w.t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	client, err := opensearch.New(opensearch.Config{URLs: []string{address}})
	if err != nil {
		w.t.Fatal(err)
	}
	name := strings.ToLower(cmp.Or(os.Getenv("PANOPTES_TEST_PREFIX"), "panoptes_test") + "_trends_" + crand.Text())
	body := hostindex.Index(query.Default(), indexer.Phase)
	settings := body["settings"].(hostindex.Object)
	settings["index.number_of_shards"], settings["index.number_of_replicas"] = 1, 0
	w.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := client.Do(ctx, http.MethodDelete, "/"+name, nil, nil); err != nil {
			w.t.Errorf("removing the test's index: %v", err)
		}
	})
	if err := client.Do(w.t.Context(), http.MethodPut, "/"+name, body, nil); err != nil {
		w.t.Fatal(err)
	}
	w.c.Search, w.c.Index = client, name
	return w
}

// index brings the search index up to date with the inventory, the way that the indexer does. With IDs, it
// only gets to these devices. Whatever a test has changed about them counts as a change.
func (w *world) index(ids ...string) {
	w.t.Helper()
	rows, _ := w.pool.Query(w.t.Context(), `WITH d AS (UPDATE devices SET version = version + 1 WHERE $1::text[] IS NULL OR device_id = ANY ($1) RETURNING org_id, device_id) SELECT * FROM d ORDER BY 1, 2`, ids)
	keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[indexer.Key])
	if err != nil {
		w.t.Fatal(err)
	}
	if len(keys) == 0 {
		return
	}
	list, err := indexer.NewPostgres(w.pool).Devices(w.t.Context(), keys)
	if err != nil {
		w.t.Fatal(err)
	}
	var writes []opensearch.Write
	for _, d := range list {
		doc, err := json.Marshal(indexer.Project(d))
		if err != nil {
			w.t.Fatal(err)
		}
		write := opensearch.Write{Index: w.c.Index, ID: indexer.DocumentID(d.Key), Version: d.Version, Doc: doc}
		if d.Gone {
			write.Doc = nil
		}
		writes = append(writes, write)
	}
	for i, err := range w.c.Search.Bulk(w.t.Context(), writes) {
		if err != nil && !opensearch.NotFound(err) {
			w.t.Fatalf("%s: %v", writes[i].ID, err)
		}
	}
	if err := w.c.Search.Do(w.t.Context(), http.MethodPost, "/"+w.c.Index+"/_refresh", nil, nil); err != nil {
		w.t.Fatal(err)
	}
}

// device adds a device to hq that was seen from one moment to another.
func (w *world) device(first, last time.Time) (id string) { return w.arrives(first, last, true) }

// arrives is device, for one that was maybe there when somebody first looked, and so isn't news.
func (w *world) arrives(first, last time.Time, news bool) (id string) {
	w.t.Helper()
	w.devices++
	id = fmt.Sprintf("d%03d", w.devices)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, 'hq', $2, $2, $3, $3)`, id, first, last)
	w.exec(`INSERT INTO device_days (org_id, day, device_id) SELECT DISTINCT 'acme', at::date, $1 FROM unnest($2::date[]) at`, id, []time.Time{first.UTC(), last.UTC()})
	w.arrival(id, first, news)
	return id
}

// arrival has somebody told that a device arrived.
func (w *world) arrival(id string, at time.Time, news bool) {
	w.t.Helper()
	w.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', 'arrival of ' || $1::text, $2, 'device.new', $1, $3, '')`, id, at, !news)
}

// sees has a device seen, or everyone if there's no ID, the way that ingest writes it down.
func (w *world) sees(id string, at time.Time) {
	w.t.Helper()
	w.exec(`WITH d AS (UPDATE devices SET version = version + 1, last_seen = greatest(last_seen, $2), indexed_last_seen = greatest(last_seen, $2), first_seen = least(first_seen, $2) WHERE $1 IN ('', device_id) RETURNING org_id, device_id)
		INSERT INTO device_days (org_id, day, device_id) SELECT org_id, $3::date, device_id FROM d ON CONFLICT DO NOTHING`, id, at, at.UTC())
}

// hears has an eye tell of everything up to a moment.
func (w *world) hears(eye string, until time.Time) {
	w.t.Helper()
	w.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key) VALUES ('acme', $1, 'U' || rpad(upper($1), 55, 'A'), 'X' || rpad(upper($1), 55, 'A')) ON CONFLICT DO NOTHING`, eye)
	w.exec(`INSERT INTO eye_reception (org_id, eye_id, last_received, heard_since, heard_until) VALUES ('acme', $1, $2, $3, $3)
		ON CONFLICT (org_id, eye_id) DO UPDATE SET last_received = $2, heard_until = $3`, eye, w.now, until)
}

// search saves a search, and track has it counted, too.
func (w *world) search(id, text string) {
	w.t.Helper()
	q := query.Parse(text, query.Options{Phase: indexer.Phase})
	if err := q.Err(); err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', $1, $1, $2, $2, true)
		ON CONFLICT (org_id, search_id) DO UPDATE SET normalized = $2`, id, q.Normalized)
}

func (w *world) track(id, text string, filters ...string) {
	w.t.Helper()
	w.search(id, text)
	if err := pgx.BeginFunc(w.t.Context(), w.pool, func(tx pgx.Tx) error { return Track(w.t.Context(), tx, "acme", id, filters, w.now) }); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) look() {
	w.t.Helper()
	if err := w.c.Look(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

// says writes out the days of a series, such as "2026-12-22: active 1, stale 2". A day that isn't
// complete has a tilde, and one with outages an exclamation mark.
func (w *world) says(days []Counted, err error) string {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
	var lines []string
	for i := range days {
		d := &days[i]
		line := d.Day.String()[8:]
		if !d.At.IsZero() && !d.Complete {
			line += "~"
		}
		if len(d.Outages) > 0 {
			line += "!"
		}
		line += ":"
		values := d.Values()
		slices.Sort(values)
		for _, v := range values {
			n, _ := d.Devices(v)
			line += fmt.Sprintf(" %s=%d", v, n)
		}
		if d.At.IsZero() {
			line += " -"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, ", ")
}

func (w *world) series(id string, from, until Day) string {
	w.t.Helper()
	return w.says(Read(w.t.Context(), w.pool, "acme", id, from, until))
}

func TestIntegrationDays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	want := func(what, series, want string) {
		t.Helper()
		if got := w.series(series, w.day-1, w.day+4); got != want {
			t.Errorf("%s, %s: got  %s\nwant %s", what, series, got, want)
		}
	}
	long := w.now.Add(-100 * 24 * time.Hour)
	always := w.device(long, w.now)
	w.device(long, w.day.Start())                                    // gone before anyone looked, but it was there today
	w.device(long, w.day.Start().Add(-time.Nanosecond*1000))         // and this one only until yesterday
	w.device(long, (w.day - goneAfter).Start().Add(time.Hour))       // the last time was a week ago
	w.device(long, (w.day - goneAfter - 1).Start().Add(2*time.Hour)) // and here, a day more
	w.device(w.day.Start().Add(time.Hour), w.now)                    // new
	w.look()
	want("the first look", "status", "21: -, 22~: active=3 stale=3, 23: -, 24: -, 25: -, 26: -")
	want("the first look", "changes", "21: -, 22~: baseline=0 gone=1 new=1, 23: -, 24: -, 25: -, 26: -")

	// Not every minute, but every hour.
	w.now = w.now.Add(59 * time.Minute)
	w.device(w.now, w.now)
	w.look()
	want("before the hour is over", "status", "21: -, 22~: active=3 stale=3, 23: -, 24: -, 25: -, 26: -")
	w.now = w.now.Add(time.Minute)
	w.look()
	want("after an hour", "status", "21: -, 22~: active=4 stale=3, 23: -, 24: -, 25: -, 26: -")

	// The last look at a day is right after it. What's new by then is no part of it.
	late := w.day.Start().Add(23*time.Hour + 59*time.Minute)
	w.device(late, late)
	w.now = (w.day + 1).Start().Add(settle)
	w.device(w.now, w.now)
	w.sees(always, w.now) // it's still there
	w.look()
	want("after midnight", "status", "21: -, 22: active=5 stale=3, 23~: active=2 stale=7, 24: -, 25: -, 26: -")
	want("after midnight", "changes", "21: -, 22: baseline=0 gone=1 new=3, 23~: baseline=0 gone=0 new=1, 24: -, 25: -, 26: -")

	// Whatever happens later, that day is done.
	w.sees("", w.now)
	w.now = w.now.Add(time.Hour)
	w.look()
	want("an hour later", "status", "21: -, 22: active=5 stale=3, 23~: active=9 stale=0, 24: -, 25: -, 26: -")

	// Nobody counts for a day and a half. The day that was cut short says so, and the next has nothing.
	w.now = (w.day + 3).Start().Add(13 * time.Hour)
	w.look()
	want("after a break", "status", "21: -, 22: active=5 stale=3, 23~: active=9 stale=0, 24: -, 25~: stale=9, 26: -")
	span, _, err := Spans(t.Context(), w.pool, "acme")
	if err != nil || span == nil || *span != (Span{w.day, w.day + 3}) {
		t.Errorf("the numbers go from %+v, %v", span, err)
	}

	// Old numbers go.
	w.now = w.now.Add(24 * time.Hour)
	w.c.Kept = 2 * 24 * time.Hour
	w.look()
	want("the next day", "status", "21: -, 22: -, 23: -, 24: -, 25~: stale=9, 26~: stale=9")
}

// Somebody who comes back right after midnight wasn't there the day before, and somebody who was there
// on both days was.
func TestIntegrationBackAfterMidnight(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	monday := w.day.Start().Add(-10 * time.Hour)
	away := w.device(monday.AddDate(0, 0, -50), monday)
	always := w.device(monday.AddDate(0, 0, -50), monday)
	w.sees(always, w.now)
	merged, into := w.device(monday, w.now), w.device(monday, monday)
	w.look()

	midnight := (w.day + 1).Start()
	for _, id := range []string{away, always, into} {
		w.sees(id, midnight.Add(2*time.Minute))
	}
	w.exec(`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, merged, into)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, merged, into, midnight)
	// One that's retired by then was still there.
	old := w.device(w.now, w.now)
	w.exec(`UPDATE devices SET status = 'retired', status_at = $2 WHERE device_id = $1`, old, midnight.Add(time.Minute))
	w.now = midnight.Add(settle)
	w.look()
	if got, want := w.series("status", w.day, w.day+1), "22: active=3 stale=1, 23~: active=3 stale=0"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A day isn't over before the server knows all that the eyes had to say about it.
func TestIntegrationWaitsForTheEyes(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	w.track("s", "last_seen:<30d")
	want := func(what, want string) {
		t.Helper()
		if got := w.series("status", w.day, w.day); got != want {
			t.Errorf("%s: got  %s\nwant %s", what, got, want)
		}
		if got, want := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)), strings.NewReplacer(" stale=0", "", "active", "devices").Replace(want); got != want {
			t.Errorf("%s, the search: got  %s\nwant %s", what, got, want)
		}
	}
	midnight := (w.day + 1).Start()
	at := func(d time.Duration) { w.now = midnight.Add(d); w.index(); w.look() }
	w.device(w.now, w.now)
	w.hears("east", w.now)
	w.hears("west", w.now)
	at(-time.Hour)
	// The server was down until now, and has yet to read what the eyes have kept.
	at(settle)
	want("before the eyes have told", "22~: active=1 stale=0")
	w.device(midnight.Add(-time.Minute), midnight.Add(-time.Minute))
	w.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', 'west', $1, $1, NULL)`, w.now)
	w.hears("east", midnight.Add(time.Minute)) // a sweep from before midnight could still come
	at(settle + time.Minute)
	want("when one has only just begun with the next day", "22~: active=1 stale=0")
	w.exec(`DELETE FROM eye_outages`)
	w.hears("east", midnight.Add(settle))
	at(settle + 2*time.Minute)
	want("after one of them has", "22~: active=1 stale=0")
	w.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at) VALUES ('acme', 'west', $1, $1)`, w.now)
	at(settle + 3*time.Minute)
	want("once the other one is known to be offline", "22: active=2 stale=0")

	// The next day, an eye stays behind until it's too late.
	w.exec(`UPDATE eye_outages SET ended_at = $1`, w.now)
	w.day, midnight = w.day+1, midnight.AddDate(0, 0, 1)
	w.hears("west", midnight.Add(-time.Hour))
	w.hears("east", midnight.Add(time.Hour))
	w.sees("", midnight.Add(-2*time.Hour))
	at(-time.Minute)
	at(settle)
	at(late)
	want("when it's too late", "23~!: active=2 stale=0")
	w.hears("west", midnight.Add(late))
	at(late + time.Minute)
	want("when it's too late", "23~!: active=2 stale=0")

	// Nobody waits for an eye that has been shut out.
	w.day, midnight = w.day+1, midnight.AddDate(0, 0, 1)
	w.sees("", midnight.Add(-2*time.Hour))
	at(-time.Minute)
	w.hears("east", midnight.Add(settle))
	w.exec(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'west'`)
	at(settle)
	want("without the one that was shut out", "24: active=2 stale=0")
}

// An eye that was offline tells what it has seen once it's back, days later if need be.
func TestIntegrationLateEvidence(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	midnight := (w.day + 1).Start()
	at := func(d time.Duration) { w.now = midnight.Add(d); w.look() }
	long := w.now.AddDate(0, 0, -100)
	away := w.device(long, (w.day - goneAfter + 1).Start())
	found := w.device(long, w.now)
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '00:00:5e:00:53:01', $1, 'Example Corp')`, away)
	at(-time.Hour)
	at(settle)
	at(24 * time.Hour)
	at(24*time.Hour + settle)
	want := func(what, series, want string) {
		t.Helper()
		if got := w.series(series, w.day, w.day+2); got != want {
			t.Errorf("%s, %s: got  %s\nwant %s", what, series, got, want)
		}
	}
	want("at first", "status", "22: active=1 stale=1, 23: stale=2, 24~: stale=2")
	want("at first", "changes", "22: baseline=0 gone=0, 23: baseline=0 gone=1, 24~: baseline=0 gone=0")

	w.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', '192.0.2.10', 1)`)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', 'b', 'lan', '192.0.2.10', $1, 1, $2, $2, '30 minutes')`, found, long)
	w.service(found, "192.0.2.10", "tcp", 443, 1, "nginx", nil, long, w.now)
	w.sees(away, midnight.Add(-time.Hour))
	fresh := w.device(midnight.Add(time.Hour), midnight.Add(time.Hour))
	at(24*time.Hour + settle + time.Minute)
	want("before the next hour", "status", "22: active=1 stale=1, 23: stale=2, 24~: stale=2")
	at(26 * time.Hour)
	want("once it has told", "status", "22: active=2 stale=0, 23: active=1 stale=2, 24~: stale=3")
	want("once it has told", "changes", "22: baseline=0 gone=0, 23: baseline=0 gone=0 new=1, 24~: baseline=0 gone=0")
	want("once it has told", "vendor", "22: =1 Example Corp=1, 23: =1, 24~:")
	want("what nobody can tell any more", "port", "22:, 23:, 24~:")

	// A day that was cut short gets those numbers too, but it isn't complete.
	w.sees(fresh, midnight.Add(47*time.Hour))
	at(60 * time.Hour)
	if got, want := w.series("status", w.day+2, w.day+3), "24~: active=1 stale=2, 25~: stale=3"; got != want {
		t.Errorf("a day that was cut short: got  %s\nwant %s", got, want)
	}

	// After that, ingest forgets the days.
	at((lookBack + 3) * 24 * time.Hour)
	before := w.series("status", w.day, w.day+2)
	w.exec(`DELETE FROM device_days`)
	at((lookBack+3)*24*time.Hour + time.Hour)
	if got := w.series("status", w.day, w.day+2); got != before {
		t.Errorf("without the days: got  %s\nwant %s", got, before)
	}
}

func TestIntegrationOutages(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	at := func(day Day, hour float64) time.Time {
		return day.Start().Add(time.Duration(hour * float64(time.Hour)))
	}
	outage := func(eye string, from time.Time, until any) {
		w.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', $1, $2::timestamptz, $2::timestamptz + interval '10 minutes', $3)`, eye, from, until)
	}
	outage("east", at(w.day-1, 22), at(w.day, 1.5))
	outage("east", at(w.day, 3), at(w.day, 4))
	outage("west", at(w.day, 14), nil)
	outage("west", at(w.day-3, 1), at(w.day-2, 3)) // long over
	w.look()
	list, err := Read(t.Context(), w.pool, "acme", "vendor", w.day-1, w.day)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Outage{{"east", "hq", 150}, {"west", "lab", 60}}; !slices.Equal(list[1].Outages, want) || len(list[0].Outages) != 0 {
		t.Errorf("the outages are %+v, want %+v today", list, want)
	}
	w.now = (w.day + 1).Start().Add(settle)
	w.look()
	if list, err = Read(t.Context(), w.pool, "acme", "vendor", w.day, w.day+1); err != nil {
		t.Fatal(err)
	}
	if len(list[0].Outages) != 2 || list[0].Outages[1].Minutes != 600 || len(list[1].Outages) != 1 || list[1].Outages[0].Minutes != 5 {
		t.Errorf("after midnight, the outages are %+v", list)
	}
}

func TestIntegrationSearches(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	search := w.search
	track := func(id string, filters ...string) error {
		t.Helper()
		return pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error { return Track(t.Context(), tx, "acme", id, filters, w.now) })
	}
	want := func(what, filter, want string) {
		t.Helper()
		if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", filter, w.day-1, w.day+2)); got != want {
			t.Errorf("%s, by %q: got  %s\nwant %s", what, filter, got, want)
		}
	}
	w.device(w.now, w.now)
	other := w.device(w.now, w.now)
	w.exec(`UPDATE devices SET site_id = 'lab' WHERE device_id = $1`, other)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('other', 'x', 1, 'mac', 'active', $1, false, $1, $1, $1)`, w.now)
	w.index()
	search("s", "status:active last_seen:<30d")
	w.look()
	want("before anyone asks", "", "21: -, 22: -, 23: -, 24: -")
	if err := track("s", "site"); err != nil {
		t.Fatal(err)
	}
	w.look()
	want("the first look", "", "21: -, 22~: devices=2, 23: -, 24: -")
	want("the first look", "site", "21: -, 22~: Lab=1 Main Office=1, 23: -, 24: -")

	// Another filter doesn't wait for an hour. The one that's there stays, with its numbers, until
	// somebody drops it.
	w.now = w.now.Add(time.Minute)
	if err := track("s", "vendor", "status"); err != nil {
		t.Fatal(err)
	}
	w.look()
	want("with other filters", "status", "21: -, 22~: active=2, 23: -, 24: -")
	want("with other filters", "vendor", "21: -, 22~:, 23: -, 24: -")
	want("with other filters", "site", "21: -, 22~: Lab=1 Main Office=1, 23: -, 24: -")
	drop := func(filters ...string) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error { return Drop(t.Context(), tx, "acme", "s", filters) }); err != nil {
			t.Fatal(err)
		}
	}
	drop()
	drop("site", "unheard-of", "")
	want("without one", "site", "21: -, 22: -, 23: -, 24: -")
	want("without one", "status", "21: -, 22~: active=2, 23: -, 24: -")
	want("without one", "", "21: -, 22~: devices=2, 23: -, 24: -")
	if err := track("s", "type", "port", "tag", "product"); !errors.Is(err, ErrTooManyFilters) {
		t.Errorf("with six filters: %v", err)
	}
	var filters []string
	if err := w.pool.QueryRow(t.Context(), `SELECT filters FROM trend_searches WHERE search_id = 's'`).Scan(&filters); err != nil || !slices.Equal(filters, []string{"vendor", "status"}) {
		t.Errorf("it's broken down by %q, %v", filters, err)
	}

	// Without the index, the numbers wait, and what's from Postgres doesn't.
	index := w.c.Index
	w.c.Index += "_not_there"
	w.now = w.now.Add(time.Hour)
	w.device(w.now, w.now)
	if err := w.c.Look(t.Context()); !errors.Is(err, errNoIndex) {
		t.Errorf("without the index: %v", err)
	}
	if got := w.series("status", w.day, w.day); got != "22~: active=3 stale=0" {
		t.Errorf("without the index, Postgres says %s", got)
	}
	w.c.Index = index
	w.index()
	w.look()
	want("once it's back", "", "21: -, 22~: devices=3, 23: -, 24: -")

	// A filter that somebody asks for after midnight has nothing to say about yesterday.
	w.now = (w.day + 1).Start().Add(settle)
	if err := track("s", "status", "site"); err != nil {
		t.Fatal(err)
	}
	w.look()
	want("after midnight", "", "21: -, 22: devices=3, 23~: devices=3, 24: -")
	want("after midnight", "status", "21: -, 22: active=3, 23~: active=3, 24: -")
	want("after midnight", "site", "21: -, 22: -, 23~: Lab=1 Main Office=2, 24: -")

	// Another search starts over right away, and doesn't touch what the first one had.
	w.now = w.now.Add(time.Minute)
	search("s", "site:lab last_seen:<30d")
	w.look()
	want("another search", "", "21: -, 22: devices=3, 23~: devices=1, 24: -")
	w.now = (w.day + 2).Start().Add(settle)
	search("s", "site:hq last_seen:<30d") // it was changed before the last look at yesterday
	w.look()
	want("the third one", "", "21: -, 22: devices=3, 23: devices=1, 24~: devices=2")
	changes, err := Changes(t.Context(), w.pool, "acme", "s", w.day, w.day+2)
	if want := []Change{{w.day, "status:active last_seen:<30d"}, {w.day + 1, "site:lab last_seen:<30d"}, {w.day + 2, "site:hq last_seen:<30d"}}; err != nil || !slices.Equal(changes, want) {
		t.Errorf("it was %v, %v, want %v", changes, err, want)
	}
	if changed, err := Changed(t.Context(), w.pool, "acme", []string{"s"}, w.day+1, w.day+2); err != nil || len(changed) != 1 {
		t.Errorf("from the second day to the third, %v changed, %v", changed, err)
	}
	// One that's changed and changed back on the same day is what it was.
	w.exec(`UPDATE trend_search_queries SET normalized = 'site:lab last_seen:<30d' WHERE day = $1::date`, (w.day + 2).Start())
	if changes, err := Changes(t.Context(), w.pool, "acme", "s", w.day+1, w.day+2); err != nil || len(changes) != 1 || changes[0].Day != w.day+1 {
		t.Errorf("after changing it back, it was %v, %v", changes, err)
	}
	if changed, err := Changed(t.Context(), w.pool, "acme", []string{"s", "x"}, w.day+1, w.day+2); err != nil || len(changed) != 0 {
		t.Errorf("after changing it back, %v changed, %v", changed, err)
	}
	if changed, err := Changed(t.Context(), w.pool, "acme", []string{"s"}, w.day, w.day+2); err != nil || len(changed) != 1 {
		t.Errorf("from the first day to the third, %v changed, %v", changed, err)
	}
	w.exec(`UPDATE trend_search_queries SET normalized = 'site:hq last_seen:<30d' WHERE day = $1::date`, (w.day + 2).Start())
	if changes, err := Changes(t.Context(), w.pool, "acme", "s", w.day+5, w.day+9); err != nil || len(changes) != 1 || changes[0].Day != w.day+2 {
		t.Errorf("later, it's %v, %v", changes, err)
	}
	if _, spans, err := Spans(t.Context(), w.pool, "acme"); err != nil || spans["s"] != (Span{w.day, w.day + 2}) {
		t.Errorf("its numbers go from %v, %v", spans, err)
	}

	// One that's broken doesn't stop the others.
	search("t", "status:active")
	if err := track("t"); err != nil {
		t.Fatal(err)
	}
	w.exec(`UPDATE saved_searches SET normalized = 'nonsense:1' WHERE search_id = 's'`)
	if err := w.c.Look(t.Context()); err == nil || !strings.Contains(err.Error(), "search s") {
		t.Errorf("a search that's broken: %v", err)
	}
	if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "t", "", w.day+2, w.day+2)); got != "24~: devices=3" {
		t.Errorf("the other one says %s", got)
	}

	// Nothing is left of a search that nobody wants any more.
	untrack := func() (was bool) {
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) (err error) { was, err = Untrack(t.Context(), tx, "acme", "s"); return err }); err != nil {
			t.Fatal(err)
		}
		return was
	}
	if !untrack() || untrack() {
		t.Error("it was tracked, and then it wasn't")
	}
	w.exec(`DELETE FROM saved_searches WHERE search_id = 't'`)
	var left int
	if err := w.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM trend_searches) + (SELECT count(*) FROM trend_search_queries) + (SELECT count(*) FROM trend_search_counts)`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows are left, %v", left, err)
	}

	w.exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) SELECT 'acme', 'n' || i, 'n' || i, 'port:1', 'port:1', true FROM generate_series(1, $1::integer) i`, MaxTracked+1)
	for i := range MaxTracked {
		if err := track(fmt.Sprintf("n%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := track(fmt.Sprintf("n%d", MaxTracked+1)); !errors.Is(err, ErrTooMany) {
		t.Errorf("one too many: %v", err)
	}
	if err := track("n1", "port"); err != nil {
		t.Errorf("changing one of them: %v", err)
	}
}

// Yesterday's numbers are about the search and the devices of yesterday, whatever has happened to either
// by the time that they're counted for the last time.
func TestIntegrationSearchesAfterMidnight(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	want := func(what, id, filter, want string) {
		t.Helper()
		if got := w.says(ReadSearch(t.Context(), w.pool, "acme", id, filter, w.day, w.day+1)); got != want {
			t.Errorf("%s, %s by %q: got  %s\nwant %s", what, id, filter, got, want)
		}
	}
	w.device(w.now, w.now)
	w.exec(`UPDATE devices SET site_id = 'lab' WHERE device_id = $1`, w.device(w.now.AddDate(0, 0, -40), w.now))
	w.index()
	w.track("edited", "last_seen:<30d", "site")
	w.track("fresh", "first_seen:<24h")
	w.track("all", "site:hq,lab")
	w.look()

	midnight := (w.day + 1).Start()
	w.now = midnight.Add(2 * time.Minute)
	w.device(w.now, w.now)
	w.index()
	w.track("edited", "site:lab", "vendor") // before anyone has counted anything today
	w.look()
	want("right after midnight", "edited", "", "22~: devices=2, 23~: devices=1")
	w.now = midnight.Add(settle)
	for range 2 { // the first time, and whenever somebody looks again
		w.look()
		want("the last time", "edited", "", "22: devices=2, 23~: devices=1")
		want("the last time", "edited", "vendor", "22: -, 23~:")
		want("the last time", "fresh", "", "22: devices=1, 23~: devices=2")
		want("the last time", "all", "", "22: devices=2, 23~: devices=3")
		w.now = w.now.Add(time.Minute)
	}
}

// A search that the index can't answer says so, and doesn't keep the others from being counted. If the
// index doesn't work at all, that's nobody's fault.
func TestIntegrationSearchesThatDontWork(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	target, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, status := httputil.NewSingleHostReverseProxy(target), http.StatusBadRequest
	down := false
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil || down || strings.Contains(string(body), "toomuch") {
			http.Error(rw, `{"error": {"type": "x", "reason": "x"}}`, status)
			return
		}
		if strings.Contains(string(body), "tooslow") {
			// It ran out of time, and answers with what it has counted by then.
			rw.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rw, `{"timed_out": true, "hits": {"total": {"value": 1}}}`)
			return
		}
		req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		proxy.ServeHTTP(rw, req)
	}))
	t.Cleanup(server.Close)
	if w.c.Search, err = opensearch.New(opensearch.Config{URLs: []string{server.URL}}); err != nil {
		t.Fatal(err)
	}
	w.device(w.now, w.now)
	w.index()
	w.track("a", "site:toomuch")
	w.track("b", "site:hq")
	w.search("c", "site:hq")
	w.track("c", "site:hq")
	w.exec(`UPDATE saved_searches SET normalized = 'nonsense:1' WHERE search_id = 'c'`)
	w.track("d", "site:hq")
	w.track("e", "site:tooslow")
	problems := func() (list []string) {
		rows, _ := w.pool.Query(t.Context(), `SELECT search_id || ': ' || problem FROM trend_searches WHERE problem <> '' ORDER BY 1`)
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	counted := func(id string) string { return w.says(ReadSearch(t.Context(), w.pool, "acme", id, "", w.day, w.day)) }
	for _, status = range []int{http.StatusBadRequest, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		w.now = w.now.Add(time.Hour)
		if err := w.c.Look(t.Context()); err == nil || errors.Is(err, errNoIndex) || !strings.Contains(err.Error(), "search a") || !strings.Contains(err.Error(), "search c") {
			t.Errorf("with a status %d: %v", status, err)
		}
		if got := counted("a") + "; " + counted("b") + "; " + counted("d") + "; " + counted("e"); got != "22: -; 22~: devices=1; 22~: devices=1; 22: -" {
			t.Errorf("with a status %d, the numbers are %s", status, got)
		}
		if got := problems(); len(got) != 3 || got[0] != "a: the search index can't count what it finds" || !strings.HasPrefix(got[1], "c: it doesn't work any more: ") || got[2] != "e: it takes too long to count what it finds" {
			t.Errorf("with a status %d, the problems are %q", status, got)
		}
	}

	w.search("a", "site:lab")
	w.search("c", "site:lab")
	w.search("e", "site:lab")
	down, w.now = true, w.now.Add(time.Hour)
	if err := w.c.Look(t.Context()); !errors.Is(err, errNoIndex) || len(problems()) != 3 {
		t.Errorf("without an index: %v, and the problems are %q", err, problems())
	}
	down = false
	w.look()
	if got := problems(); len(got) != 0 || counted("a") != "22~: devices=0" {
		t.Errorf("once they're mended, the problems are %q, and the first one says %s", got, counted("a"))
	}
}

// The search index was down over midnight. Until it has caught up, it only knows what was there in the
// evening, and nobody may take that for the whole day.
func TestIntegrationWaitsForTheIndex(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	w.track("s", "last_seen:<30d")
	midnight := (w.day + 1).Start()
	want := func(what, want string) {
		t.Helper()
		if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)); got != want {
			t.Errorf("%s: got  %s\nwant %s", what, got, want)
		}
	}
	at := func(d time.Duration) { w.now = midnight.Add(d); w.look() }
	stays := w.device(w.now, w.now)
	comes := w.device(w.now, w.now)
	w.index()
	at(-4 * time.Hour)
	// From here on, nothing gets to the index.
	w.sees(stays, midnight.Add(-3*time.Hour))
	w.device(midnight.Add(-2*time.Hour), midnight.Add(-2*time.Hour))
	at(settle)
	want("while the index is behind", "22~: devices=2")
	if got := w.series("status", w.day, w.day); got != "22: active=3 stale=0" {
		t.Errorf("Postgres doesn't have to wait: %s", got)
	}
	// It has caught up with one of them.
	w.sees(comes, midnight.Add(-time.Hour))
	at(settle + 5*time.Minute)
	want("when there's even more", "22~: devices=2")
	w.index()
	at(settle + 6*time.Minute)
	want("once it has caught up", "22: devices=3")

	// The next day, it takes too long.
	w.day, midnight = w.day+1, midnight.AddDate(0, 0, 1)
	at(-time.Hour)
	w.device(midnight.Add(-30*time.Minute), midnight.Add(-30*time.Minute))
	at(settle)
	at(late)
	w.index()
	at(late + time.Minute)
	want("when it's too late", "23~: devices=3")

	// There's always something that the index has only just been told of. It doesn't have to be there for
	// ever new things, or the day would never end.
	w.day, midnight = w.day+1, midnight.AddDate(0, 0, 1)
	at(-time.Minute)
	w.index()
	news := func(d time.Duration) string { return w.device(midnight.Add(d), midnight.Add(d)) }
	first := news(settle - time.Minute)
	at(settle)
	want("while somebody new turns up", "24~: devices=4")
	news(settle + 30*time.Second)
	w.index(first)
	at(settle + time.Minute)
	want("once the first one is there, and not the next", "24: devices=4")
}

// Everything that was true in the index at 20:00 is still there, and it answers. But it takes no more changes,
// and at midnight, one device is missing in it. Whatever happens after that, yesterday isn't complete before
// that one is there.
func TestIntegrationOneIsMissingInTheIndex(t *testing.T) {
	t.Parallel()
	for what, after := range map[string]func(w *world, midnight time.Time, missing string){
		"nothing else happens": func(*world, time.Time, string) {},
		// By the time that anybody looks, everybody has been seen a moment ago.
		"the whole network is seen again": func(w *world, midnight time.Time, _ string) { w.sees("", midnight.Add(4*time.Minute)) },
		"it's seen again itself":          func(w *world, midnight time.Time, missing string) { w.sees(missing, midnight.Add(4*time.Minute)) },
		// These could stand in for the one that's missing, if anybody only counted.
		"others are new, and there": func(w *world, midnight time.Time, _ string) {
			for range 3 {
				w.index(w.device(midnight.Add(4*time.Minute), midnight.Add(4*time.Minute)))
			}
		},
		"others are seen again, and there": func(w *world, midnight time.Time, _ string) {
			for _, id := range []string{"d001", "d002"} {
				w.sees(id, midnight.Add(4*time.Minute))
				w.index(id)
			}
		},
		"another one has gone, and is still there": func(w *world, midnight time.Time, _ string) {
			w.exec(`UPDATE devices SET status = 'retired', status_at = $1, version = version + 1 WHERE device_id = 'd002'`, midnight.Add(-time.Hour))
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).withIndex()
			w.track("s", "last_seen:<30d")
			midnight := (w.day + 1).Start()
			at := func(d time.Duration) string {
				w.now = midnight.Add(d)
				w.look()
				return w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day))
			}
			for range 2 {
				w.device(w.now, w.now)
			}
			w.index()
			if got := at(-4 * time.Hour); got != "22~: devices=2" {
				t.Fatalf("at 20:00, there's %s", got)
			}
			missing := w.device(midnight.Add(-time.Hour), midnight.Add(-time.Hour))
			after(w, midnight, missing)
			for d := settle; d < settle+5*time.Minute; d += time.Minute {
				if got := at(d); got != "22~: devices=2" {
					t.Errorf("%v after midnight, there's %s", d, got)
				}
			}
			w.index()
			want := "22: devices=3"
			if what == "another one has gone, and is still there" {
				want = "22: devices=2" // the missing one, and not the one that has gone
			}
			if got := at(settle + 5*time.Minute); got != want {
				t.Errorf("once it's there, there's %s, want %s", got, want)
			}
		})
	}
}

// A hundred devices are in the index at 23:45. Then the indexer stalls, and ten more arrive. When the day is
// counted, some of the hundred have been seen again.
func TestIntegrationTenOfManyAreMissing(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	w.track("s", "last_seen:<30d")
	midnight := (w.day + 1).Start()
	at := func(d time.Duration, want string) {
		t.Helper()
		w.now = midnight.Add(d)
		w.look()
		if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)); got != want {
			t.Errorf("%v from midnight: got  %s\nwant %s", d, got, want)
		}
	}
	var old, ten []string
	for range 100 {
		old = append(old, w.device(midnight.Add(-15*time.Minute), midnight.Add(-15*time.Minute)))
	}
	w.index()
	at(-10*time.Minute, "22~: devices=100")
	for range 10 {
		ten = append(ten, w.device(midnight.Add(-5*time.Minute), midnight.Add(-5*time.Minute)))
	}
	for _, id := range old[:20] {
		w.sees(id, midnight.Add(4*time.Minute))
	}
	at(settle, "22~: devices=100")
	w.index(old[:20]...)
	at(settle+time.Minute, "22~: devices=100")
	w.index(ten[1:]...)
	at(settle+2*time.Minute, "22~: devices=100")
	w.index(ten[0])
	at(settle+3*time.Minute, "22: devices=110")
}

// Nobody is missing, but somebody who's part of another device by now is still there. That's one too many.
func TestIntegrationOneTooManyInTheIndex(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	w.track("s", "last_seen:<30d")
	w.device(w.now, w.now)
	double := w.device(w.now, w.now)
	w.index()
	w.look()
	w.exec(`UPDATE devices SET status = 'merged', status_at = $2, merged_into = 'd001', version = version + 1 WHERE device_id = $1`, double, w.now)
	w.now = (w.day + 1).Start().Add(settle)
	for _, want := range []string{"22~: devices=2", "22: devices=1"} {
		w.look()
		if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)); got != want {
			t.Errorf("there's %s, want %s", got, want)
		}
		w.index(double)
		w.now = w.now.Add(time.Minute)
	}
}

// Somebody left 16 days ago, or years ago. The index stood still for longer than that, and has heard of
// everything by now but this. Or it has somebody whom nobody knows any more, from before a restore.
func TestIntegrationLongGoneButStillFound(t *testing.T) {
	t.Parallel()
	for what, gone := range map[string]time.Duration{"16 days ago": 16 * 24 * time.Hour, "three years ago": 3 * 365 * 24 * time.Hour, "unheard of": 0} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).withIndex()
			w.track("s", "status:active,stale")
			w.device(w.now, w.now)
			left := w.now.Add(-gone)
			old := w.device(left, left)
			w.index()
			w.look()
			at := func(d time.Duration, want string) {
				t.Helper()
				w.now = (w.day + 1).Start().Add(d)
				w.look()
				if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)); got != want {
					t.Errorf("%v after midnight: got  %s\nwant %s", d, got, want)
				}
			}
			if gone == 0 {
				for _, table := range []string{"events", "device_days", "devices"} {
					if _, err := w.owner.Exec(t.Context(), `DELETE FROM `+table+` WHERE device_id = $1`, old); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				w.exec(`UPDATE devices SET status = 'retired', status_at = $2, version = version + 1 WHERE device_id = $1`, old, left)
			}
			at(settle, "22~: devices=2")
			at(settle+time.Minute, "22~: devices=2")
			if gone == 0 {
				if err := w.c.Search.Do(t.Context(), http.MethodDelete, "/"+w.c.Index+"/_doc/"+indexer.DocumentID(indexer.Key{OrgID: "acme", DeviceID: old})+"?refresh=true", nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			w.index()
			at(settle+2*time.Minute, "22: devices=1")
		})
	}
}

// OpenSearch refuses a device's document, for good. Searches don't find it, and its page says so. The day
// is over without it.
func TestIntegrationADocumentThatsRefused(t *testing.T) {
	t.Parallel()
	refuse := func(w *world, id string, behind int) {
		w.exec(`INSERT INTO search_gaps (org_id, device_id, version, lacks, services, since) SELECT 'acme', $1, version - $2, 'all', 0, $3 FROM devices WHERE device_id = $1 ON CONFLICT DO NOTHING`, id, behind, w.now)
	}
	for what, tt := range map[string]struct {
		first, then func(w *world, id string)
		want        [2]string // at the first look, and a minute later
	}{
		"before anybody looks": {func(w *world, id string) { refuse(w, id, 0) }, func(*world, string) {}, [2]string{"22: devices=1", "22: devices=1"}},
		"after the first look": {func(*world, string) {}, func(w *world, id string) { refuse(w, id, 0) }, [2]string{"22~: devices=1", "22: devices=1"}},
		// It has changed since, and nobody knows yet whether that's any better.
		"an older version": {func(w *world, id string) { refuse(w, id, 1) }, func(*world, string) {}, [2]string{"22~: devices=1", "22~: devices=1"}},
		"only its details": {func(w *world, id string) {
			w.exec(`INSERT INTO search_gaps (org_id, device_id, version, lacks, services, since) SELECT 'acme', $1, version, 'details', 0, $2 FROM devices WHERE device_id = $1`, id, w.now)
		}, func(*world, string) {}, [2]string{"22~: devices=1", "22~: devices=1"}},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).withIndex()
			w.track("s", "last_seen:<30d")
			w.device(w.now, w.now)
			w.index()
			w.look()
			id := w.device(w.now, w.now)
			w.sees(id, w.now)
			w.now = (w.day + 1).Start().Add(settle)
			tt.first(w, id)
			for i, want := range tt.want {
				w.look()
				if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)); got != want {
					t.Errorf("look %d: got  %s\nwant %s", i+1, got, want)
				}
				tt.then(w, id)
				w.now = w.now.Add(time.Minute)
			}
		})
	}
}

// d001 hasn't been seen for weeks, and turns out to be the same as d002, which was here yesterday. Whether the
// index had d002 by the first look or not, and whatever it hears of first: d001 has to be there with what they
// are together, and d002 mustn't. It's the same if there's a third one in between that nobody has looked at.
func TestIntegrationMergedBetweenTwoLooks(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct{ there, chain, newFirst bool }{
		"the old one goes first":                       {there: true},
		"the old one was never there":                  {},
		"the new one comes first":                      {there: true, newFirst: true},
		"through a third, and the old one goes first":  {there: true, chain: true},
		"through a third, and the new one comes first": {there: true, chain: true, newFirst: true},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).withIndex()
			w.track("s", "last_seen:<7d")
			long := w.now.Add(-20 * 24 * time.Hour)
			w.device(long, long)
			w.index()
			w.look()
			id := w.device(w.now, w.now)
			w.now = (w.day + 1).Start().Add(settle)
			look := func(what, want string) {
				t.Helper()
				w.look()
				if got := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)); got != want {
					t.Errorf("%s: got  %s\nwant %s", what, got, want)
				}
				w.now = w.now.Add(time.Minute)
			}
			late := w.device(w.now.Add(-time.Hour), w.now.Add(-time.Hour)) // keeps the day open
			if tt.there {
				w.index(id)
			}
			look("the first look", "22~: devices=0")
			merge := func(old, into string) {
				w.exec(`UPDATE devices SET status = 'merged', status_at = $2, merged_into = $3, version = version + 1 WHERE device_id = $1`, old, w.now, into)
				w.exec(`UPDATE device_aliases SET new_device_id = $2 WHERE new_device_id = $1`, old, into)
				w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, old, into, w.now)
			}
			gone := []string{id}
			if tt.chain {
				third := w.device(w.now, w.now)
				merge(id, third)
				w.index(third) // the index has that one too
				merge(third, "d001")
				gone = append(gone, third)
			} else {
				merge(id, "d001")
			}
			w.sees("d001", w.day.Start().Add(15*time.Hour))
			w.index(late)
			if tt.newFirst {
				w.index("d001")
				look("the new one is there, and the old one too", "22~: devices=0")
				w.index(gone...)
			} else {
				w.index(gone...)
				look("the old one is gone, and the new one isn't there yet", "22~: devices=0")
				w.index("d001")
			}
			look("both are as they should be", "22: devices=2")
		})
	}
}

// What happens to a device after the first look mustn't keep the day from ending.
func TestIntegrationTheDayEnds(t *testing.T) {
	t.Parallel()
	for what, then := range map[string]func(w *world, id string){
		"it's merged": func(w *world, id string) {
			w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd001', version = version + 1 WHERE device_id = $1`, id)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, 'd001', $2)`, id, w.now)
			w.index()
		},
		"it's retired": func(w *world, id string) {
			w.exec(`UPDATE devices SET status = 'retired', version = version + 1 WHERE device_id = $1`, id)
			w.index(id)
		},
		"it changes all the time": func(w *world, id string) { w.index(id); w.sees(id, w.now); w.sees(id, w.now) },
		"the program starts over": func(w *world, _ string) { w.c.told = nil; w.index() },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).withIndex()
			w.track("s", "last_seen:<30d")
			w.device(w.now, w.now)
			w.index()
			w.look()
			w.now = (w.day + 1).Start().Add(settle)
			id := w.device(w.now.Add(-time.Hour), w.now.Add(-time.Hour))
			w.look()
			then(w, id)
			w.now = w.now.Add(time.Minute)
			w.look()
			days, err := ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day)
			if err != nil || !days[0].Complete {
				t.Errorf("the day isn't complete: %s", w.says(days, err))
			}
		})
	}
}

// Without anything to ask, or with an index that isn't there, nothing is complete.
func TestIntegrationAskingTheIndex(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	var log bytes.Buffer
	w.c.Log = slog.New(slog.NewTextHandler(&log, nil))
	w.device(w.now, w.now)
	now := (w.day + 1).Start().Add(settle)
	for range 3 {
		if ok, err := w.c.indexed(t.Context(), "acme", now); ok || err != nil {
			t.Errorf("an empty index has everybody: %v", err)
		}
		now = now.Add(slow)
	}
	if n := strings.Count(log.String(), "the search index is behind"); n != 1 || !strings.Contains(log.String(), "such_as=d001") {
		t.Errorf("it says %d times that the index is behind:\n%s", n, log.String())
	}
	if ok, err := w.c.indexed(t.Context(), "other", now); !ok || err != nil {
		t.Errorf("nobody is missing in an organization without any devices: %v, %v", ok, err)
	}
	w.c.Index = "nowhere-at-all"
	if ok, err := w.c.indexed(t.Context(), "acme", now); ok || err == nil {
		t.Errorf("an index that isn't there: %v, %v", ok, err)
	}
	w.c.Search = nil
	if ok, err := w.c.indexed(t.Context(), "acme", now); ok || err != nil {
		t.Errorf("without an index: %v, %v", ok, err)
	}
}

// Somebody drops a filter, or adds one, while the search is being counted. Nothing of what's dropped comes
// back.
func TestIntegrationDroppingWhileCounting(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	w.device(w.now, w.now)
	w.index()
	w.track("s", "last_seen:<30d", "site", "vendor")
	w.look()
	rows := func() string {
		t.Helper()
		list, _ := w.pool.Query(t.Context(), `SELECT filter FROM trend_search_counts ORDER BY 1`)
		names, err := pgx.CollectRows(list, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, ",")
	}
	if got := rows(); got != ",site,vendor" {
		t.Fatalf("there are numbers by %q", got)
	}
	w.now = w.now.Add(time.Hour)

	tx, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if err := Drop(t.Context(), tx, "acme", "s", []string{"site"}); err != nil {
		t.Fatal(err)
	}
	var me int32
	if err := tx.QueryRow(t.Context(), `SELECT pg_backend_pid()`).Scan(&me); err != nil {
		t.Fatal(err)
	}
	counted := make(chan error, 1)
	go func() { counted <- w.c.Look(t.Context()) }()
	// It has to wait. If it doesn't, it's done at some point, and then the numbers say so.
	for waits := false; !waits && len(counted) == 0; time.Sleep(5 * time.Millisecond) {
		if err := w.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, me).Scan(&waits); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-counted; err != nil {
		t.Fatal(err)
	}
	if got := rows(); got != ",vendor" {
		t.Errorf("after dropping one, there are numbers by %q", got)
	}
	// The next look counts what's left.
	w.look()
	if got := rows(); got != ",vendor" {
		t.Errorf("after the next look, there are numbers by %q", got)
	}
	if days, err := ReadSearch(t.Context(), w.pool, "acme", "s", "vendor", w.day, w.day); err != nil || !days[0].At.Equal(w.now) {
		t.Errorf("the other filter was counted at %v, %v", days[0].At, err)
	}
}

func TestIntegrationTooManyValues(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i := range maxValues + 3 {
		id := w.device(w.now, w.now)
		w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1, $2, $3)`, fmt.Sprintf("00:00:5e:00:%02x:%02x", 1+i/256, i%256), id, fmt.Sprintf("Vendor %03d", i))
	}
	w.look()
	list, err := Read(t.Context(), w.pool, "acme", "vendor", w.day, w.day)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := list[0].Devices("Vendor 000"); n != 1 || !ok {
		t.Errorf("one that's there: %d, %v", n, ok)
	}
	if n, ok := list[0].Devices(fmt.Sprintf("Vendor %03d", maxValues+1)); n != 0 || ok || len(list[0].Values()) != maxValues {
		t.Errorf("one that was cut off: %d, %v, of %d", n, ok, len(list[0].Values()))
	}
}

// Two days read at once are what they are one at a time, and so are the first and the last.
func TestIntegrationPropertyPairs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	property(t, 20, func(t *testing.T, r *rand.Rand) {
		w.exec(`DELETE FROM trend_days`)
		w.exec(`DELETE FROM saved_searches`)
		ids, filters := []string{"s1", "s2", "s3"}, []string{"", "site", "vendor"}
		spans := map[string]Span{}
		for _, id := range ids {
			w.track(id, "port:22", filters[1:]...)
		}
		some := func() []byte {
			m := map[string]int{}
			for range r.IntN(3) {
				m[pick(r, "a", "b", "c")] = r.IntN(9)
			}
			raw, _ := json.Marshal(m)
			return raw
		}
		for day := w.day - 3; day <= w.day; day++ {
			if r.IntN(4) > 0 {
				w.exec(`INSERT INTO trend_days (org_id, day, counted_at, complete) VALUES ('acme', $1::date, $2, $3)`, day.Start(), w.now, r.IntN(2) == 0)
				for _, s := range BuiltIn() {
					if r.IntN(4) > 0 {
						w.exec(`INSERT INTO trend_counts (org_id, series, day, counts, cut) VALUES ('acme', $1, $2::date, $3, $4)`, s.ID, day.Start(), some(), r.IntN(3) == 0)
					}
				}
			}
			for _, id := range ids {
				for _, f := range filters {
					if r.IntN(3) == 0 {
						continue
					}
					w.exec(`INSERT INTO trend_search_counts (org_id, search_id, filter, day, counted_at, complete, counts, cut) VALUES ('acme', $1, $2, $3::date, $4, $5, $6, $7)`,
						id, f, day.Start(), w.now, r.IntN(2) == 0, some(), r.IntN(3) == 0)
					if span, ok := spans[id]; f == "" {
						if !ok {
							span.First = day
						}
						span.Last = day
						spans[id] = span
					}
				}
			}
		}
		if _, got, err := Spans(t.Context(), w.pool, "acme"); err != nil || !maps.Equal(got, spans) {
			t.Errorf("the numbers go from %v, %v, want %v", got, err, spans)
		}
		before := w.day - 3 + Day(r.IntN(3))                 //nolint:gosec // it's small
		after := before + 1 + Day(r.IntN(int(w.day-before))) //nolint:gosec // it's small
		pairs, err := ReadPairs(t.Context(), w.pool, "acme", ids[:2], before, after)
		if err != nil {
			t.Fatal(err)
		}
		check := func(id, filter string, read func(Day) ([]Counted, error)) {
			got := pairs[[2]string{id, filter}]
			if got == nil {
				got = &Pair{Counted{Day: before}, Counted{Day: after}}
			}
			delete(pairs, [2]string{id, filter})
			for _, c := range []Counted{got.Before, got.After} {
				want, err := read(c.Day)
				if err != nil {
					t.Fatal(err)
				}
				if a, b := w.says([]Counted{c}, nil), w.says(want, nil); a != b || c.cut != want[0].cut || !c.At.Equal(want[0].At) {
					t.Errorf("%s by %q: got %s, want %s", id, filter, a, b)
				}
			}
		}
		for _, s := range BuiltIn() {
			check(s.ID, "", func(day Day) ([]Counted, error) { return Read(t.Context(), w.pool, "acme", s.ID, day, day) })
		}
		for _, id := range ids[:2] {
			for _, f := range filters {
				check(id, f, func(day Day) ([]Counted, error) { return ReadSearch(t.Context(), w.pool, "acme", id, f, day, day) })
			}
		}
		if len(pairs) > 0 {
			t.Errorf("nobody asked for %v", pairs)
		}
	})
}

// On the first day of an installation, everybody is seen for the first time, and nobody is new. Weeks
// later, the link of that day still finds those that the number was about.
func TestIntegrationNewOnADayLongPast(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	at := w.day.Start().Add(time.Hour)
	for range 5 {
		w.arrives(at, w.now, false)
	}
	w.device(at, w.now)
	w.device(at, w.now)
	w.exec(`UPDATE devices SET randomized = true WHERE device_id IN ($1, $2, $3)`, w.device(at, w.now), w.arrives(at, w.now, false), w.device(at.Add(-24*time.Hour), w.now))
	w.look()
	if got := w.series("changes", w.day, w.day); got != "22~: baseline=6 gone=0 new=2 randomized=1" {
		t.Errorf("on the day itself: %s", got)
	}
	w.now = w.now.Add(20 * 24 * time.Hour)
	w.sees("", w.now)
	w.index()
	for value, want := range map[string]int64{"new": 2, "randomized": 1} {
		q := Lookup("changes").Find(value, w.day, w.day)
		n, err := countSearch(t.Context(), w.c.Search, w.c.Index, "acme", query.Parse(q, query.Options{Phase: indexer.Phase}).Normalized, nil, DayOf(w.now), w.now)
		if err != nil {
			t.Fatal(err)
		}
		if got := n[""].list[0].Devices; got != want {
			t.Errorf("weeks later, %s finds %d devices, want %d", q, got, want)
		}
	}
}

// Whatever is in the inventory, what a series says about today is just what its queries find.
func TestIntegrationPropertyNumbersAreWhatTheQueriesFind(t *testing.T) {
	t.Parallel()
	property(t, 5, func(t *testing.T, r *rand.Rand) {
		// In a test of its own, so that its database and its index go away before the next one.
		t.Run("world", func(t *testing.T) { numbersAreWhatTheQueriesFind(t, r) })
	})
}

func numbersAreWhatTheQueriesFind(t *testing.T, r *rand.Rand) {
	w := newWorld(t).withIndex()
	w.catalog()
	w.anything(r)
	w.index()
	all, err := countInventory(t.Context(), w.pool, "acme", w.day, w.now)
	if err != nil {
		t.Fatal(err)
	}
	find := func(q string) int64 {
		t.Helper()
		n, err := countSearch(t.Context(), w.c.Search, w.c.Index, "acme", query.Parse(q, query.Options{Phase: indexer.Phase}).Normalized, nil, w.day, w.now)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n[""].list[0].Devices
	}
	checked := 0
	for _, s := range BuiltIn() {
		got := map[string]int64{}
		for _, v := range s.Few {
			got[v] = 0 // whether anything has it or not
		}
		for _, c := range all[s.ID].list {
			got[c.Value] = c.Devices
		}
		for value, n := range got {
			q := s.Find(value, w.day, w.day)
			if q == "" {
				continue
			}
			checked++
			if found := find(q); found != n {
				t.Errorf("%s %q has %d devices, and %s finds %d", s.ID, value, n, q, found)
			}
		}
	}
	if checked < 15 {
		t.Errorf("only %d numbers were compared", checked)
	}
}

// Whatever comes when, a day's last numbers are about those who were seen on it, and nobody else: not
// about those who were back, new, merged or retired by the time that anyone counted.
func TestIntegrationPropertyTheLastCount(t *testing.T) {
	t.Parallel()
	property(t, 4, func(t *testing.T, r *rand.Rand) {
		t.Run("world", func(t *testing.T) { theLastCount(t, r) })
	})
	// Here, a device was merged into another one, and then its eye told what it had seen of it before that. The other
	// one had been there on that day too, so there was nothing to count again.
	t.Run("told after a merge", func(t *testing.T) { theLastCount(t, rand.New(rand.NewPCG(20810190150032, 0))) })
}

// host is something that's on the network now and then.
type host struct {
	id     string // once the server knows it
	seen   []time.Time
	heard  []time.Time // when the server was told of each
	into   *host
	merged time.Time
	// retired is zero for one that stays.
	retired time.Time
}

func (h *host) now(at time.Time) *host {
	if h.into != nil && !h.merged.After(at) {
		return h.into
	}
	return h
}

func theLastCount(t *testing.T, r *rand.Rand) {
	w := newWorld(t).withIndex()
	w.track("fresh", "first_seen:<24h")
	const days = 4
	first := w.day
	start, end := first.Start().Add(time.Hour), (first + days).Start().Add(12*time.Hour)
	type evidence struct {
		host *host
		at   time.Time
	}
	arrives := map[time.Time][]evidence{}
	// Things are heard of at five past, and right after that, somebody counts.
	step := func(at time.Time) time.Time { return at.Add(-settle).Truncate(time.Hour).Add(time.Hour) }
	hosts := make([]*host, 3+r.IntN(20))
	for i := range hosts {
		h := &host{}
		hosts[i] = h
		for day := first - goneAfter - 2; day < first+days; day++ {
			if r.IntN(3) == 0 || i%3 == 0 && r.IntN(5) > 0 {
				h.seen = append(h.seen, pick(r, day.Start(), day.Start().Add(2*time.Minute), (day+1).Start().Add(-time.Minute), day.Start().Add(time.Duration(r.IntN(1440))*time.Minute)))
			}
		}
		if len(h.seen) == 0 {
			h.seen = append(h.seen, start)
		}
		kept := time.Time{}
		for _, at := range h.seen {
			when := step(at)
			if r.IntN(4) == 0 { // its eye was offline
				when = when.Add(time.Duration(r.IntN(40)) * time.Hour)
			}
			if when.Before(kept) { // the oldest comes first
				when = kept
			}
			when = latest(when, step(start))
			if when.After(end.Add(-2 * time.Hour)) {
				when = end.Add(-2 * time.Hour)
			}
			kept = when
			h.heard = append(h.heard, when.Add(settle))
			arrives[when] = append(arrives[when], evidence{h, at})
		}
		if last := latest(kept, start).Add(time.Hour); r.IntN(6) == 0 && last.Before(end) {
			h.retired = pick(r, last, latest(last, (DayOf(last)+1).Start().Add(time.Minute)))
		}
	}
	away := false
	for w.now = start; w.now.Before(end); w.now = w.now.Add(time.Hour) {
		hour := w.now.Truncate(time.Hour)
		w.now = hour.Add(settle) // just past midnight, it's the first moment that counts
		for _, e := range arrives[hour] {
			h := e.host.now(w.now)
			if h.id == "" {
				h.id = w.device(e.at, e.at)
			}
			w.sees(h.id, e.at)
		}
		for i, h := range hosts {
			if !h.retired.IsZero() && !h.retired.After(w.now) && h.into == nil {
				w.exec(`UPDATE devices SET status = 'retired', status_at = $2 WHERE device_id = $1 AND status = 'active'`, h.id, h.retired)
			}
			other := hosts[(i+1)%len(hosts)]
			if r.IntN(300) > 0 || h.id == "" || other.id == "" || h.into != nil || other.into != nil || !h.retired.IsZero() || !other.retired.IsZero() ||
				slices.ContainsFunc(hosts, func(x *host) bool { return x.into == h }) {
				continue
			}
			h.into, h.merged = other, w.now
			w.exec(`UPDATE devices d SET first_seen = least(d.first_seen, o.first_seen), last_seen = greatest(d.last_seen, o.last_seen) FROM devices o WHERE d.device_id = $2 AND o.device_id = $1`, h.id, other.id)
			w.exec(`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, h.id, other.id)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, h.id, other.id, w.now)
		}
		if r.IntN(12) == 0 {
			away = !away // nobody counts for a while
		}
		if away {
			continue
		}
		w.index()
		w.look()
		if day := DayOf(w.now) - 1; w.now.Equal((day + 1).Start().Add(settle)) && day >= first {
			var want int64
			if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM devices WHERE status = 'active' AND first_seen > $1 AND first_seen < $2`, day.Start(), (day + 1).Start()).Scan(&want); err != nil {
				t.Fatal(err)
			}
			list, err := ReadSearch(t.Context(), w.pool, "acme", "fresh", "", day, day)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := list[0].Devices(Devices); list[0].Complete && n != want {
				t.Errorf("%s: %d devices were new, and the search has %d", day, want, n)
			}
		}
	}
	w.now = end
	w.look()

	status, err := Read(t.Context(), w.pool, "acme", "status", first, first+days-1)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := Read(t.Context(), w.pool, "acme", "changes", first, first+days-1)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range status {
		if d.At.IsZero() {
			continue
		}
		seen, all := map[*host]map[Day]bool{}, map[*host]bool{}
		for _, h := range hosts {
			if !h.retired.IsZero() && h.retired.Before((d.Day + 1).Start()) {
				continue
			}
			for n, at := range h.seen {
				// What's heard once it's part of another one is about that one, also if it's from before.
				one := h.now(latest(d.At, h.heard[n]))
				if on := DayOf(at); on <= d.Day {
					if seen[one] == nil {
						seen[one] = map[Day]bool{}
					}
					seen[one][on], all[one] = true, true
				}
			}
		}
		want := map[string]int64{"active": 0, "stale": int64(len(all)), "new": 0, "gone": 0}
		for _, on := range seen {
			last, since := Day(0), d.Day
			for day := range on {
				last, since = max(last, day), min(since, day)
			}
			switch last {
			case d.Day:
				want["active"]++
				want["stale"]--
				if since == d.Day {
					want["new"]++
				}
			case d.Day - goneAfter:
				want["gone"]++
			}
		}
		got := map[string]int64{}
		for value := range want {
			n, _ := status[i].Devices(value)
			m, _ := changes[i].Devices(value)
			got[value] = n + m
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s (complete: %v, counted at %s): got %v, want %v", d.Day, d.Complete, d.At.Format(time.RFC3339), got, want)
		}
	}
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// catalog has a few CVEs.
func (w *world) catalog() {
	w.t.Helper()
	for _, sql := range []string{
		`INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, severity, cwes, links, configurations, match_hash)
			SELECT 'CVE-2026-100' || i, now(), now(), 'Analyzed', 'x', s, '{}', '{}', '[]', '' FROM unnest(ARRAY['critical', 'high', 'high', 'medium', 'unknown']) WITH ORDINALITY AS c (s, i)`,
		`INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2026-1001', 'x', '2026-12-01', 'x', false), ('CVE-2026-1004', 'x', '2026-12-01', 'x', false)`,
	} {
		if _, err := w.vulns.Exec(w.t.Context(), sql); err != nil {
			w.t.Fatal(err)
		}
	}
}

// anything fills the inventory with devices to which most things have happened.
func (w *world) anything(r *rand.Rand) {
	w.t.Helper()
	w.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'admin', 'admin', '$argon2id$x')`)
	today := w.day.Start()
	since := w.now.Sub(today)
	moment := func() time.Time { // around the start of today, for the most part
		return pick(r, today, today.Add(-time.Microsecond), today.Add(time.Duration(r.Int64N(int64(since)))), today.Add(-time.Duration(r.Int64N(int64(9*24*time.Hour)))),
			today.Add(-goneAfter*24*time.Hour), today.Add(-time.Duration(r.Int64N(int64(80*24*time.Hour)))))
	}
	for range r.IntN(25) {
		w.devices++
		id := fmt.Sprintf("d%05d", w.devices)
		last := moment()
		first := moment()
		if first.After(last) {
			first = last
		}
		kind, status := pick(r, "mac", "mac", "mac", "provisional", "infrastructure"), pick(r, "active", "active", "stale", "retired")
		if kind == "provisional" && status == "stale" && !last.Before(today) {
			status = "active" // known limit: once it's stale, a query can't tell that it was provisional
		}
		w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, $2, $3, $4, $5, $6, $7, $4, $4)`,
			id, kind, status, last, r.IntN(4) == 0, pick(r, new("hq"), new("lab"), nil), first)
		w.exec(`INSERT INTO device_days (org_id, day, device_id) SELECT DISTINCT 'acme', at::date, $1 FROM unnest($2::date[]) at`, id, []time.Time{first, last, first.Add(last.Sub(first) / 2)})
		if r.IntN(8) > 0 { // otherwise it's so long ago that nobody knows
			w.arrival(id, first, r.IntN(3) > 0)
		}
		switch r.IntN(8) {
		case 0, 1: // a visitor
			w.exec(`UPDATE devices SET visitor_since = first_seen WHERE device_id = $1`, id)
		case 2: // one that isn't any more
			w.exec(`UPDATE devices SET joined_at = last_seen WHERE device_id = $1`, id)
			w.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', 'joining of ' || $1::text, $2, 'device.new', $1, false, '')`, id, last)
		}
		if r.IntN(6) == 0 { // something else that arrived turned out to be the same
			w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into) VALUES ('acme', $1::text || '-2', 1, 'provisional', 'merged', $2, false, $2, $2, $2, $1)`, id, last)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1::text || '-2', $1, $2)`, id, last)
			w.arrival(id+"-2", pick(r, last, first.Add(time.Hour), first.Add(50*time.Hour)), r.IntN(2) == 0)
		}
		if r.IntN(3) > 0 {
			w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, 0.9, 'x', '[]', 1, $3)`, id, pick(r, "", "printer", "phone"), last)
		}
		if r.IntN(5) == 0 {
			w.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, $2, 'admin', $3)`, id, pick(r, "printer", "router"), last)
		}
		for i := range r.IntN(3) {
			w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1, $2, $3)`, fmt.Sprintf("00:00:5e:%02x:%02x:%02x", i, w.devices/256%256, w.devices%256), id,
				pick(r, "", "Example Corp", "EXAMPLE corp", "Acme, Inc.", `Quote " and \ Sons`, "-Dash"))
		}
		for i := range r.IntN(3) {
			ip := fmt.Sprintf("10.%d.%d.%d", i, w.devices/256%256, w.devices%256)
			w.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', $1, 1)`, ip)
			closed := status != "active" || r.IntN(5) == 0
			var closedAt *time.Time
			var reason *string
			if closed {
				closedAt, reason = &last, new(pick(r, "absent", "moved"))
			}
			w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval, closed_at, close_reason, relevant_until, contested)
				VALUES ('acme', $1, 'lan', $2, $3, 1, $4, $5, '30 minutes', $6, $7, $6, $8)`, id+"-"+ip, ip, id, first, last, closedAt, reason, !closed && r.IntN(8) == 0)
			for port := range r.IntN(4) {
				number, transport := []int{22, 80, 443, 53}[port], pick(r, "tcp", "udp")
				var expires *time.Time
				if r.IntN(2) == 0 {
					expires = new(w.now.Add(time.Duration(r.IntN(80)-20) * 24 * time.Hour))
				}
				w.service(id, ip, transport, number, pick(r, 1, 1, 1, 2), pick(r, "", "nginx", "NGINX", "OpenSSH", "Acme httpd"), expires, first, last)
				for _, cve := range []int{1001, 1002, 1003, 1004, 1005} {
					if r.IntN(4) > 0 {
						continue
					}
					w.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
						VALUES ('acme', 'lan', $1, $2, $3, $4, 'likely', '{}', '', 'x', '{}', 'x', $5)`, ip, transport, number, fmt.Sprintf("CVE-2026-%d", cve), first)
				}
			}
		}
		if r.IntN(3) == 0 {
			w.exec(`INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, port, reason, created_by, expires_at, created_at) VALUES ('acme', $1, $1, $2, $3, 'accepted', 'admin', $4, $5)`,
				id, pick(r, "CVE-2026-1001", "CVE-2026-1002"), pick(r, new(22), nil), pick(r, new(w.now.AddDate(-1, 0, 0)), new(w.now.AddDate(1, 0, 0)), nil), w.now.AddDate(-2, 0, 0)) // the indexer goes by the real clock
		}
	}
}

// service is something that a worker found.
func (w *world) service(device, ip, transport string, port, generation int, product string, expires *time.Time, first, last time.Time) {
	w.t.Helper()
	found := &enrichv1.Service{Protocol: "x", Product: product}
	if expires != nil {
		found.Ssl = &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "x", NotAfter: timestamppb.New(*expires)}}
	}
	raw, err := proto.Marshal(found)
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, cert_not_after, cert_expired, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', $1, $2, $3, $4, $5, 'x', $6, $7, $8::timestamptz, coalesce($8::timestamptz <= $9, false), 'w1', $10, $10, $11)`,
		ip, transport, port, generation, device, product, raw, expires, w.now, first, last)
}

// A tracked search from before bare words also found names goes on, with the same numbers.
func TestIntegrationSearchFromBeforeWordsFoundNames(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	id := w.device(w.now, w.now)
	w.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', 'kitchen', 'east', $2, $2)`, id, w.now)
	w.index()
	w.track("s", "service.text:kitchen")
	w.look()
	w.exec(`UPDATE saved_searches SET query = 'kitchen', normalized = 'kitchen', meaning = 1`)
	w.exec(`UPDATE trend_search_queries SET normalized = 'kitchen', meaning = 1`)
	if n, err := stored.Update(t.Context(), w.pool); err != nil || n != 3 {
		t.Fatalf("%d queries were updated, %v", n, err)
	}
	w.now = w.now.Add(24 * time.Hour)
	w.sees(id, w.now)
	w.index()
	w.look()
	if got, want := w.says(ReadSearch(t.Context(), w.pool, "acme", "s", "", w.day, w.day+1)), "22~: devices=0, 23~: devices=0"; got != want {
		t.Errorf("the numbers are %s, want %s", got, want)
	}
	if changes, err := Changes(t.Context(), w.pool, "acme", "s", w.day, w.day+1); err != nil || len(changes) != 1 || changes[0].Query != "service.text:kitchen" {
		t.Errorf("it was %v, %v", changes, err)
	}
}

// Nobody but administrators may know what some filters find. However such a search got to be tracked, now or yesterday, it isn't counted.
func TestIntegrationNoNumbersAboutPeople(t *testing.T) {
	t.Parallel()
	w := newWorld(t).withIndex()
	w.device(w.now, w.now)
	w.index()
	w.track("a", "site:hq OR ownership:personal")
	w.now = w.now.Add(time.Hour)
	if err := w.c.Look(t.Context()); err == nil || errors.Is(err, errNoIndex) {
		t.Errorf("counting it: %v", err)
	}
	var n int
	var problem string
	if err := w.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM trend_search_counts), problem FROM trend_searches`).Scan(&n, &problem); err != nil || n != 0 || problem != "only administrators may know what ownership: finds" {
		t.Errorf("%d numbers, and the problem is %q, %v", n, problem, err)
	}
}
