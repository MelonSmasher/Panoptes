//go:build integration

package indexer

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// quick makes an indexer retry fast enough for a test.
var quick = Config{
	RetryMin: 10 * time.Millisecond, RetryMax: 200 * time.Millisecond, Check: 50 * time.Millisecond, Grace: time.Hour,
}

// rig is what indexers need: OpenSearch with indices of the test's own, NATS with the relay's
// streams, Postgres, and devices in memory.
type rig struct {
	t     *testing.T
	src   *memory
	db    *dbtest.DB
	alias string
	os    *opensearch.Client // goes straight there
	// gate is an address that leads to OpenSearch while it's open.
	gate string
	shut atomic.Bool
	nc   *nats.Conn
	js   jetstream.JetStream
}

func newRig(t *testing.T) *rig {
	t.Helper()
	base := os.Getenv("PANOPTES_TEST_OS")
	if base == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	prefix := os.Getenv("PANOPTES_TEST_PREFIX")
	if prefix == "" {
		prefix = "panoptes_test"
	}
	r := &rig{t: t, src: newMemory(), db: dbtest.New(t), alias: strings.ToLower(prefix + "_ix_" + rand.Text())}
	r.os = r.client(base)

	target, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if r.shut.Load() {
			panic(http.ErrAbortHandler)
		}
		proxy.ServeHTTP(w, req)
	}))
	r.gate = gate.URL
	t.Cleanup(func() {
		gate.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		// A wildcard that finds nothing is fine.
		if err := r.os.Do(ctx, http.MethodDelete, "/"+r.alias+"-v*", nil, nil); err != nil && !opensearch.NotFound(err) {
			t.Errorf("removing the test's indices: %v", err)
		}
	})

	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT,
		JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	if r.nc, err = nats.Connect("nats://" + srv.Addr().String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.nc.Close)
	if r.js, err = jetstream.New(r.nc); err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), r.js, 1); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) client(url string) *opensearch.Client {
	r.t.Helper()
	c, err := opensearch.New(opensearch.Config{URLs: []string{url}})
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) indexer(cfg Config) *Indexer {
	r.t.Helper()
	cfg.Alias = r.alias
	log := slog.New(slog.NewTextHandler(r.t.Output(), nil))
	x, err := New(r.src, r.db.App, r.client(r.gate), r.nc, cfg, log)
	if err != nil {
		r.t.Fatal(err)
	}
	return x
}

// run runs an indexer until the test ends or stop is called.
func (r *rig) run(x *Indexer) (stop func()) {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- x.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				r.t.Errorf("Run returned %v", err)
			}
		case <-time.After(30 * time.Second):
			r.t.Error("the indexer didn't stop")
		}
	})
	r.t.Cleanup(stop)
	return stop
}

// change changes a device and sends its trigger, the way ingest and the relay do.
func (r *rig) change(id string, edit func(*Device)) {
	r.t.Helper()
	k := Key{"acme", id}
	r.src.change(k, edit)
	r.trigger(k)
}

func (r *rig) trigger(k Key) {
	r.t.Helper()
	subject := wire.IndexSubject(k.OrgID, k.DeviceID)
	trigger := &eventsv1.IndexTrigger{OrgId: k.OrgID, DeviceId: k.DeviceID}
	name, err := wire.Check(subject, trigger)
	if err != nil {
		r.t.Fatal(err)
	}
	data, err := proto.Marshal(trigger)
	if err != nil {
		r.t.Fatal(err)
	}
	msg := &nats.Msg{Subject: subject, Header: nats.Header{wire.TypeHeader: {name}}, Data: data}
	if _, err := r.js.PublishMsg(context.Background(), msg); err != nil {
		r.t.Fatal(err)
	}
}

// waiting is how many triggers haven't been acknowledged.
func (r *rig) waiting() uint64 {
	r.t.Helper()
	s, err := r.js.Stream(context.Background(), relay.StreamIndex)
	if err != nil {
		r.t.Fatal(err)
	}
	return s.CachedInfo().State.Msgs
}

// documents returns what's in an index, or behind an alias, by device ID.
func (r *rig) documents(name string) (map[string]Document, error) {
	if err := r.os.Do(context.Background(), http.MethodPost, "/"+name+"/_refresh", nil, nil); err != nil {
		return nil, err
	}
	var found struct {
		Hits struct {
			Hits []struct {
				ID      string   `json:"_id"`
				Version int64    `json:"_version"`
				Source  Document `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	err := r.os.Do(context.Background(), http.MethodPost, "/"+name+"/_search", hostindex.Object{"size": 10000, "version": true}, &found)
	docs := map[string]Document{}
	for _, h := range found.Hits.Hits {
		if h.ID != h.Source.OrgID+"."+h.Source.DeviceID || h.Version != h.Source.Version {
			err = errors.Join(err, fmt.Errorf("document %s at version %d is device %s at version %d", h.ID, h.Version, h.Source.DeviceID, h.Source.Version))
		}
		docs[h.Source.DeviceID] = h.Source
	}
	return docs, err
}

// want is what the index should hold.
func (r *rig) want() map[string]Document {
	r.src.mu.Lock()
	defer r.src.mu.Unlock()
	docs := map[string]Document{}
	for _, d := range r.src.devices {
		if !d.Gone {
			docs[d.DeviceID] = Project(d)
		}
	}
	return docs
}

// settled waits until every trigger is dealt with, and then compares the index with the
// devices.
func (r *rig) settled() {
	r.t.Helper()
	r.eventually("every trigger is dealt with", func() bool { return r.waiting() == 0 })
	got, err := r.documents(r.alias)
	if err != nil {
		r.t.Fatal(err)
	}
	if diff := cmp.Diff(r.want(), got); diff != "" {
		r.t.Fatalf("the index doesn't match the devices (-want +got):\n%.4000s", diff)
	}
}

func (r *rig) eventually(what string, ok func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ensured waits until there's an index with this program's format.
func (r *rig) ensured(x *Indexer) index {
	r.t.Helper()
	var live index
	r.eventually("there's a search index", func() bool {
		all, err := x.indices(context.Background())
		if err != nil {
			return false
		}
		i := slices.IndexFunc(all, func(i index) bool { return i.live && !i.unchecked && i.format == x.format })
		if i >= 0 {
			live = all[i]
		}
		return i >= 0
	})
	return live
}

func (r *rig) names(x *Indexer) (live, targets, others []int) {
	r.t.Helper()
	all, err := x.indices(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	for _, i := range all {
		if i.live {
			live = append(live, i.number)
		}
		if i.target {
			targets = append(targets, i.number)
		}
		if !i.live && !i.target {
			others = append(others, i.number)
		}
	}
	return live, targets, others
}

func host(name, ip string) func(*Device) {
	return func(d *Device) {
		d.Names = []Name{{Name: name, Source: "dhcp", LastSeen: noon}}
		d.Bindings = []Binding{{Space: home, IP: netip.MustParseAddr(ip), Open: true, FirstSeen: noon, LastSeen: noon}}
		d.Stale, d.Gone = false, false
	}
}

func gone(d *Device) { d.Gone = true }

func TestIntegrationFollowsChanges(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "old"}, host("old", "192.0.2.1"))
	r.src.change(Key{"acme", "retired"}, gone)
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	r.settled() // it starts out with what was there already

	r.change("new", host("new.home.arpa", "192.0.2.2"))
	r.settled()
	r.change("new", host("newer.home.arpa", "192.0.2.3"))
	r.change("old", gone)
	r.settled()
	r.change("old", host("back", "192.0.2.1"))
	r.settled()
	r.trigger(Key{"acme", "new"}) // nothing has changed
	r.trigger(Key{"acme", "nobody"})
	r.settled()

	// The queries and the documents agree.
	for text, want := range map[string]string{
		"": "new old", "hostname:newer": "new", "hostname:new": "", "ip:192.0.2.1": "old", "net:192.0.2.0/24 aspace:main": "new old", "status:stale": "",
	} {
		q, err := hostindex.Compile(query.Parse(text, query.Options{Phase: Phase}), hostindex.Options{Now: noon})
		if err != nil {
			t.Fatal(err)
		}
		var found struct {
			Hits struct {
				Hits []struct {
					Source Document `json:"_source"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := r.os.Do(t.Context(), http.MethodPost, "/"+r.alias+"/_search", hostindex.Object{"query": q.Query}, &found); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, h := range found.Hits.Hits {
			ids = append(ids, h.Source.DeviceID)
		}
		slices.Sort(ids)
		if got := strings.Join(ids, " "); got != want {
			t.Errorf("%q finds %q, want %q", text, got, want)
		}
	}
}

// A device with more vulnerabilities than OpenSearch takes is in the index all the same, with the
// worst of them.
func TestIntegrationCrowdedDevice(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	r.change("quiet", host("quiet", "192.0.2.1"))
	r.change("crowded", func(d *Device) {
		c := crowded()
		d.Services, d.FirstSeen, d.LastSeen = c.Services, c.FirstSeen, c.LastSeen
	})
	r.settled()
	for text, want := range map[string]string{
		"has_vuln:true": "crowded", "has_vuln:false": "quiet", "vuln.kev:true": "crowded", "vuln.kev:true vuln.severity:critical": "",
		"port:1059 vuln:CVE-2024-0299": "crowded", "-vuln.kev:true": "quiet", "vuln:CVE-2024-0007": "",
	} {
		q, err := hostindex.Compile(query.Parse(text, query.Options{Phase: Phase}), hostindex.Options{Now: noon})
		if err != nil {
			t.Fatal(err)
		}
		var found struct {
			Hits struct {
				Hits []struct {
					Source struct {
						DeviceID string `json:"device_id"`
					} `json:"_source"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := r.os.Do(t.Context(), http.MethodPost, "/"+r.alias+"/_search?_source_includes=device_id", hostindex.Object{"query": q.Query}, &found); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, h := range found.Hits.Hits {
			ids = append(ids, h.Source.DeviceID)
		}
		if got := strings.Join(ids, " "); got != want {
			t.Errorf("%q finds %q, want %q", text, got, want)
		}
	}
}

// Two organizations can have devices with the same ID.
func TestIntegrationOrganizationsStayApart(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	a, b := Key{"acme", "dev"}, Key{"other", "dev"}
	r.src.change(a, host("a", "192.0.2.1"))
	r.src.change(b, host("b", "192.0.2.1"))
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	has := func(k Key) bool {
		var found struct {
			Source Document `json:"_source"`
		}
		err := r.os.Do(t.Context(), http.MethodGet, "/"+r.alias+"/_doc/"+DocumentID(k), nil, &found)
		if err != nil && !opensearch.NotFound(err) {
			t.Fatal(err)
		}
		return err == nil && found.Source.OrgID == k.OrgID
	}
	if !has(a) || !has(b) {
		t.Fatal("one of them is missing")
	}
	r.src.change(a, gone)
	r.trigger(a)
	r.eventually("the trigger is dealt with", func() bool { return r.waiting() == 0 })
	if has(a) || !has(b) {
		t.Error("the wrong one is gone")
	}
}

func TestIntegrationRebuild(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	for i := range 25 {
		r.src.change(Key{"acme", fmt.Sprintf("dev%02d", i)}, host(fmt.Sprint("host", i), "192.0.2.1"))
	}
	cfg := quick
	cfg.Page = 10 // so that it takes several
	x := r.indexer(cfg)
	stop := r.run(x)
	if n := r.ensured(x).number; n != 1 {
		t.Fatalf("the first index has the number %d", n)
	}
	r.settled()

	stop()

	// Nothing has changed, so there's nothing to build.
	x = r.indexer(cfg)
	if ok, err := x.ensure(t.Context(), true); !ok || err != nil {
		t.Fatalf("starting again: %v, %v", ok, err)
	}
	if live, targets, others := r.names(x); !slices.Equal(live, []int{1}) || !slices.Equal(targets, []int{1}) || others != nil {
		t.Fatalf("starting again leaves live %v, targets %v, others %v", live, targets, others)
	}

	// A new format is built next to the old one, which goes away in the end.
	cfg.Rebuild, cfg.Grace = "again", time.Millisecond
	x = r.indexer(cfg)
	stop = r.run(x)
	if n := r.ensured(x).number; n != 2 {
		t.Fatalf("the second index has the number %d", n)
	}
	r.eventually("the old index is removed", func() bool {
		live, targets, others := r.names(x)
		return slices.Equal(live, []int{2}) && slices.Equal(targets, []int{2}) && others == nil
	})
	r.settled()

	// An older program that's still running leaves it at that.
	older := r.indexer(quick)
	if ok, err := older.ensure(t.Context(), false); !ok || err != nil {
		t.Errorf("an older program that's been running: %v, %v", ok, err)
	}
	if live, targets, _ := r.names(x); !slices.Equal(live, []int{2}) || !slices.Equal(targets, []int{2}) {
		t.Errorf("an older program changed the indices: %v, %v", live, targets)
	}
	stop()
}

// During a rebuild, the indexer and the copy write to the same index, and the copy is
// always the older one.
func TestIntegrationChangesDuringARebuild(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	for _, id := range []string{"changes", "goes", "quiet"} {
		r.src.change(Key{"acme", id}, host(id, "192.0.2.1"))
	}
	r.src.change(Key{"acme", "returns"}, gone)
	first := r.indexer(quick)
	r.run(first)
	r.ensured(first)
	r.settled()

	cfg := quick
	cfg.Rebuild = "again"
	x := r.indexer(cfg)
	x.step = func(at string) {
		switch at {
		case "read": // the devices, but nothing is written yet
			x.step = func(string) {}
			r.change("changes", host("changed", "192.0.2.9"))
			r.change("goes", gone)
			r.change("returns", host("returned", "192.0.2.4"))
			r.change("appears", host("appeared", "192.0.2.5"))
			r.settled() // in the old index, which searches still use
			docs, err := r.documents(r.alias + "-v2")
			if err != nil {
				t.Error(err)
			}
			want := r.want()
			delete(want, "quiet")
			if diff := cmp.Diff(want, docs); diff != "" {
				t.Errorf("the new index doesn't have the changes yet (-want +got):\n%s", diff)
			}
		}
	}
	if ok, err := x.ensure(t.Context(), true); !ok || err != nil {
		t.Fatalf("building: %v, %v", ok, err)
	}
	if live, targets, others := r.names(x); !slices.Equal(live, []int{2}) || !slices.Equal(targets, []int{2}) || !slices.Equal(others, []int{1}) {
		t.Errorf("live %v, targets %v, others %v", live, targets, others)
	}
	r.settled()
}

// OpenSearch forgets what it deleted when it restarts. The check after the swap finds those.
func TestIntegrationForgottenDeletes(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	for i := range 5 {
		r.src.change(Key{"acme", fmt.Sprint("dev", i)}, host("host", "192.0.2.1"))
	}
	crash := errors.New("crash")
	x := r.indexer(quick)
	x.step = func(at string) {
		switch at {
		case "read":
			// Their triggers came and went, and nothing in the index remembers it.
			r.src.change(Key{"acme", "dev1"}, gone)
			r.src.forget(Key{"acme", "dev2"})
		case "swapped":
			if docs, err := r.documents(r.alias); err != nil || len(docs) != 5 {
				t.Errorf("the deleted devices aren't there, so this shows nothing: %v, %v", docs, err)
			}
			panic(crash)
		}
	}
	func() {
		defer func() {
			if got := recover(); got != any(crash) { //nolint:errorlint // the very same value
				t.Fatalf("it didn't get to the swap: %v", got)
			}
		}()
		_, _ = x.ensure(t.Context(), true)
	}()

	// The next process finishes what the first one didn't.
	next := r.indexer(quick)
	r.run(next)
	if n := r.ensured(next).number; n != 1 {
		t.Errorf("it built number %d", n)
	}
	r.settled()
}

func TestIntegrationABuildThatDied(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "dev"}, host("host", "192.0.2.1"))
	first := r.indexer(quick)
	if _, err := first.ensure(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	cfg := quick
	cfg.Rebuild = "again"
	x := r.indexer(cfg)
	x.step = func(at string) {
		if at == "copied" {
			panic("crash")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = x.ensure(t.Context(), true)
	}()
	if live, targets, _ := r.names(x); !slices.Equal(live, []int{1}) || !slices.Equal(targets, []int{2, 1}) {
		t.Fatalf("live %v, targets %v: that's not what a crash leaves", live, targets)
	}

	// Even one that doesn't want a new index stops writing to the unfinished one.
	if ok, err := first.ensure(t.Context(), true); !ok || err != nil {
		t.Fatalf("tidying up: %v, %v", ok, err)
	}
	if live, targets, others := r.names(x); !slices.Equal(live, []int{1}) || !slices.Equal(targets, []int{1}) || !slices.Equal(others, []int{2}) {
		t.Errorf("live %v, targets %v, others %v", live, targets, others)
	}
	r.run(r.indexer(cfg))
	if n := r.ensured(x).number; n != 3 {
		t.Errorf("the next one is number %d", n)
	}
	r.settled()
}

func TestIntegrationOneBuildAtATime(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "dev"}, host("host", "192.0.2.1"))
	x, other := r.indexer(quick), r.indexer(quick)
	x.step = func(at string) {
		if at != "copied" {
			return
		}
		if ok, err := other.ensure(t.Context(), true); ok || err != nil {
			t.Errorf("another process, meanwhile: %v, %v", ok, err)
		}
	}
	if ok, err := x.ensure(t.Context(), true); !ok || err != nil {
		t.Fatalf("building: %v, %v", ok, err)
	}
	if ok, err := other.ensure(t.Context(), true); !ok || err != nil {
		t.Errorf("another process, afterwards: %v, %v", ok, err)
	}
	if live, targets, others := r.names(x); !slices.Equal(live, []int{1}) || !slices.Equal(targets, []int{1}) || others != nil {
		t.Errorf("live %v, targets %v, others %v", live, targets, others)
	}
}

// killLockHolder ends the database session that holds a lock of this class.
func (r *rig) killLockHolder(class int32) {
	r.t.Helper()
	conn, err := pgx.Connect(context.Background(), r.db.SuperURL)
	if err != nil {
		r.t.Error(err)
		return
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var killed int
	err = conn.QueryRow(context.Background(), `
		SELECT count(*) FILTER (WHERE pg_terminate_backend(l.pid, 10000)) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
		WHERE l.locktype = 'advisory' AND l.granted AND d.datname = current_database() AND l.classid::bigint = $1::bigint`,
		int64(class)).Scan(&killed)
	if err != nil || killed != 1 {
		r.t.Errorf("ended %d sessions: %v", killed, err)
	}
}

// A process that loses its lock may not finish, because another one has started over.
func TestIntegrationLosingTheLock(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	x, other := r.indexer(quick), r.indexer(quick)
	x.step = func(at string) {
		if at != "copied" {
			return
		}
		r.killLockHolder(lockClass)
		if ok, err := other.ensure(t.Context(), true); !ok || err != nil {
			t.Errorf("the other process: %v, %v", ok, err)
		}
	}
	if _, err := x.ensure(t.Context(), true); err == nil {
		t.Error("it finished without the lock")
	}
	if live, targets, _ := r.names(x); !slices.Equal(live, []int{2}) || !slices.Equal(targets, []int{2}) {
		t.Errorf("live %v, targets %v", live, targets)
	}
}

// If the index disappears while it's being built, the next write makes a new one under the
// same name, without a mapping. Searches must never get to see that.
func TestIntegrationIndexDisappearsWhileBuilding(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "dev"}, host("host", "192.0.2.1"))
	x := r.indexer(quick)
	x.step = func(at string) {
		if at == "read" {
			x.step = func(string) {}
			if err := r.os.Do(t.Context(), http.MethodDelete, "/"+r.alias+"-v1", nil, nil); err != nil {
				t.Error(err)
			}
		}
	}
	if _, err := x.ensure(t.Context(), true); err == nil {
		t.Error("it went on with an index that isn't its own")
	}
	if live, _, _ := r.names(x); live != nil {
		t.Errorf("searches see %v", live)
	}
	r.run(x)
	r.ensured(x)
	r.settled()
}

func TestIntegrationOpenSearchDown(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "stays"}, host("stays", "192.0.2.1"))
	r.src.change(Key{"acme", "goes"}, host("goes", "192.0.2.2"))
	r.shut.Store(true)
	x := r.indexer(quick)
	r.run(x)
	r.change("early", host("early", "192.0.2.3"))
	time.Sleep(200 * time.Millisecond)
	if r.waiting() != 1 {
		t.Error("a trigger is gone, though there's nowhere to write to")
	}
	r.shut.Store(false)
	r.ensured(x)
	r.settled()

	r.shut.Store(true)
	r.change("goes", gone)
	for i := range 20 {
		r.change("new", host(fmt.Sprint("new", i), "192.0.2.4"))
	}
	time.Sleep(200 * time.Millisecond)
	if r.waiting() != 2 {
		t.Errorf("%d triggers are waiting, want one for each device", r.waiting())
	}
	r.shut.Store(false)
	r.settled()
}

// The whole of OpenSearch's data is lost while everything runs.
func TestIntegrationIndexLost(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "a"}, host("a", "192.0.2.1"))
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	if err := r.os.Do(t.Context(), http.MethodDelete, "/"+r.alias+"-v1", nil, nil); err != nil {
		t.Fatal(err)
	}
	r.change("b", host("b", "192.0.2.2"))
	r.ensured(x)
	r.settled()
}

// A document that OpenSearch won't take doesn't hold up the others, and what can be indexed
// of the device is.
func TestIntegrationRefusedDocument(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	// First make the old screen text searchable. Both attempts to replace
	// it will fail on a binding with an invalid address, even without services.
	r.change("hopeless", func(d *Device) {
		host("hopeless", "192.0.2.8")(d)
		d.Services = []Service{{Port: 5900, Transport: "tcp", Screenshot: &Screenshot{ID: "screen", Text: "old-screen-marker"}}}
	})
	r.eventually("the old screen is in the index", func() bool {
		docs, err := r.documents(r.alias)
		s := docs["hopeless"].Services
		return err == nil && len(s) == 1 && s[0].Screenshot != nil && s[0].Screenshot.Text == "old-screen-marker"
	})
	bad := Service{Port: 1 << 40, Transport: "tcp"} // no such port
	r.change("hides", func(d *Device) { host("hides", "192.0.2.6")(d); d.Services = []Service{bad} })
	r.change("hopeless", func(d *Device) { d.Services = nil; d.Bindings = []Binding{{Space: home, Open: true}} }) // no address
	r.change("fine", host("fine", "192.0.2.7"))
	r.eventually("every trigger is dealt with", func() bool { return r.waiting() == 0 })
	docs, err := r.documents(r.alias)
	if err != nil {
		t.Fatal(err)
	}
	if d := docs["hides"]; len(d.Bindings) != 1 || d.Bindings[0].IP != "192.0.2.6" || d.Services != nil {
		t.Errorf("the device with a bad service is %+v", d)
	}
	if _, ok := docs["fine"]; !ok || len(docs) != 2 {
		t.Errorf("the index has %v", docs)
	}
	// People get to know, and not only the log.
	lacks := func() map[string]Gap {
		r.src.mu.Lock()
		defer r.src.mu.Unlock()
		out := map[string]Gap{}
		for k, g := range r.src.gaps {
			out[k.DeviceID] = g
		}
		return out
	}
	if got := lacks(); len(got) != 2 || got["hides"].Lacks != Details || got["hides"].Services != 1 || got["hopeless"].Lacks != All {
		t.Errorf("what the index lacks: %+v", got)
	}
	// Until it's all there again.
	r.change("hides", func(d *Device) { d.Services = nil })
	r.eventually("the device is all there", func() bool { return len(lacks()) == 1 })
}

// A device that says as much as it can still gets indexed, and so does one that says the
// strangest things.
func TestIntegrationLoudDevices(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	odd := []string{"", ".", "..", strings.Repeat(".", 5000), strings.Repeat("a", 40000), strings.Repeat("a.", 5000), "\u202eevil", "a\x00b", "<b>", "\xff\xfe", strings.Repeat("\U0001F980", 9000)}
	r.src.change(Key{"acme", "loud"}, func(d *Device) {
		for i := range maxServices + 10 {
			text := fmt.Sprint(i, " ", odd[i%3])
			d.Services = append(d.Services, Service{Port: 5353, Transport: "udp", Protocol: "mdns", Source: "passive", MDNS: &MDNS{"_x._tcp", text}})
		}
		for i := range maxBindings + 10 {
			ip := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 14: byte(i >> 8), 15: byte(i)})
			d.Bindings = append(d.Bindings, Binding{Space: home, IP: ip, Open: true})
		}
	})
	r.src.change(Key{"acme", "odd"}, func(d *Device) {
		for _, s := range odd {
			d.Names = append(d.Names, Name{Name: s, Source: "mdns"})
			d.Services = append(d.Services, Service{Protocol: s, Data: s, MDNS: &MDNS{s, s}, NetBIOS: &NetBIOS{s, s}, UPnP: &UPnP{NT: s, USN: s, Server: s, Location: s}})
		}
		d.Vendors, d.Tags, d.DHCP = odd, odd, DHCP{VendorClass: odd[4], Fingerprint: odd[4]}
	})
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	docs, err := r.documents(r.alias)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(docs["loud"].Services); n != maxServices {
		t.Errorf("the loud device has %d services", n)
	}
	r.src.mu.Lock()
	defer r.src.mu.Unlock()
	if g := r.src.gaps[Key{"acme", "loud"}]; g.Lacks != Some || g.Services != 10 {
		t.Errorf("what the index lacks of the loud device: %+v", g)
	}
	if n := len(docs["odd"].Services); n != len(odd) {
		t.Errorf("the odd device has %d services", n)
	}
}

// Whoever made the consumer decided how it works. With authentication on, the indexer may
// not make one itself.
func TestIntegrationUsesTheConsumerThatIsThere(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	if _, err := r.js.CreateOrUpdateConsumer(t.Context(), relay.StreamIndex, jetstream.ConsumerConfig{
		Durable: ConsumerName, AckPolicy: jetstream.AckExplicitPolicy, AckWait: 77 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	r.run(r.indexer(quick))
	r.change("dev", host("host", "192.0.2.1"))
	r.eventually("the trigger is dealt with", func() bool { return r.waiting() == 0 })
	c, err := r.js.Consumer(t.Context(), relay.StreamIndex, ConsumerName)
	if err != nil {
		t.Fatal(err)
	}
	if w := c.CachedInfo().Config.AckWait; w != 77*time.Second {
		t.Errorf("the consumer waits %v now", w)
	}
}

func TestIntegrationJunkOnTheStream(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	for i, msg := range []*nats.Msg{
		{Subject: "idx.acme.a", Data: []byte("no type")},
		{Subject: "idx.acme.b", Data: []byte("\xff"), Header: nats.Header{wire.TypeHeader: {"panoptes.events.v1.IndexTrigger"}}},
		{Subject: "idx.acme.c", Header: nats.Header{wire.TypeHeader: {"panoptes.events.v9.IndexTrigger"}}},
	} {
		if _, err := r.js.PublishMsg(t.Context(), msg); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	r.change("dev", host("host", "192.0.2.1"))
	r.settled()
	if n := x.triggers.Dropped(); n != 3 {
		t.Errorf("%d messages were dropped, want 3", n)
	}
}

func TestIntegrationReadsWhatWasWritten(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.change(Key{"acme", "dev1"}, func(d *Device) {
		all := everything()
		all.State = d.State
		for _, s := range all.Services {
			if s.SSH != nil {
				s.SSH.Others = 0 // the index only has whether there are any
			}
		}
		*d = all
	})
	x := r.indexer(quick)
	r.run(x)
	r.ensured(x)
	r.settled()
	var raw json.RawMessage
	if err := r.os.Do(t.Context(), http.MethodGet, "/"+r.alias+"/_doc/acme.dev1?filter_path=_source", nil, &raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"fingerprint":"1,3,6,15"`) {
		t.Errorf("the document is %s", raw)
	}
}
