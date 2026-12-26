//go:build integration

package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Stand-ins for the types that other areas will register.
func init() {
	wire.Register(wire.Type{Pattern: wire.EnrichJobs, Message: (*wrapperspb.StringValue)(nil)})
	wire.Register(wire.Type{Pattern: wire.EyeConfigs, Message: (*wrapperspb.UInt64Value)(nil)})
}

// quick makes the relay retry fast enough for a test.
var quick = Config{Poll: 5 * time.Millisecond, RetryMin: 10 * time.Millisecond, RetryMax: 100 * time.Millisecond}

type env struct {
	db   *dbtest.DB
	nats *testNATS
	js   jetstream.JetStream // the test's own, for looking at the streams
}

func setup(t *testing.T) *env {
	t.Helper()
	n := startNATS(t)
	return &env{db: dbtest.New(t), nats: n, js: n.jetStream(t)}
}

// relay returns a new relay with its own connections, whose database sessions are called
// name.
func (e *env) relay(t *testing.T, name string, cfg Config) *Relay {
	t.Helper()
	pool, err := db.Open(context.Background(), db.Config{URL: e.db.AppURL, MaxConns: 2, AppName: name})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	r, err := New(pool, e.nats.connect(t), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// kill ends the database sessions of the relay called name, the way a crash would.
func (e *env) kill(t *testing.T, name string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), e.db.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	// It waits for each session to be gone.
	if _, err := conn.Exec(t.Context(), `
		SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
		WHERE datname = current_database() AND application_name = $1`, name); err != nil {
		t.Fatal(err)
	}
}

func event(org string, n int) *eventsv1.Event {
	return &eventsv1.Event{
		OrgId: org, DeviceId: proto.String(fmt.Sprintf("dev%d", n)), OccurredAt: timestamppb.New(time.Unix(int64(n), 0)),
		Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}},
	}
}

func write(ctx context.Context, pool *pgxpool.Pool, fill func(*outbox.Batch)) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var b outbox.Batch
		fill(&b)
		return b.Write(ctx, tx)
	})
}

func (e *env) write(t *testing.T, fill func(*outbox.Batch)) {
	t.Helper()
	if err := write(t.Context(), e.db.App, fill); err != nil {
		t.Fatal(err)
	}
}

// left returns how many rows are in the outbox, and the most times any was tried.
func (e *env) left(t *testing.T) (rows, attempts int) {
	t.Helper()
	err := e.db.App.QueryRow(t.Context(), "SELECT count(*), coalesce(max(attempts), 0) FROM outbox").Scan(&rows, &attempts)
	if err != nil {
		t.Fatal(err)
	}
	return rows, attempts
}

func (e *env) wantLeft(t *testing.T, want int) {
	t.Helper()
	if got, _ := e.left(t); got != want {
		t.Errorf("the outbox has %d rows, want %d", got, want)
	}
}

// open reads a message the way its consumer would.
func open(t *testing.T, pattern string, msg *jetstream.RawStreamMsg) *wire.Message {
	t.Helper()
	c, err := wire.NewConsumer(pattern, "", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	m, err := c.Decode(msg.Subject, msg.Header, msg.Data)
	if err != nil {
		t.Fatalf("a consumer can't read the message on %s: %v", msg.Subject, err)
	}
	return m
}

func pass(t *testing.T, r *Relay, want int) {
	t.Helper()
	got, err := r.pass(t.Context())
	if err != nil {
		t.Fatalf("relaying: %v", err)
	}
	if got != want {
		t.Errorf("relayed %d messages, want %d", got, want)
	}
}

// run starts r.Run, and stops it when the test ends or when the function it returns is
// called.
func run(t *testing.T, r *Relay) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	stopped := false
	stop = func() {
		cancel()
		if stopped {
			return
		}
		stopped = true
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v, want nil after a shutdown", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Run didn't return after its context was cancelled")
		}
	}
	t.Cleanup(stop)
	return stop
}

func TestIntegrationRelay(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ev := event("acme", 1)
	e.write(t, func(b *outbox.Batch) {
		b.Event(ev)
		b.EnrichJob("acme", "lan", "dev1", wrapperspb.String("job"))
		b.IndexDevice("acme", "dev1")
	})
	rows, err := e.db.App.Query(t.Context(), "SELECT id FROM outbox ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}

	r := e.relay(t, "relay", quick)
	pass(t, r, 3)
	e.wantLeft(t, 0)
	pass(t, r, 0)

	for i, want := range []struct {
		stream, subject, pattern string
		body                     proto.Message
	}{
		{StreamEvents, "evt.acme.device.new", wire.Events, ev},
		{StreamEnrich, "enrich.acme.lan.dev1", wire.EnrichJobs, wrapperspb.String("job")},
		{StreamIndex, "idx.acme.dev1", wire.IndexTriggers, &eventsv1.IndexTrigger{OrgId: "acme", DeviceId: "dev1"}},
	} {
		got, _ := messages(t, e.js, want.stream)
		if len(got) != 1 || got[0].Subject != want.subject {
			t.Fatalf("%s holds %v, want one message on %s", want.stream, got, want.subject)
		}
		if id := got[0].Header.Get(nats.MsgIdHdr); id != ids[i] {
			t.Errorf("%s: the message ID is %q, want the row's, %q", want.subject, id, ids[i])
		}
		if typ := string(want.body.ProtoReflect().Descriptor().FullName()); got[0].Header.Get("Panoptes-Type") != typ {
			t.Errorf("%s: the type is %q, want %q", want.subject, got[0].Header.Get("Panoptes-Type"), typ)
		}
		if m := open(t, want.pattern, got[0]); !proto.Equal(m.Body, want.body) || m.OrgID != "acme" {
			t.Errorf("%s arrived as %+v, want %v", want.subject, m, want.body)
		}
	}
}

func TestIntegrationOnlyCommittedMessagesAreRelayed(t *testing.T) {
	t.Parallel()
	e := setup(t)
	r := e.relay(t, "relay", quick)
	for _, commit := range []bool{false, true} {
		tx, err := e.db.App.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var b outbox.Batch
		b.Event(event("acme", 1))
		if err := b.Write(t.Context(), tx); err != nil {
			t.Fatal(err)
		}
		pass(t, r, 0) // not committed yet
		if !commit {
			if err := tx.Rollback(t.Context()); err != nil {
				t.Fatal(err)
			}
			pass(t, r, 0)
			continue
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		pass(t, r, 1)
	}
	if got, _ := messages(t, e.js, StreamEvents); len(got) != 1 {
		t.Errorf("%d events were published, want only the one that was committed", len(got))
	}
}

func TestIntegrationCrashBetweenPublishAndMark(t *testing.T) {
	t.Parallel()
	e := setup(t)
	const n = 20
	e.write(t, func(b *outbox.Batch) {
		for i := range n {
			b.Event(event("acme", i))
		}
		b.EnrichJob("acme", "lan", "dev1", wrapperspb.String("job"))
	})

	crashing := e.relay(t, "crashing", quick)
	crashing.step = func(stage string) {
		if stage == "published" {
			e.kill(t, "crashing")
		}
	}
	if _, err := crashing.pass(t.Context()); err == nil {
		t.Fatal("the relay lost its database connection before marking, and reported success")
	}
	e.wantLeft(t, n+1) // nothing was marked, though at least one shard is out already

	pass(t, e.relay(t, "relay", quick), n+1)
	e.wantLeft(t, 0)
	// The second publish had the same IDs, so NATS kept only the first.
	if got, last := messages(t, e.js, StreamEvents); len(got) != n || last != n {
		t.Errorf("NATS stored %d events and holds %d, want %d and %d", last, len(got), n, n)
	}
	if got, last := messages(t, e.js, StreamEnrich); len(got) != 1 || last != 1 {
		t.Errorf("NATS stored %d jobs and holds %d, want 1 and 1", last, len(got))
	}
}

func TestIntegrationNATSDown(t *testing.T) {
	t.Parallel()
	e := setup(t)
	r := e.relay(t, "relay", quick)
	run(t, r)
	e.write(t, func(b *outbox.Batch) { b.Event(event("acme", 1)) })
	empty := func() bool { rows, _ := e.left(t); return rows == 0 }
	eventually(t, "the first event leaves the outbox", empty)

	e.nats.stop()
	e.write(t, func(b *outbox.Batch) {
		b.Event(event("acme", 2))
		b.IndexDevice("acme", "dev2")
	})
	eventually(t, "the relay notices that NATS is gone", func() bool { return !r.nc.IsConnected() })
	time.Sleep(20 * quick.Poll) // plenty of passes
	if rows, attempts := e.left(t); rows != 2 || attempts != 0 {
		t.Errorf("with NATS down, the outbox has %d rows tried up to %d times, want 2 and 0", rows, attempts)
	}

	e.nats.start(t)
	eventually(t, "the messages go out once NATS is back", empty)
	if got, _ := messages(t, e.js, StreamEvents); len(got) != 2 {
		t.Errorf("NATS holds %d events, want 2", len(got))
	}
	if got, _ := messages(t, e.js, StreamIndex); len(got) != 1 {
		t.Errorf("NATS holds %d index triggers, want 1", len(got))
	}
}

func TestIntegrationNATSFailsMidBatch(t *testing.T) {
	t.Parallel()
	e := setup(t)
	r := e.relay(t, "relay", quick)
	pass(t, r, 0) // creates the streams
	e.write(t, func(b *outbox.Batch) {
		for i := range 10 {
			b.Event(event("acme", i))
		}
	})
	r.step = func(stage string) {
		if stage == "claimed" {
			e.nats.stop()
		}
	}
	if _, err := r.pass(t.Context()); !errors.Is(err, errDisconnected) {
		t.Errorf("relaying while NATS goes away: %v, want errDisconnected", err)
	}
	// It wasn't the messages' fault, so none of them has to wait for another try.
	if rows, attempts := e.left(t); rows != 10 || attempts != 0 {
		t.Errorf("the outbox has %d rows tried up to %d times, want 10 and 0", rows, attempts)
	}

	r.step = func(string) {}
	e.nats.start(t)
	eventually(t, "the relay reconnects", r.nc.IsConnected)
	eventually(t, "every event is relayed", func() bool {
		if _, err := r.pass(t.Context()); err != nil {
			t.Logf("relaying right after the restart: %v", err)
		}
		rows, _ := e.left(t)
		return rows == 0
	})
	if got, last := messages(t, e.js, StreamEvents); len(got) != 10 || last != 10 {
		t.Errorf("NATS stored %d events and holds %d, want 10 and 10", last, len(got))
	}
}

func TestIntegrationRunSurvivesLosingTheDatabase(t *testing.T) {
	t.Parallel()
	e := setup(t)
	run(t, e.relay(t, "relay", quick))
	for i := range 5 {
		e.kill(t, "relay")
		e.write(t, func(b *outbox.Batch) { b.Event(event("acme", i)) })
		eventually(t, "the event leaves the outbox", func() bool { rows, _ := e.left(t); return rows == 0 })
	}
	if got, last := messages(t, e.js, StreamEvents); len(got) != 5 || last != 5 {
		t.Errorf("NATS stored %d events and holds %d, want 5 and 5", last, len(got))
	}
}

func TestIntegrationSeveralRelays(t *testing.T) {
	t.Parallel()
	e := setup(t)
	const relays, orgs, perOrg = 4, 24, 40
	cfg := quick
	cfg.Batch = 7 // so that every shard takes several turns

	if err := EnsureStreams(t.Context(), e.js, 1); err != nil {
		t.Fatal(err)
	}

	var written atomic.Bool
	var published atomic.Int64
	g, ctx := errgroup.WithContext(t.Context())
	for i := range relays {
		r := e.relay(t, fmt.Sprintf("relay-%d", i), cfg)
		g.Go(func() error {
			for {
				done := written.Load() // before looking, so that nothing slips in after
				n, err := r.pass(ctx)
				if err != nil {
					return err
				}
				published.Add(int64(n))
				if n > 0 || !done {
					continue
				}
				// Another relay may still hold a shard.
				var rows int
				if err := r.pool.QueryRow(ctx, "SELECT count(*) FROM outbox").Scan(&rows); err != nil || rows == 0 {
					return err
				}
			}
		})
	}
	writers, wctx := errgroup.WithContext(ctx)
	writers.SetLimit(3) // the test's pool has 4 connections
	for o := range orgs {
		writers.Go(func() error {
			for i := range perOrg {
				if err := write(wctx, e.db.App, func(b *outbox.Batch) { b.Event(event(fmt.Sprintf("org%d", o), i)) }); err != nil {
					return err
				}
			}
			return nil
		})
	}
	err := writers.Wait()
	written.Store(true)
	if err != nil {
		t.Fatal(errors.Join(err, g.Wait())) // a relay that fails stops the writers too
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}

	// The relays' own count shows that no row was claimed twice: NATS would hide it.
	if got := published.Load(); got != orgs*perOrg {
		t.Errorf("the relays published %d messages, want %d, each of them once", got, orgs*perOrg)
	}
	got, _ := messages(t, e.js, StreamEvents)
	if len(got) != orgs*perOrg {
		t.Errorf("NATS holds %d events, want %d", len(got), orgs*perOrg)
	}
	// On one subject, they arrive in the order they were written.
	want := map[string]int64{} // the next event on each subject
	for _, msg := range got {
		ev := open(t, wire.Events, msg).Body.(*eventsv1.Event)
		if n := ev.GetOccurredAt().GetSeconds(); n != want[msg.Subject] {
			t.Fatalf("on %s, event %d came where event %d should be", msg.Subject, n, want[msg.Subject])
		}
		want[msg.Subject]++
	}
}

func TestIntegrationAShardInUseIsLeftAlone(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.write(t, func(b *outbox.Batch) { b.Event(event("acme", 1)) })
	first, second := e.relay(t, "first", quick), e.relay(t, "second", quick)
	first.step = func(stage string) {
		if stage == "claimed" {
			pass(t, second, 0)
		}
	}
	pass(t, first, 1)
}

func TestIntegrationRequestsCoalesceInTheOutbox(t *testing.T) {
	t.Parallel()
	e := setup(t)
	for _, job := range []string{"job 1", "job 2", "job 3"} {
		e.write(t, func(b *outbox.Batch) {
			b.Event(event("acme", 1))
			b.EnrichJob("acme", "lan", "dev1", wrapperspb.String(job))
			b.EnrichJob("acme", "lab", "dev1", wrapperspb.String(job))
			b.IndexDevice("acme", "dev1")
		})
	}
	pass(t, e.relay(t, "relay", quick), 3+2+1)
	e.wantLeft(t, 0)
	// What it stored in all shows that the older ones were never sent.
	for stream, want := range map[string]uint64{StreamEvents: 3, StreamEnrich: 2, StreamIndex: 1} {
		if _, last := messages(t, e.js, stream); last != want {
			t.Errorf("%s stored %d messages, want %d", stream, last, want)
		}
	}
	jobs, _ := messages(t, e.js, StreamEnrich)
	for _, msg := range jobs {
		job := open(t, wire.EnrichJobs, msg).Body.(*wrapperspb.StringValue)
		if job.GetValue() != "job 3" {
			t.Errorf("%s holds %q, want the newest job", msg.Subject, job.GetValue())
		}
	}
}

// Writers must not wait for a relay that's waiting for NATS, and what they add meanwhile
// must not be deleted with what the relay just published.
func TestIntegrationWritingWhileABatchIsOut(t *testing.T) {
	t.Parallel()
	e := setup(t)
	trigger := func(b *outbox.Batch) { b.IndexDevice("acme", "dev1") }
	e.write(t, trigger)
	r := e.relay(t, "relay", quick)
	r.step = func(stage string) {
		if stage != "claimed" {
			return
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if err := write(ctx, e.db.App, trigger); err != nil {
			t.Fatalf("writing to a subject the relay is publishing on: %v", err)
		}
	}
	pass(t, r, 1)
	e.wantLeft(t, 1)
	r.step = func(string) {}
	pass(t, r, 1)
	e.wantLeft(t, 0)
}

// insert adds a row the outbox package wouldn't write, and returns its seq.
func (e *env) insert(t *testing.T, subject string, latestOnly bool, payload []byte) int64 {
	t.Helper()
	var seq int64
	// Shard 6 is where evt.acme.device.new goes.
	err := e.db.App.QueryRow(t.Context(), `
		INSERT INTO outbox (id, org_id, subject, message_type, latest_only, shard, payload)
		VALUES ($1, 'acme', $2, 'test.Raw', $3, 6, $4) RETURNING seq`, db.NewID(), subject, latestOnly, payload).Scan(&seq)
	if err != nil {
		t.Fatal(err)
	}
	return seq
}

func TestIntegrationAMessageThatFailsDoesNotBlockOthers(t *testing.T) {
	t.Parallel()
	e := setup(t)
	noStream := e.insert(t, "nowhere.acme", false, []byte("lost"))
	tooBig := e.insert(t, "evt.acme.device.new", false, make([]byte, 1<<20+1))
	e.write(t, func(b *outbox.Batch) { b.Event(event("acme", 1)) })

	cfg := quick
	cfg.Batch = 2                             // so the two bad ones fill the first batch
	cfg.RetryMin, cfg.RetryMax = 1e12, 1e12+1 // a quarter of an hour: no retry in this test
	r := e.relay(t, "relay", cfg)
	pass(t, r, 0)
	pass(t, r, 1)
	pass(t, r, 0)

	for seq, reason := range map[int64]string{noStream: "no response from stream", tooBig: "maximum payload exceeded"} {
		var attempts int
		var lastError string
		var waiting bool
		err := e.db.App.QueryRow(t.Context(), `
			SELECT attempts, last_error, available_at > now() + interval '10 minutes' FROM outbox WHERE seq = $1`,
			seq).Scan(&attempts, &lastError, &waiting)
		if err != nil {
			t.Fatalf("a message that failed must stay in the outbox: %v", err)
		}
		if attempts != 1 || !waiting || !strings.Contains(lastError, reason) {
			t.Errorf("after %d attempts, waiting: %v, last error %q; want 1, true, and %q", attempts, waiting, lastError, reason)
		}
	}

	// When its time comes, it's tried again.
	if _, err := e.db.App.Exec(t.Context(), "UPDATE outbox SET available_at = now() WHERE seq = $1", noStream); err != nil {
		t.Fatal(err)
	}
	pass(t, r, 0)
	if _, attempts := e.left(t); attempts != 2 {
		t.Errorf("the message was tried %d times, want 2", attempts)
	}
}

// If the server's clock was ahead for a while, what was written then doesn't wait until it gets there.
func TestIntegrationMessagesFromAWrongClock(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.write(t, func(b *outbox.Batch) { b.Event(event("acme", 1)); b.IndexDevice("acme", "dev1") })
	if _, err := e.db.App.Exec(t.Context(), "UPDATE outbox SET available_at = now() + interval '300 days'"); err != nil {
		t.Fatal(err)
	}
	pass(t, e.relay(t, "relay", quick), 2)
	e.wantLeft(t, 0)
}

// Rows without a type come from the release before types were stored.
func TestIntegrationRowsWithoutATypeGetOne(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.write(t, func(b *outbox.Batch) { b.IndexDevice("acme", "dev1") })
	unknown := e.insert(t, "nowhere.acme", false, []byte("whose is this"))
	// The application may not change a row's type, so do it as the owner.
	if _, err := e.db.Owner(t).Exec(t.Context(), "UPDATE outbox SET message_type = NULL"); err != nil {
		t.Fatal(err)
	}
	pass(t, e.relay(t, "relay", quick), 1)
	got, _ := messages(t, e.js, StreamIndex)
	if len(got) != 1 {
		t.Fatalf("NATS holds %d triggers, want 1", len(got))
	}
	open(t, wire.IndexTriggers, got[0])
	// Nobody could read a message without a type, so it's kept, with the reason.
	var reason string
	if err := e.db.App.QueryRow(t.Context(), "SELECT last_error FROM outbox WHERE seq = $1", unknown).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reason, "unknown message type") {
		t.Errorf("the message of no known type failed with %q", reason)
	}
}

// An older request that failed must not go out after the one that replaced it.
func TestIntegrationAReplacedRequestIsNeverRetried(t *testing.T) {
	t.Parallel()
	e := setup(t)
	older := e.insert(t, "idx.acme.dev1", true, []byte("older"))
	if _, err := e.db.App.Exec(t.Context(),
		"UPDATE outbox SET attempts = 1, available_at = now() + interval '5 minutes' WHERE seq = $1", older); err != nil {
		t.Fatal(err)
	}
	e.insert(t, "idx.acme.dev1", true, []byte("newer"))
	r := e.relay(t, "relay", quick)
	pass(t, r, 1)
	e.wantLeft(t, 0)

	// And the other way around: while the newer one waits for its retry, the older one,
	// which is ready, stays where it is.
	e.insert(t, "idx.acme.dev2", true, []byte("older"))
	newer := e.insert(t, "idx.acme.dev2", true, []byte("newer"))
	if _, err := e.db.App.Exec(t.Context(),
		"UPDATE outbox SET available_at = now() + interval '5 minutes' WHERE seq = $1", newer); err != nil {
		t.Fatal(err)
	}
	pass(t, r, 0)
	e.wantLeft(t, 2)

	got, _ := messages(t, e.js, StreamIndex)
	if len(got) != 1 || string(got[0].Data) != "newer" {
		t.Errorf("NATS holds %d triggers, want just the newer one for dev1", len(got))
	}
}

// If NATS loses its data, the streams come back without a restart of the relay.
func TestIntegrationMissingStreamsAreCreatedAgain(t *testing.T) {
	t.Parallel()
	e := setup(t)
	r := e.relay(t, "relay", quick)
	pass(t, r, 0)
	for _, name := range []string{StreamEvents, StreamEnrich, StreamIndex} {
		if err := e.js.DeleteStream(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.js.DeleteKeyValue(t.Context(), wire.EyeConfigBucket); err != nil {
		t.Fatal(err)
	}
	e.seedEye(t)
	e.writeConfig(t)
	e.write(t, func(b *outbox.Batch) { b.Event(event("acme", 1)) })
	run(t, r)
	eventually(t, "both messages leave the outbox", func() bool { rows, _ := e.left(t); return rows == 0 })
	if got, _ := messages(t, e.js, StreamEvents); len(got) != 1 {
		t.Errorf("NATS holds %d events, want 1", len(got))
	}
	if got, _ := e.bucket(t); got != 1 {
		t.Errorf("the bucket has version %d of the eye's config, want 1", got)
	}
}

// Installations have a stream for jobs from before there was a largest age. It gets one, and loses nothing.
func TestIntegrationAnOldStreamGetsAnAge(t *testing.T) {
	t.Parallel()
	e := setup(t)
	pass(t, e.relay(t, "relay", quick), 0)
	s, err := e.js.Stream(t.Context(), StreamEnrich)
	if err != nil {
		t.Fatal(err)
	}
	old := s.CachedInfo().Config
	old.MaxAge = 0
	if _, err := e.js.UpdateStream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := e.js.Publish(t.Context(), fmt.Sprintf("enrich.acme.lan.d%d", i), []byte("a job")); err != nil {
			t.Fatal(err)
		}
	}
	pass(t, e.relay(t, "the new version", quick), 0)
	if s, err = e.js.Stream(t.Context(), StreamEnrich); err != nil {
		t.Fatal(err)
	}
	if info := s.CachedInfo(); info.Config.MaxAge != jobsMaxAge || info.State.Msgs != 3 {
		t.Errorf("the stream has the age %s and %d jobs, want %s and 3", info.Config.MaxAge, info.State.Msgs, jobsMaxAge)
	}
}

// Nothing tells the relay when a stream or a consumer that it doesn't use itself is gone, and
// the roles that do can't make them.
func TestIntegrationWhatOthersNeedIsCreatedAgain(t *testing.T) {
	t.Parallel()
	e := setup(t)
	cfg := quick
	cfg.Check = 20 * time.Millisecond
	r := e.relay(t, "relay", cfg)
	pass(t, r, 0)
	if err := e.js.DeleteStream(t.Context(), StreamObservations); err != nil {
		t.Fatal(err)
	}
	if err := e.js.DeleteConsumer(t.Context(), StreamIndex, ConsumerIndexer); err != nil {
		t.Fatal(err)
	}
	run(t, r)
	for stream, consumer := range Consumers() {
		eventually(t, consumer.Durable+" has its consumer", func() bool {
			_, err := e.js.Consumer(t.Context(), stream, consumer.Durable)
			return err == nil
		})
	}
}

// An address space that's added while the relay runs gets a consumer for its workers, and so
// does one whose consumer was deleted.
func TestIntegrationAddressSpacesGetTheirJobConsumers(t *testing.T) {
	t.Parallel()
	e := setup(t)
	add := func(space string) {
		t.Helper()
		if _, err := e.db.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme') ON CONFLICT DO NOTHING`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.db.App.Exec(t.Context(), `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', $1, $1)`, space); err != nil {
			t.Fatal(err)
		}
	}
	has := func(space string) func() bool {
		return func() bool {
			c, err := e.js.Consumer(t.Context(), StreamEnrich, natsauth.EnrichConsumer("acme", space))
			return err == nil && c.CachedInfo().Config.FilterSubject == "enrich.acme."+space+".*"
		}
	}
	add("lan")
	cfg := quick
	cfg.Check = 20 * time.Millisecond
	run(t, e.relay(t, "relay", cfg))
	eventually(t, "the first address space has its consumer", has("lan"))
	add("lab")
	eventually(t, "the new address space has its consumer", has("lab"))
	// A site with a worker of its own gets one for each address space of that worker.
	for _, sql := range []string{`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'harbor', 'Harbor', 'lab')`, `INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w', 'W')`,
		`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w', 'lab')`, `INSERT INTO worker_sites VALUES ('acme', 'w', 'harbor')`} {
		if _, err := e.db.App.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the site has its consumer", has("lab=harbor"))
	if has("lan=harbor")() {
		t.Error("the site has one in an address space where it has no worker")
	}
	if err := e.js.DeleteConsumer(t.Context(), StreamEnrich, natsauth.EnrichConsumer("acme", "lan")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the consumer is back", has("lan"))
}

func TestIntegrationOldEyeConfigsGo(t *testing.T) {
	t.Parallel()
	e := setup(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'tidy', 'Tidy')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'tidy', 'Tidy', 'tidy')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'tidy', 'tidy', 'Tidy', 'tidy')`,
		`INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload) SELECT 'acme', 'tidy', n, 'x', 'y' FROM generate_series(1, 100) AS n`,
	} {
		if _, err := e.db.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	pass(t, e.relay(t, "one", Config{}), 0)
	var oldest, newest int
	if err := e.db.App.QueryRow(t.Context(), `SELECT min(version), max(version) FROM eye_configs`).Scan(&oldest, &newest); err != nil {
		t.Fatal(err)
	}
	if oldest != 101-outbox.EyeConfigsKept || newest != 100 {
		t.Errorf("the configs %d to %d are left", oldest, newest)
	}
}

func TestIntegrationShutdownFinishesTheBatch(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.write(t, func(b *outbox.Batch) {
		for i := range 10 {
			b.Event(event("acme", i))
		}
	})
	r := e.relay(t, "relay", quick)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var steps []string
	r.step = func(stage string) {
		steps = append(steps, stage)
		cancel()
	}
	if err := r.Run(ctx); err != nil {
		t.Errorf("Run: %v, want nil after a shutdown", err)
	}
	if !slices.Equal(steps, []string{"claimed", "published"}) {
		t.Errorf("the relay went through %v, want one whole batch", steps)
	}
	e.wantLeft(t, 0)
	if got, _ := messages(t, e.js, StreamEvents); len(got) != 10 {
		t.Errorf("NATS holds %d events, want 10", len(got))
	}
}

// The outage can be there before the relay is.
func TestIntegrationStartingWithoutNATS(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.nats.stop()
	e.write(t, func(b *outbox.Batch) { b.Event(event("acme", 1)) })
	run(t, e.relay(t, "relay", quick))
	time.Sleep(20 * quick.Poll)
	e.wantLeft(t, 1)
	e.nats.start(t)
	eventually(t, "the event leaves the outbox", func() bool { rows, _ := e.left(t); return rows == 0 })
}

// A full stream refuses index triggers. They wait in the outbox, and come through once there's
// room. People hear of it once.
func TestIntegrationFullStreamsLoseNoTriggers(t *testing.T) {
	t.Parallel()
	e := setup(t)
	if _, err := e.db.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`); err != nil {
		t.Fatal(err)
	}
	cfg := quick
	cfg.triggerBytes, cfg.Check = 4<<10, time.Nanosecond
	r := e.relay(t, "relay", cfg)
	const devices = 60
	for n := range devices {
		e.write(t, func(b *outbox.Batch) { b.IndexDevice("acme", "dev"+strconv.Itoa(n)) })
	}
	seen := map[string]bool{}
	for range 10 {
		if _, err := r.pass(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := e.left(t); left == 0 {
		t.Error("everything fit, so this shows nothing")
	}
	c, err := e.js.Consumer(t.Context(), StreamIndex, ConsumerIndexer)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "every trigger to arrive", func() bool {
		if _, err := r.pass(t.Context()); err != nil {
			t.Fatal(err)
		}
		for {
			m := next(t, c, 20*time.Millisecond)
			if m == nil {
				break
			}
			seen[m.Subject()] = true
			if err := m.DoubleAck(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		return len(seen) == devices
	})
	var told int
	if err := e.db.App.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE type = 'bus.filling'`).Scan(&told); err != nil {
		t.Fatal(err)
	}
	if told != 1 {
		t.Errorf("people were told %d times, want once", told)
	}

	// That was while the clock was wrong. So it's news when it happens again.
	if _, err := e.db.Owner(t).Exec(t.Context(), `UPDATE events SET occurred_at = now() + interval '300 days'`); err != nil {
		t.Fatal(err)
	}
	if err := r.tellFilling(t.Context(), &eventsv1.BusFilling{Stream: StreamIndex}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.App.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE type = 'bus.filling'`).Scan(&told); err != nil || told != 2 {
		t.Errorf("after a wrong clock, people were told %d times, %v, want twice", told, err)
	}
}
