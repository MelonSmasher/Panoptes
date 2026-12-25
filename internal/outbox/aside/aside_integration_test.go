//go:build integration

package aside

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

type lab struct {
	*testing.T
	db   *dbtest.DB
	js   jetstream.JetStream
	cons jetstream.Consumer
}

func newLab(t *testing.T) *lab {
	t.Helper()
	srv, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: server.RANDOM_PORT, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the NATS server didn't start")
	}
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>", "evt.>"}, Retention: jetstream.WorkQueuePolicy}); err != nil {
		t.Fatal(err)
	}
	cons, err := js.CreateConsumer(t.Context(), "OBS", jetstream.ConsumerConfig{Durable: "c", AckPolicy: jetstream.AckExplicitPolicy})
	if err != nil {
		t.Fatal(err)
	}
	return &lab{t, dbtest.New(t), js, cons}
}

func (l *lab) send(subject string) {
	l.Helper()
	if _, err := l.js.Publish(l.Context(), subject, []byte("x")); err != nil {
		l.Fatal(err)
	}
}

func (l *lab) next() jetstream.Msg {
	l.Helper()
	msg, err := l.cons.Next(jetstream.FetchMaxWait(5 * time.Second))
	if err != nil {
		l.Fatal(err)
	}
	return msg
}

// start begins to work on the next message in a process of its own, which knows nothing of the
// ones before it.
func (l *lab) start() (msg jetstream.Msg, end func(), ok bool) {
	l.Helper()
	msg = l.next()
	end, ok, err := New(l.db.App, "OBS", slog.New(slog.DiscardHandler)).Begin(l.Context(), msg)
	if err != nil {
		l.Fatal(err)
	}
	return msg, end, ok
}

func (l *lab) count(table string) (n int) {
	l.Helper()
	if err := l.db.App.QueryRow(l.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		l.Fatal(err)
	}
	return n
}

// A message whose work never ends is put aside, and the next one gets its turn.
func TestIntegrationAMessageThatKillsItsReader(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.send("obs.example.bad")
	for n := range maxAttempts + 1 { // the first time is only noticed by the bus
		msg, _, ok := l.start()
		if !ok {
			t.Fatalf("it was put aside after %d attempts, want %d", n, maxAttempts+1)
		}
		_ = msg.Nak() // as if the process had died, and the bus had waited for long enough
	}
	if _, _, ok := l.start(); ok {
		t.Fatal("it goes on for ever")
	}
	l.send("obs.example.good")
	if msg := l.next(); msg.Subject() != "obs.example.good" {
		t.Errorf("the next message is %s, want the good one", msg.Subject())
	}
	var subject string
	var attempts int
	if err := l.db.App.QueryRow(t.Context(), `SELECT subject, attempts FROM bus_set_aside WHERE org_id = 'example' AND stream = 'OBS'`).Scan(&subject, &attempts); err != nil {
		t.Fatal(err)
	}
	if subject != "obs.example.bad" || attempts != maxAttempts {
		t.Errorf("put aside: %s after %d attempts, want obs.example.bad after %d", subject, attempts, maxAttempts)
	}
	if n := l.count("bus_attempts"); n != 0 {
		t.Errorf("%d attempts are left", n)
	}
}

// One that comes again for any other reason stays, however often that is.
func TestIntegrationAMessageThatOnlyFails(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.send("obs.example.unlucky")
	for n := range 5 * maxAttempts {
		msg, end, ok := l.start()
		if !ok {
			t.Fatalf("it was put aside after %d failures", n)
		}
		end()
		_ = msg.Nak()
	}
	if n := l.count("bus_attempts"); n != 0 {
		t.Errorf("%d attempts are left", n)
	}
}

// The work ended, but the database was away and couldn't be told.
// Whoever reads a message can also find out that it's no use.
func TestIntegrationAMessageThatIsPutAside(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.send("obs.example.odd")
	msg := l.next()
	_ = msg.Nak()
	msg = l.next()
	if err := New(l.db.App, "OBS", slog.New(slog.DiscardHandler)).Put(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
	l.send("obs.example.good")
	if msg := l.next(); msg.Subject() != "obs.example.good" {
		t.Errorf("the next message is %s, want the good one", msg.Subject())
	}
	var attempts int
	if err := l.db.App.QueryRow(t.Context(), `SELECT attempts FROM bus_set_aside WHERE org_id = 'example' AND subject = 'obs.example.odd'`).Scan(&attempts); err != nil || attempts != 2 {
		t.Errorf("%d attempts, want 2; %v", attempts, err)
	}
}

func TestIntegrationEndingWithoutADatabase(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	gone, err := pgxpool.NewWithConfig(t.Context(), l.db.App.Config())
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	k := New(l.db.App, "OBS", slog.New(slog.DiscardHandler))
	l.send("obs.example.unlucky")
	for n := range 3 * maxAttempts {
		msg := l.next()
		end, ok, err := k.Begin(t.Context(), msg)
		if err != nil || !ok {
			t.Fatalf("attempt %d: %t, %v", n, ok, err)
		}
		k.pool = gone
		end()
		k.pool = l.db.App
		_ = msg.Nak()
	}
	k.pool = gone
	if _, ok, err := k.Begin(t.Context(), l.next()); ok || err == nil {
		t.Errorf("without a database, Begin says %t, %v; want an error", ok, err)
	}
}

// People are told, once for each message. What it says about itself may be anything.
func TestIntegrationPeopleAreTold(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	if _, err := l.db.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('example', 'Example')`); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, subject string
		events        int
	}{
		{"an observation", "obs.example.hq.east.snapshot", 1},
		{"a subject that isn't text", "obs.example.hq.\xff", 2},
		{"nobody's", "obs.stranger.hq.east.snapshot", 2},
		{"the news about another one", "evt.example.bus.set_aside", 2},
	} {
		k := New(l.db.App, "OBS", slog.New(slog.DiscardHandler))
		l.send(tt.subject)
		for {
			msg := l.next()
			_, ok, err := k.Begin(t.Context(), msg)
			if err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}
			if !ok {
				break
			}
			_ = msg.Nak()
		}
		for _, count := range []string{
			`SELECT count(*) FROM events WHERE org_id = 'example' AND type = 'bus.set_aside'`,
			`SELECT count(*) FROM outbox WHERE subject = 'evt.example.bus.set_aside'`,
		} {
			var n int
			if err := l.db.App.QueryRow(t.Context(), count).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != tt.events {
				t.Errorf("%s: %s is %d, want %d", tt.name, count, n, tt.events)
			}
		}
	}
	if n := l.count("bus_set_aside"); n != 4 {
		t.Errorf("%d messages were put aside, want 4", n)
	}
}

// What was made of messages can be put aside as well. It's told once a day, however often it happens, and
// it stays where it was if the transaction doesn't go through.
func TestIntegrationWhatIsNoMessageIsPutAside(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	if _, err := l.db.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('example', 'Example')`); err != nil {
		t.Fatal(err)
	}
	k := New(l.db.App, "OBS", slog.New(slog.DiscardHandler))
	put := func(subject string, fails error) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), l.db.App, func(tx pgx.Tx) error {
			if err := k.PutData(t.Context(), tx, "example", subject, 3, []byte(`{"what": "it was"}`)); err != nil {
				t.Fatal(err)
			}
			return fails
		}); !errors.Is(err, fails) {
			t.Fatal(err)
		}
	}
	want := func(when string, n int) {
		t.Helper()
		if got, told := l.count("bus_set_aside"), l.count("outbox"); got != n || told != n || l.count("events") != n {
			t.Errorf("%s: %d were put aside and %d told, want %d", when, got, told, n)
		}
	}
	put("one", errors.New("something else failed"))
	want("after a rollback", 0)
	put("one", nil)
	put("one", nil)
	want("after the same twice", 1)
	put("another", nil)
	want("after another", 2)
	if _, err := l.db.App.Exec(t.Context(), `INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data)
		SELECT org_id, stream, seq, now() - interval '2 days', 'old', message_id, attempts, data FROM bus_set_aside WHERE subject = 'one'`); err != nil {
		t.Fatal(err)
	}
	put("old", nil)
	if n := l.count("events"); n != 3 {
		t.Errorf("two days later it's told %d times in all, want 3", n)
	}
}
