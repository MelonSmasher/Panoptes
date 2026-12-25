//go:build integration

package results

import (
	"cmp"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// comeback is a message that has been delivered before. It notes what's done with it.
type comeback struct {
	jetstream.Msg
	subject string
	settled string
	data    []byte
	times   uint64 // how often it has been delivered; zero: five times
	wait    time.Duration
}

func (m *comeback) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{Sequence: jetstream.SequencePair{Stream: 7}, NumDelivered: cmp.Or(m.times, 5), Timestamp: time.Now()}, nil
}
func (m *comeback) Subject() string                    { return m.subject }
func (m *comeback) Headers() nats.Header               { return nil }
func (m *comeback) Data() []byte                       { return []byte(cmp.Or(string(m.data), "junk")) }
func (m *comeback) InProgress() error                  { return nil }
func (m *comeback) Ack() error                         { m.settled = "ack"; return nil }
func (m *comeback) Nak() error                         { m.settled = "nak"; return nil }
func (m *comeback) NakWithDelay(d time.Duration) error { m.settled, m.wait = "nak", d; return nil }
func (m *comeback) TermWithReason(reason string) error { m.settled = reason; return nil }

// A message that keeps bringing down this program is put aside. Any other that comes back is
// worked on.
func TestIntegrationMessagesThatComeBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	pool, r := w.r.pool, w.r
	take := func(attempts int) (settled string, left, aside int) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), `INSERT INTO bus_attempts (org_id, stream, seq, started, last_started_at) VALUES ('example', $1, 7, $2, now())`, relay.StreamResults, attempts); err != nil {
			t.Fatal(err)
		}
		msg := &comeback{subject: "junk.example"}
		r.take(t.Context(), msg)
		if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM bus_attempts), (SELECT count(*) FROM bus_set_aside WHERE stream = $1)`, relay.StreamResults).Scan(&left, &aside); err != nil {
			t.Fatal(err)
		}
		return msg.settled, left, aside
	}
	if settled, left, aside := take(1); settled == "" || settled == "work on it never ends" || left != 0 || aside != 0 {
		t.Errorf("after one attempt: %q, with %d attempts left and %d put aside; want it worked on", settled, left, aside)
	}
	if settled, left, aside := take(3); settled != "work on it never ends" || left != 0 || aside != 1 {
		t.Errorf("after three attempts: %q, with %d attempts left and %d put aside; want it put aside", settled, left, aside)
	}
}

// A result that can't be applied because the database has a problem waits until that's over, however
// long it takes. One that can't be applied because of what's in it is put aside in the end.
func TestIntegrationResultsThatFail(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	res := w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
	_, data, err := res.Wrap(res.Result)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.Background()) }()
	// failing has the database fail with this code.
	failing := func(code string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), `CREATE OR REPLACE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'a test' USING ERRCODE = '`+code+`'; END $$`); err != nil {
			t.Fatal(err)
		}
	}
	failing("53100")
	if _, err := owner.Exec(t.Context(), `CREATE TRIGGER fail BEFORE INSERT ON active_services FOR EACH ROW EXECUTE FUNCTION public.fail()`); err != nil {
		t.Fatal(err)
	}
	aside := func() (n int) {
		t.Helper()
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM bus_set_aside`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const job = `SELECT coalesce(outcome, 'open') FROM enrichment_jobs ORDER BY issued_at DESC LIMIT 1`
	take := func(times uint64) *comeback {
		m := &comeback{subject: res.ResultSubject(), data: data, times: times}
		w.r.take(t.Context(), m)
		return m
	}
	for _, code := range []string{"53100", "40001", "57P03", "42501", "XX000"} { // a full disk, a conflict, starting up, a missing privilege, a bug
		failing(code)
		if m := take(5000); m.settled != "nak" || m.wait != maxWait || aside() != 0 {
			t.Errorf("after 5000 tries and the error %s: %q, to be tried again in %v, and %d are put aside", code, m.settled, m.wait, aside())
		}
	}
	failing("22021")
	if m := take(maxDeliveries - 1); m.settled != "nak" || aside() != 0 {
		t.Errorf("its own fault, but not often enough: %q, and %d are put aside", m.settled, aside())
	}
	if m := take(maxDeliveries); m.settled != "it fails every time" || aside() != 1 {
		t.Errorf("its own fault, too often: %q, and %d are put aside", m.settled, aside())
	}
	w.want("nobody waits for it any more", job, "cut_short")
	if _, err := owner.Exec(t.Context(), `DROP TRIGGER fail ON active_services`); err != nil {
		t.Fatal(err)
	}
	w.step(time.Hour)
	res = w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
	if _, data, err = res.Wrap(res.Result); err != nil {
		t.Fatal(err)
	}
	if m := take(5001); m.settled != "ack" {
		t.Errorf("once the database is well again: %q", m.settled)
	}
	w.want("the service", `SELECT port FROM active_services`, "22")
	w.want("the next job", job, "complete")
}

// A database that isn't there at all is no reason to lose anything either.
func TestIntegrationResultsWithoutADatabase(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	gone, err := pgxpool.NewWithConfig(t.Context(), w.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	r, err := New(gone, nil, Config{Now: w.r.cfg.Now}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	res := w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
	_, data, err := res.Wrap(res.Result)
	if err != nil {
		t.Fatal(err)
	}
	for _, times := range []uint64{1, 20, 5000} {
		for what, f := range map[string]func(context.Context, jetstream.Msg){"take": r.take, "handle": r.handle} {
			m := &comeback{subject: res.ResultSubject(), data: data, times: times}
			if f(t.Context(), m); m.settled != "nak" {
				t.Errorf("%s, try %d: %q, want it to come again", what, times, m.settled)
			}
		}
	}
}

func TestHowLongAResultWaits(t *testing.T) {
	t.Parallel()
	for deliveries, want := range map[uint64]time.Duration{0: 10 * time.Second, 1: 10 * time.Second, 2: 20 * time.Second, 5: 160 * time.Second, 6: maxWait, 1 << 40: maxWait} {
		if got := again(10*time.Second, deliveries); got != want {
			t.Errorf("after %d: %v, want %v", deliveries, got, want)
		}
	}
}
