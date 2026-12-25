//go:build integration

package notifier

import (
	"cmp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// comeback is a message that has been delivered before. It notes what's done with it.
type comeback struct {
	jetstream.Msg
	subject string
	settled string
	data    []byte
	header  nats.Header
	times   uint64 // how often it has been delivered; zero: five times
}

func (m *comeback) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{Sequence: jetstream.SequencePair{Stream: 7}, NumDelivered: cmp.Or(m.times, 5), Timestamp: time.Now()}, nil
}
func (m *comeback) Subject() string                    { return m.subject }
func (m *comeback) Headers() nats.Header               { return m.header }
func (m *comeback) Data() []byte                       { return []byte(cmp.Or(string(m.data), "junk")) }
func (m *comeback) InProgress() error                  { return nil }
func (m *comeback) Ack() error                         { m.settled = "ack"; return nil }
func (m *comeback) Nak() error                         { m.settled = "nak"; return nil }
func (m *comeback) NakWithDelay(time.Duration) error   { m.settled = "nak"; return nil }
func (m *comeback) TermWithReason(reason string) error { m.settled = reason; return nil }

// A message that keeps bringing down this program is put aside. Any other that comes back is
// worked on.
func TestIntegrationMessagesThatComeBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, &outside{})
	pool := n.pool
	take := func(attempts int) (settled string, left, aside int) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), `INSERT INTO bus_attempts (org_id, stream, seq, started, last_started_at) VALUES ('example', $1, 7, $2, now())`, relay.StreamEvents, attempts); err != nil {
			t.Fatal(err)
		}
		msg := &comeback{subject: "junk.example"}
		_ = n.take(t.Context(), msg)
		if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM bus_attempts), (SELECT count(*) FROM bus_set_aside WHERE stream = $1)`, relay.StreamEvents).Scan(&left, &aside); err != nil {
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

// An event that can't be turned into alerts because the database has a problem waits until that's over,
// however long it takes: a full disk still answers when it's asked whether it's there. One that fails
// because of what's in it is put aside, and people hear of that.
func TestIntegrationEventsThatFail(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, &outside{})
	w.subscribe(t, to(w.hook(t, "hook")))
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()
	do := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	failing := func(code string) {
		t.Helper()
		do(`CREATE OR REPLACE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'a test' USING ERRCODE = '` + code + `'; END $$`)
	}
	failing("53100")
	do(`CREATE TRIGGER fail BEFORE INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION public.fail()`)
	ev := w.newDevice("printer")
	data, err := proto.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	take := func(times uint64) (settled string) {
		m := &comeback{subject: wire.EventSubject("acme", "device.new"), data: data, header: nats.Header{wire.TypeHeader: {string(ev.ProtoReflect().Descriptor().FullName())}}, times: times}
		_ = n.take(t.Context(), m)
		return m.settled
	}
	for _, code := range []string{"53100", "25006", "40001", "57P03", "42501", "XX000"} { // a full disk, only reading, a conflict, starting up, a missing privilege, a bug
		failing(code)
		if got := take(5000); got != "nak" {
			t.Errorf("after 5000 tries and the error %s: %q", code, got)
		}
	}
	w.want(t, "what's put aside", `SELECT seq::text FROM bus_set_aside`)
	failing("22021")
	if got := take(tries - 1); got != "nak" {
		t.Errorf("its own fault, but not often enough: %q", got)
	}
	if got := take(tries); got != "it fails every time" {
		t.Errorf("its own fault, too often: %q", got)
	}
	w.want(t, "what's put aside in the end", `SELECT seq::text FROM bus_set_aside`, "7")
	w.want(t, "what people hear", `SELECT type FROM events`, "bus.set_aside")
	do(`DROP TRIGGER fail ON alerts`)
	if got := take(5001); got != "ack" {
		t.Errorf("once the database is well again: %q", got)
	}
	w.want(t, "the alert", `SELECT alert_id FROM alerts`, ev.GetEventId())
}
