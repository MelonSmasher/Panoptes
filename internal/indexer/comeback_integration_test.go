//go:build integration

package indexer

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/relay"
)

// comeback is a message that has been delivered before. It notes what's done with it.
type comeback struct {
	jetstream.Msg
	subject string
	settled string
}

func (m *comeback) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{Sequence: jetstream.SequencePair{Stream: 7}, NumDelivered: 5, Timestamp: time.Now()}, nil
}
func (m *comeback) Subject() string                    { return m.subject }
func (m *comeback) Headers() nats.Header               { return nil }
func (m *comeback) Data() []byte                       { return []byte("junk") }
func (m *comeback) InProgress() error                  { return nil }
func (m *comeback) Ack() error                         { m.settled = "ack"; return nil }
func (m *comeback) Nak() error                         { m.settled = "nak"; return nil }
func (m *comeback) NakWithDelay(time.Duration) error   { m.settled = "nak"; return nil }
func (m *comeback) TermWithReason(reason string) error { m.settled = reason; return nil }

// A message that keeps bringing down this program is put aside. Any other that comes back is
// worked on.
func TestIntegrationMessagesThatComeBack(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	x := r.indexer(Config{})
	pool := x.pool
	take := func(attempts int) (settled string, left, aside int) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), `INSERT INTO bus_attempts (org_id, stream, seq, started, last_started_at) VALUES ('example', $1, 7, $2, now())`, relay.StreamIndex, attempts); err != nil {
			t.Fatal(err)
		}
		msg := &comeback{subject: "junk.example"}
		_ = x.take(t.Context(), []jetstream.Msg{msg})
		if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM bus_attempts), (SELECT count(*) FROM bus_set_aside WHERE stream = $1)`, relay.StreamIndex).Scan(&left, &aside); err != nil {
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
