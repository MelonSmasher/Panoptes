package ingest

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

type bigHeaderMsg struct {
	jetstream.Msg
	id string
}

func (m bigHeaderMsg) Subject() string           { return "obs.acme.hq.east.passive" }
func (m bigHeaderMsg) Headers() nats.Header      { return nats.Header{nats.MsgIdHdr: {m.id}} }
func (bigHeaderMsg) TermWithReason(string) error { return nil }

// A message dropped with a huge message ID, as a hostile client can send, mustn't write that whole ID
// into the log, or a flood of them washes everything else out.
func TestTerminateKeepsTheLoggedIDShort(t *testing.T) {
	var buf bytes.Buffer
	i := &Ingest{log: slog.New(slog.NewTextHandler(&buf, nil))}
	i.terminate(bigHeaderMsg{id: strings.Repeat("a", 60<<10)}, reject(ReasonMalformed, "not an envelope"))
	if buf.Len() > 1000 {
		t.Errorf("the log line is %d bytes; the 60 KB id wasn't kept short", buf.Len())
	}
}
