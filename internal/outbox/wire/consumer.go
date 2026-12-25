package wire

import (
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
)

var (
	// ErrUnknownType means the message is of a type this program doesn't know.
	ErrUnknownType = errors.New("unknown message type")
	// ErrWrongSubject means the message, or its organization, doesn't belong on its subject.
	ErrWrongSubject = errors.New("message on the wrong subject")
	// ErrMalformed means the message can't be decoded.
	ErrMalformed = errors.New("malformed message")
)

// Message is a message that has passed every check.
type Message struct {
	// ID is the Nats-Msg-Id.
	ID      string
	Subject string
	OrgID   string
	// Rest is what the pattern's other wildcards stand for, such as the device of an index
	// trigger.
	Rest []string
	// Body is a message of the type registered for the pattern, or of one of its older types.
	Body proto.Message
}

// Consumer reads the messages of one pattern of subjects.
type Consumer struct {
	typ     Type
	orgID   string
	log     *slog.Logger
	dropped atomic.Uint64
}

// NewConsumer returns a consumer for a pattern, such as Events. With an orgID, messages of
// other organizations are refused.
//
// It fails if this program has no type for the pattern. Otherwise a forgotten import would
// throw every message away.
func NewConsumer(pattern, orgID string, log *slog.Logger) (*Consumer, error) {
	for _, t := range registered {
		if t.Pattern == pattern {
			return &Consumer{typ: t, orgID: orgID, log: log}, nil
		}
	}
	return nil, fmt.Errorf("wire: %w: none is registered for %s", ErrUnknownType, pattern)
}

// Open checks and decodes a message from a stream. If it returns false, the message is
// dealt with, and the caller goes on to the next one.
//
// A message it can't read is terminated, counted and logged. It's never handed back with
// a negative acknowledgement: delivering it again can't help, and would go on forever.
func (c *Consumer) Open(msg jetstream.Msg) (*Message, bool) {
	m, err := c.Decode(msg.Subject(), msg.Headers(), msg.Data())
	if err == nil {
		return m, true
	}
	n := c.dropped.Add(1)
	log := c.log.With("subject", msg.Subject(), "type", msg.Headers().Get(TypeHeader), "id", msg.Headers().Get(nats.MsgIdHdr))
	log.Error("dropped a message", "error", err, "dropped", n)
	reason := ErrMalformed
	for _, r := range []error{ErrUnknownType, ErrWrongSubject} {
		if errors.Is(err, r) {
			reason = r
		}
	}
	if err := msg.TermWithReason(reason.Error()); err != nil {
		log.Warn("couldn't terminate the message, so it will be delivered again", "error", err)
	}
	return nil, false
}

// Dropped returns how many messages Open has terminated.
func (c *Consumer) Dropped() uint64 { return c.dropped.Load() }

// Decode checks and decodes a message that isn't from a stream, such as a command. The
// error is one of this package's.
func (c *Consumer) Decode(subject string, header nats.Header, data []byte) (*Message, error) {
	wild, ok := match(c.typ.Pattern, subject)
	if !ok {
		return nil, fmt.Errorf("%w: %s isn't one of %s", ErrWrongSubject, subject, c.typ.Pattern)
	}
	if c.orgID != "" && wild[0] != c.orgID {
		return nil, fmt.Errorf("%w: it's for another organization", ErrWrongSubject)
	}
	name := header.Get(TypeHeader)
	typ := c.typ.find(name)
	if typ == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownType, name)
	}
	body := typ.New().Interface()
	if err := proto.Unmarshal(data, body); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := c.typ.checkIDs(subject, body); err != nil {
		return nil, err
	}
	return &Message{ID: header.Get(nats.MsgIdHdr), Subject: subject, OrgID: wild[0], Rest: wild[1:], Body: body}, nil
}
