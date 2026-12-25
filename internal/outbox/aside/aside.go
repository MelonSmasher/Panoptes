// Package aside stops a message from bringing down its reader for ever.
//
// A message that isn't acknowledged comes again. That's right when the reader was stopped, or the
// database was away. But if it's the message that kills the process, by running it out of memory
// or by a mistake that it finds, then it comes back after every restart, and nothing else gets
// done.
//
// The bus counts how often it has delivered a message, but not why it had to. So a reader says in
// the database when it begins to work on a message that isn't new, and when it's through with it.
// What's left of that after a crash are the messages that it was working on. One that has done
// that maxAttempts times is put aside.
package aside

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const (
	// maxAttempts is how often work on a message may never end, not counting the first time.
	maxAttempts = 3
	// forgetAfter is how long an attempt counts. A stream that's made again counts from one, so
	// an old row could be about another message.
	forgetAfter = 24 * time.Hour
	// kept is how long a message stays that was put aside, and most how many of an organization's.
	kept = 30 * 24 * time.Hour
	most = 100
	// endTimeout is how long it may take to say that the work is over.
	endTimeout = 5 * time.Second
	// setAside is the type of the event that tells people.
	setAside = "bus.set_aside"
)

// Keeper looks after the messages of one stream. Several processes can share the work.
type Keeper struct {
	pool   *pgxpool.Pool
	stream string
	log    *slog.Logger

	mu sync.Mutex
	// survived has the messages whose work did end, but the database wouldn't hear of it.
	survived map[uint64]bool
}

// New returns a keeper.
func New(pool *pgxpool.Pool, stream string, log *slog.Logger) *Keeper {
	return &Keeper{pool: pool, stream: stream, log: log, survived: map[uint64]bool{}}
}

// New reports whether a message is delivered for the first time. All others have to be worked on
// one by one, each between Begin and end. Otherwise nobody can tell which one it was.
func (k *Keeper) New(msg jetstream.Msg) bool {
	meta, err := msg.Metadata()
	return err != nil || meta.NumDelivered <= 1
}

// Begin says that work on a message starts now. Call end when it's over, whatever came of it, also
// if the message has to come again. If ok is false, the message has been put aside, and there's
// nothing to do for it. If there's an error, it isn't known, and the message should come again.
//
// It does nothing for a new message.
func (k *Keeper) Begin(ctx context.Context, msg jetstream.Msg) (end func(), ok bool, err error) {
	nothing := func() {}
	meta, err := msg.Metadata()
	if err != nil || meta.NumDelivered <= 1 {
		return nothing, true, nil //nolint:nilerr // it isn't from a stream
	}
	seq := meta.Sequence.Stream
	k.mu.Lock()
	survived := k.survived[seq]
	delete(k.survived, seq)
	k.mu.Unlock()
	var started int
	if err := k.pool.QueryRow(ctx, `INSERT INTO bus_attempts AS a (org_id, stream, seq, started, last_started_at) VALUES ($1, $2, $3, 1, now())
		ON CONFLICT (org_id, stream, seq) DO UPDATE SET last_started_at = now(),
			started = CASE WHEN $4 OR a.last_started_at < now() - $5::interval THEN 1 ELSE a.started + 1 END
		RETURNING started`, org(msg), k.stream, int64(seq), survived, forgetAfter).Scan(&started); err != nil { //nolint:gosec // it counts up from 1
		return nothing, false, fmt.Errorf("aside: %w", err)
	}
	if started > maxAttempts {
		return nothing, false, k.put(ctx, msg, seq, started-1, "work on it never ends")
	}
	return func() { k.end(ctx, org(msg), seq) }, true, nil
}

// Put puts a message aside that can't ever be dealt with, because of what's in it. It's up to the
// caller to be sure of that: a message that failed because something else was broken has to come again,
// for as long as that takes.
func (k *Keeper) Put(ctx context.Context, msg jetstream.Msg) error {
	meta, err := msg.Metadata()
	if err != nil {
		return fmt.Errorf("aside: %w", err)
	}
	return k.put(ctx, msg, meta.Sequence.Stream, int(min(meta.NumDelivered, 1<<30)), "it fails every time") //nolint:gosec // it fits
}

// ItsOwnFault reports whether work on a message failed because of what's in the message, so that it would
// fail the next time too. Such a message is for Put, once it has failed often enough. If it isn't clear,
// it's not the message's fault: a database that's away, full or being changed can fail in any way, and it
// still answers when somebody asks whether it's there.
func ItsOwnFault(err error) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code[:min(2, len(pe.Code))] {
		case "22", "23", "54": // a value that can't be stored, one that breaks a rule, or too much of it
			return true
		}
		return false
	}
	var value *json.UnsupportedValueError
	var marshaler *json.MarshalerError
	return errors.Is(err, proto.Error) || errors.As(err, &value) || errors.As(err, &marshaler)
}

// org returns the organization that a message belongs to. On every subject it's the second part.
func org(msg jetstream.Msg) string {
	_, rest, _ := strings.Cut(msg.Subject(), ".")
	id, _, _ := strings.Cut(rest, ".")
	return text(id)
}

func (k *Keeper) end(ctx context.Context, org string, seq uint64) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endTimeout)
	defer cancel()
	if _, err := k.pool.Exec(ctx, `DELETE FROM bus_attempts WHERE org_id = $1 AND stream = $2 AND seq = $3`, org, k.stream, int64(seq)); err != nil { //nolint:gosec // it counts up from 1
		k.mu.Lock()
		defer k.mu.Unlock()
		k.survived[seq] = true
	}
}

// put puts a message aside, and takes it off the stream.
func (k *Keeper) put(ctx context.Context, msg jetstream.Msg, seq uint64, attempts int, why string) error {
	tx, err := k.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("aside: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // does nothing after a commit
	id, subject := text(msg.Headers().Get(nats.MsgIdHdr)), text(msg.Subject())
	if _, err := tx.Exec(ctx, `DELETE FROM bus_attempts WHERE org_id = $1 AND stream = $2 AND seq = $3 OR last_started_at < now() - $4::interval`,
		org(msg), k.stream, int64(seq), forgetAfter); err != nil { //nolint:gosec // it counts up from 1
		return fmt.Errorf("aside: putting a message aside: %w", err)
	}
	if err := k.keep(ctx, tx, org(msg), seq, subject, id, attempts, msg.Data()); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("aside: putting a message aside: %w", err)
	}
	k.log.ErrorContext(ctx, "put a message aside; see the table bus_set_aside",
		"reason", why, "stream", k.stream, "seq", seq, "subject", subject, "id", id, "attempts", attempts)
	if err := msg.TermWithReason(why); err != nil && !errors.Is(err, jetstream.ErrMsgAlreadyAckd) {
		// It comes again, and starts to count from one.
		k.log.WarnContext(ctx, "couldn't take a message off its stream", "seq", seq, "error", err)
	}
	return nil
}

// PutData puts something aside that was made of messages and can't be dealt with, though they could, in the
// transaction that takes it away from where it was. subject says what it is, for people. If the same was put
// aside within a day, that's all they get.
func (k *Keeper) PutData(ctx context.Context, tx pgx.Tx, org, subject string, attempts int, data []byte) error {
	var again bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM bus_set_aside WHERE org_id = $1 AND stream = $2 AND seq = 0
		AND subject = $3 AND set_aside_at > now() - interval '1 day')`, org, k.stream, text(subject)).Scan(&again); err != nil {
		return fmt.Errorf("aside: looking for an earlier one: %w", err)
	}
	if again {
		return nil
	}
	return k.keep(ctx, tx, org, 0, text(subject), "", attempts, data)
}

// keep keeps something that was put aside, and tells people. What isn't a message has the number 0.
func (k *Keeper) keep(ctx context.Context, tx pgx.Tx, org string, seq uint64, subject, id string, attempts int, data []byte) error {
	if _, err := tx.Exec(ctx, `INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data)
		VALUES ($1, $2, $3, now(), $4, $5, $6, $7)`, org, k.stream, int64(seq), subject, id, attempts, data); err != nil { //nolint:gosec // it counts up from 1
		return fmt.Errorf("aside: keeping what's put aside: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM bus_set_aside WHERE set_aside_at < now() - $1::interval
		OR org_id = $2 AND (stream, seq, set_aside_at) IN (
			SELECT stream, seq, set_aside_at FROM bus_set_aside WHERE org_id = $2 ORDER BY set_aside_at DESC OFFSET $3)`, kept, org, most); err != nil {
		return fmt.Errorf("aside: forgetting what was put aside long ago: %w", err)
	}
	return k.tell(ctx, tx, org, subject, attempts)
}

// tell tells people about it. It says nothing about messages of an organization that isn't there,
// or about one that said this of another message, or it could go on for ever.
func (k *Keeper) tell(ctx context.Context, tx pgx.Tx, org, subject string, attempts int) error {
	var known bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM organizations WHERE org_id = $1)`, org).Scan(&known); err != nil {
		return fmt.Errorf("aside: looking for the organization: %w", err)
	}
	if !known || subject == wire.EventSubject(org, setAside) {
		return nil
	}
	ev := &eventsv1.Event{
		EventId: db.NewID(), OrgId: org, OccurredAt: timestamppb.Now(),
		Detail: &eventsv1.Event_BusSetAside{BusSetAside: &eventsv1.BusSetAside{
			Stream: k.stream, Subject: subject, Attempts: uint32(attempts), //nolint:gosec // it's a few
		}},
	}
	raw, err := proto.Marshal(ev)
	if err != nil {
		return fmt.Errorf("aside: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)`,
		org, ev.GetEventId(), ev.GetOccurredAt().AsTime(), setAside, raw); err != nil {
		return fmt.Errorf("aside: logging that a message was put aside: %w", err)
	}
	b := &outbox.Batch{}
	b.Event(ev)
	return b.Write(ctx, tx)
}

// text returns what the database can store of something that may have any bytes in it.
func text(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "?")
}
