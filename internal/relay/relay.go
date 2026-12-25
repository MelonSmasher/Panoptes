// Package relay publishes the outbox to JetStream.
//
// It claims one shard of the outbox at a time with an advisory lock that lives as long as
// its transaction, publishes the oldest rows, waits for NATS to acknowledge them, and
// deletes them before it commits. So:
//
//   - Nothing is lost. A row is deleted only after NATS has stored the message. If the
//     relay dies in between, the lock goes with its connection, and the next relay
//     publishes the row again under the same Nats-Msg-Id.
//   - Any number of relays can run. No two work on the same shard, and so never on the
//     same subject.
//   - Writers never wait for the relay, however slow NATS is.
package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Config tunes a relay. Zero fields get defaults.
type Config struct {
	// Batch is the most messages published at a time. Default 256.
	Batch int
	// Poll is how often to look at an empty outbox. Default 250 ms. Polling costs one cheap
	// query. NOTIFY would make every commit that writes to the outbox take turns.
	Poll time.Duration
	// PublishTimeout is how long NATS has to acknowledge a message. Default 5 s.
	PublishTimeout time.Duration
	// RetryMin and RetryMax bound the wait before a message that failed is tried again. It
	// doubles with each attempt. Defaults 1 s and 30 s.
	RetryMin, RetryMax time.Duration
	// Replicas is how many NATS servers keep a copy of each stream. Default 1.
	Replicas int
	// ObservationBytes is how much StreamObservations holds. Default DefaultObservationBytes.
	ObservationBytes int64
	// Check is how often to make sure that the streams and consumers are all there. A role whose
	// consumer was deleted can't make another. Default 1 minute.
	Check time.Duration

	// For tests.
	eventBytes, jobBytes, triggerBytes int64
}

func (c Config) withDefaults() Config {
	or := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
	}
	if c.Batch <= 0 {
		c.Batch = 256
	}
	or(&c.Poll, 250*time.Millisecond)
	or(&c.PublishTimeout, 5*time.Second)
	or(&c.RetryMin, time.Second)
	or(&c.RetryMax, 30*time.Second)
	or(&c.Check, time.Minute)
	c.Replicas = max(c.Replicas, 1)
	for _, b := range []struct {
		value *int64
		def   int64
	}{{&c.ObservationBytes, DefaultObservationBytes}, {&c.eventBytes, eventBytes}, {&c.jobBytes, jobBytes}, {&c.triggerBytes, triggerBytes}} {
		if *b.value <= 0 {
			*b.value = b.def
		}
	}
	return c
}

// lockClass is the first half of the advisory locks on shards. The shard is the second.
const lockClass int32 = 0x6f757462

// ready is an SQL condition: that it's time to publish the message o, or to try it again. $2 is longer
// than one ever waits. So if it's to go even later, that was written while the clock was ahead, and
// nothing would come of it until the clock gets there.
const ready = `(o.available_at <= now() OR o.available_at > now() + $2::interval)`

// farOff is that time.
func (c Config) farOff() time.Duration { return max(10*time.Minute, 2*c.RetryMax) }

// markTimeout is how long the database has to take a batch and to mark it as published,
// on top of PublishTimeout.
const markTimeout = 10 * time.Second

// errDisconnected means there's no connection to NATS, so nothing can be published. It's
// not the fault of any message.
var errDisconnected = errors.New("relay: not connected to NATS")

// Relay publishes outbox rows.
type Relay struct {
	pool *pgxpool.Pool
	nc   *nats.Conn
	js   jetstream.JetStream
	cfg  Config
	log  *slog.Logger

	haveStreams bool // and the bucket and consumers; cleared when one turns out to be missing
	checked     time.Time
	// spaces are the address spaces whose consumers for jobs are there, and looked is when that
	// was last compared with the database.
	spaces map[string]bool
	looked time.Time
	tidied time.Time // when old configs were last deleted
	// filling has the streams that people know are filling up.
	filling map[string]bool

	// step is for tests. It's called with "claimed" before a batch is published, and with
	// "published" before it's marked.
	step func(string)
}

// New returns a relay. Its NATS connection should have no reconnect buffer
// (nats.ReconnectBufSize(-1)): a buffered message goes out whenever the connection comes
// back, which may be after another relay has published something newer.
func New(pool *pgxpool.Pool, nc *nats.Conn, cfg Config, log *slog.Logger) (*Relay, error) {
	cfg = cfg.withDefaults()
	js, err := jetstream.New(nc,
		jetstream.WithPublishAsyncMaxPending(cfg.Batch),
		jetstream.WithPublishAsyncTimeout(cfg.PublishTimeout))
	if err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	return &Relay{pool: pool, nc: nc, js: js, cfg: cfg, log: log, spaces: map[string]bool{}, filling: map[string]bool{}, step: func(string) {}}, nil
}

// Run relays until ctx is cancelled, then finishes the batch it's on and returns nil. It
// rides out failures of NATS and of the database. Call it once.
func (r *Relay) Run(ctx context.Context) error {
	connected, failures := true, 0
	for ctx.Err() == nil {
		n, err := r.pass(ctx)
		wait := r.cfg.Poll
		switch {
		case ctx.Err() != nil:
			// Shutting down, which is why anything that failed did.
		case errors.Is(err, errDisconnected):
			// The client reconnects by itself, and asking it costs nothing.
			if connected {
				r.log.WarnContext(ctx, "not connected to NATS; messages wait in the outbox")
			}
			connected = false
		case err != nil:
			failures++
			wait = time.Duration(min(failures, 5)) * r.cfg.RetryMin
			r.log.ErrorContext(ctx, "relaying failed", "error", err, "retry_in", wait)
		default:
			if !connected {
				r.log.InfoContext(ctx, "connected to NATS again")
			}
			connected, failures = true, 0
			if n > 0 {
				continue // there may be more
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	return nil
}

const (
	// spacesEvery is how often to look for new address spaces.
	spacesEvery = 5 * time.Second
	// tidyEvery is how often to delete eye configs that nobody needs any more.
	tidyEvery = time.Hour
)

// pass relays up to one batch from every shard that has something ready, and returns how
// many messages it published.
func (r *Relay) pass(ctx context.Context) (int, error) {
	if !r.nc.IsConnected() {
		return 0, errDisconnected
	}
	if !r.haveStreams || time.Since(r.checked) >= r.cfg.Check {
		info, err := ensureStreams(ctx, r.js, r.cfg)
		switch {
		case err != nil && !r.haveStreams:
			return 0, err
		case err != nil && ctx.Err() == nil:
			// As far as anyone knows, they're still there, so go on.
			r.log.WarnContext(ctx, "couldn't check the streams", "error", err)
		case err == nil:
			if err := r.watchFilling(ctx, info); err != nil && ctx.Err() == nil {
				r.log.WarnContext(ctx, "couldn't tell anyone that a stream is filling up", "error", err)
			}
		}
		r.haveStreams, r.checked, r.looked = true, time.Now(), time.Time{}
		clear(r.spaces)
	}
	// A new address space shouldn't have to wait long for its workers.
	if time.Since(r.looked) >= min(r.cfg.Check, spacesEvery) {
		if err := EnsureJobConsumers(ctx, r.js, r.pool, r.spaces); err != nil && ctx.Err() == nil {
			r.log.WarnContext(ctx, "some workers may not get their jobs", "error", err)
		}
		r.looked = time.Now()
	}
	if time.Since(r.tidied) >= tidyEvery {
		if n, err := outbox.DeleteOldEyeConfigs(ctx, r.pool); err != nil && ctx.Err() == nil {
			r.log.WarnContext(ctx, "old eye configs stay for now", "error", err)
		} else if n > 0 {
			r.log.InfoContext(ctx, "deleted old eye configs", "configs", n)
		}
		r.tidied = time.Now()
	}
	shards, err := r.readyShards(ctx)
	if err != nil {
		return 0, err
	}
	// In a random order, so that relays spread out over the shards, and one shard's
	// trouble doesn't always hold up the same others.
	rand.Shuffle(len(shards), func(i, j int) { shards[i], shards[j] = shards[j], shards[i] })
	total := 0
	for i := 0; i < len(shards) && ctx.Err() == nil; i++ {
		n, err := r.relayShard(ctx, shards[i])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (r *Relay) readyShards(ctx context.Context) ([]int32, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT s::int FROM generate_series(0, $1::int - 1) AS s
		WHERE EXISTS (SELECT 1 FROM outbox o WHERE o.shard = s AND `+ready+`)`, outbox.Shards, r.cfg.farOff())
	if err != nil {
		return nil, fmt.Errorf("relay: looking for messages: %w", err)
	}
	shards, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return nil, fmt.Errorf("relay: looking for messages: %w", err)
	}
	return shards, nil
}

type message struct {
	Seq        int64
	ID         string
	Subject    string
	Type       string // "" on a row from before types were stored
	LatestOnly bool
	Payload    []byte
	Attempts   int
}

// relayShard publishes one batch from a shard, unless another relay is working on it.
func (r *Relay) relayShard(ctx context.Context, shard int32) (int, error) {
	// A batch that's been started is finished, even during a shutdown. Dropping it would
	// lose nothing, but would publish it twice.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.PublishTimeout+markTimeout)
	defer cancel()

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("relay: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // does nothing after a commit

	var locked bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1, $2)", lockClass, shard).Scan(&locked); err != nil {
		return 0, fmt.Errorf("relay: claiming shard %d: %w", shard, err)
	}
	if !locked {
		return 0, nil
	}
	batch, err := r.claim(ctx, tx, shard)
	if err != nil || len(batch) == 0 {
		return 0, err
	}
	r.step("claimed")
	errs := r.publish(ctx, batch)
	r.step("published")
	n, disconnected, err := r.mark(ctx, tx, batch, errs)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("relay: marking messages as published: %w", err)
	}
	if disconnected {
		return n, errDisconnected
	}
	return n, nil
}

// claim reads the oldest messages that are ready. It's a statement of its own, after the
// lock, so that it sees what the shard's last holder committed.
//
// Of the messages on a subject where only the latest counts, it returns only that one. An
// older one is never published once a newer one exists, even if the newer one is waiting
// to be tried again.
func (r *Relay) claim(ctx context.Context, tx pgx.Tx, shard int32) ([]message, error) {
	rows, err := tx.Query(ctx, `
		SELECT o.seq, o.id, o.subject, coalesce(o.message_type, ''), o.latest_only, o.payload, o.attempts
		FROM outbox o
		WHERE o.shard = $1 AND `+ready+`
			AND NOT (o.latest_only AND EXISTS (
				SELECT 1 FROM outbox n WHERE n.latest_only AND n.subject = o.subject AND n.seq > o.seq))
		ORDER BY o.seq
		LIMIT $3`, shard, r.cfg.farOff(), r.cfg.Batch)
	if err != nil {
		return nil, fmt.Errorf("relay: reading shard %d: %w", shard, err)
	}
	batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[message])
	if err != nil {
		return nil, fmt.Errorf("relay: reading shard %d: %w", shard, err)
	}
	return batch, nil
}

// publish sends a batch and waits until every message is acknowledged or has failed. The
// error at each index is that message's.
func (r *Relay) publish(ctx context.Context, batch []message) []error {
	acks, errs := make([]jetstream.PubAckFuture, len(batch)), make([]error, len(batch))
	for i, m := range batch {
		if m.Type == "" {
			if m.Type, errs[i] = wire.NameOn(m.Subject); errs[i] != nil {
				continue
			}
		}
		msg := &nats.Msg{Subject: m.Subject, Header: nats.Header{wire.TypeHeader: {m.Type}}, Data: m.Payload}
		acks[i], errs[i] = r.js.PublishMsgAsync(msg, jetstream.WithMsgID(m.ID))
	}
	for i, ack := range acks {
		if errs[i] != nil {
			continue
		}
		select {
		case <-ack.Ok():
		case errs[i] = <-ack.Err():
		case <-ctx.Done():
			errs[i] = ctx.Err()
		}
	}
	return errs
}

// mark deletes what was published, along with the older messages it replaced, and
// schedules another attempt for what failed. It returns how many were published, and
// whether the connection to NATS was lost on the way.
func (r *Relay) mark(ctx context.Context, tx pgx.Tx, batch []message, errs []error) (n int, disconnected bool, err error) {
	var (
		done           []int64  // seq
		latestSubjects []string // by subject, up to latestSeqs
		latestSeqs     []int64
		failed         []int64 // seq
		reasons        []string
		waits          []int64 // milliseconds
	)
	for i, m := range batch {
		switch err := errs[i]; {
		case err == nil:
			n++
			if m.LatestOnly {
				latestSubjects, latestSeqs = append(latestSubjects, m.Subject), append(latestSeqs, m.Seq)
			} else {
				done = append(done, m.Seq)
			}
		case connectionLost(err):
			disconnected = true
		default:
			// This message was refused, or its stream isn't there. Put it aside so that the
			// ones behind it get their turn. It's never given up on.
			if errors.Is(err, jetstream.ErrNoStreamResponse) {
				r.haveStreams = false
			}
			wait := backoff(r.cfg.RetryMin, r.cfg.RetryMax, m.Attempts)
			failed, waits = append(failed, m.Seq), append(waits, wait.Milliseconds())
			reasons = append(reasons, strings.ToValidUTF8(err.Error(), "?"))
			r.log.WarnContext(ctx, "publishing a message failed",
				"subject", m.Subject, "id", m.ID, "attempt", m.Attempts+1, "retry_in", wait, "error", err)
		}
	}
	for _, stmt := range []struct {
		sql  string
		skip bool
		args []any
	}{
		{`DELETE FROM outbox WHERE seq = ANY($1::bigint[])`, len(done) == 0, []any{done}},
		{`DELETE FROM outbox o USING unnest($1::text[], $2::bigint[]) AS p (subject, seq)
			WHERE o.latest_only AND o.subject = p.subject AND o.seq <= p.seq`,
			len(latestSeqs) == 0, []any{latestSubjects, latestSeqs}},
		{`UPDATE outbox o SET attempts = o.attempts + 1, last_error = f.reason,
				available_at = clock_timestamp() + f.wait * interval '1 millisecond'
			FROM unnest($1::bigint[], $2::text[], $3::bigint[]) AS f (seq, reason, wait)
			WHERE o.seq = f.seq`, len(failed) == 0, []any{failed, reasons, waits}},
	} {
		if stmt.skip {
			continue
		}
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			return 0, false, fmt.Errorf("relay: marking messages as published: %w", err)
		}
	}
	return n, disconnected, nil
}

// connectionLost reports whether publishing failed because the connection did.
func connectionLost(err error) bool {
	for _, lost := range []error{
		nats.ErrDisconnected, nats.ErrConnectionClosed, nats.ErrConnectionReconnecting, nats.ErrReconnectBufExceeded,
	} {
		if errors.Is(err, lost) {
			return true
		}
	}
	return false
}

// backoff is how long to wait after a failure, given how many came before it.
func backoff(shortest, longest time.Duration, before int) time.Duration {
	wait := shortest
	for range before {
		if wait >= longest {
			break
		}
		wait *= 2
	}
	return min(wait, longest)
}
