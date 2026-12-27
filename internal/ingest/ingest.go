// Package ingest is the correlator: it turns what eyes observe into devices, addresses,
// services and events, in Postgres.
//
// Eyes send observations, never conclusions. Ingest checks each message against the subject
// it arrived on and against what the eye was told to look at, puts snapshots together from
// their chunks, and reads the evidence out of them. The rules for who is who are in package
// identity, and what they decide is written by package inventory, with the events and index
// triggers that follow, in the transaction that also records that the message was received.
//
// Every message can come twice, and in any order. Evidence counts once, by its own time, so
// a message is acknowledged after its transaction has committed, and whatever goes wrong in
// between only means that the work is done again. Several processes can share the work.
//
// Messages that can't be read are terminated, counted and logged. They're never handed back,
// because delivering them again can't help.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox/aside"
	"github.com/melonsmasher/panoptes/internal/relay"
)

const (
	// batchSize is how many messages are worked on together. A chunk can be a megabyte.
	batchSize = 64
	// switchBytes is how large the snapshots of switches are together at most that are worked on in one transaction. Most have some
	// 10 kB. Whoever changes something about a switch waits for the end of it.
	switchBytes = 1 << 20
	// idleWait is how long to wait for a message when there are none.
	idleWait = 5 * time.Second

	// giveUpAfter is how often a message is tried on its own that fails for no reason but
	// itself. Then it's put aside.
	giveUpAfter = 5
)

// minHistoryKept is the least that the database lets anyone keep.
const minHistoryKept = 7 * 24 * time.Hour

// Ingest is the role. Use New.
type Ingest struct {
	restoreKept []string // only on the private maintenance instance
	failed      undeletable
	pool        *pgxpool.Pool
	js          jetstream.JetStream
	store       *inventory.Store
	engine      *identity.Engine
	rules       *absence.Rules
	cfg         Config
	log         *slog.Logger
	aside       *aside.Keeper
	pauses      pauses
	senders     senders

	// tell sends an eye a command. telling is what's on its way, and tipped who was told about
	// which range lately. See passOn.
	tell    func(org, eye string, c *eyev1.Command) error
	telling sync.WaitGroup
	tipping sync.Mutex
	tipped  map[tipKey]time.Time

	counters counters
	blamed   blamed
	// aged is up to which day ageErrors has done its work, by organization. Only one goroutine keeps time.
	aged map[string]time.Time
	// leftOut is of how many addresses it couldn't be written down when they were connected, by organization. The same goroutine has it.
	leftOut map[string]int
	// turns is how far each organization's rounds have got with the hosts that only routers list. The same goroutine has it.
	turns map[string]*inventory.Turn
	// ready is whether it's reading the stream.
	ready atomic.Pointer[error]
}

// New returns the role. Neither the database nor NATS need be reachable yet.
func New(pool *pgxpool.Pool, nc *nats.Conn, cfg Config, log *slog.Logger) (*Ingest, error) {
	cfg = cfg.withDefaults()
	if cfg.HistoryKept < minHistoryKept {
		return nil, fmt.Errorf("ingest: history has to stay for at least %d days", minHistoryKept/(24*time.Hour))
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	if cfg.Freshness < minFreshness {
		return nil, fmt.Errorf("ingest: devices have to stay fresh for at least %s", minFreshness)
	}
	engine, err := identity.New(identity.Config{
		NewID: db.NewID, ClockTolerance: clockTolerance, SearchDomains: cfg.SearchDomains, Window: cfg.Freshness / 2,
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	rules, err := absence.New(absence.Config{Freshness: cfg.Freshness, ClockTolerance: clockTolerance})
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	i := &Ingest{
		pool: pool, js: js, engine: engine, rules: rules, cfg: cfg, log: log, aside: aside.New(pool, relay.StreamObservations, log),
		store: inventory.New(pool, inventory.Config{Vendor: cfg.Vendor, Enrich: cfg.Enrich}),
		tell:  tellOver(nc), tipped: map[tipKey]time.Time{}, failed: undeletable{},
	}
	starting := errors.New("starting")
	i.ready.Store(&starting)
	return i, nil
}

// Ready returns nil while messages are being read.
func (i *Ingest) Ready(context.Context) error { return *i.ready.Load() }

// Run works until ctx is cancelled. It rides out failures of Postgres and NATS.
func (i *Ingest) Run(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return i.receive(ctx) })
	g.Go(func() error { return i.keepTime(ctx) })
	return g.Wait()
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// receive reads the stream.
func (i *Ingest) receive(ctx context.Context) error {
	for ctx.Err() == nil {
		c, err := findConsumer(ctx, i.js, i.cfg.StreamBytes, i.cfg.Replicas)
		var last time.Time
		var window observationWindow
		var marks [5]observationMark
		var sample observationMark
		for err == nil && ctx.Err() == nil {
			var none error
			i.ready.Store(&none)
			var msgs []jetstream.Msg
			if msgs, err = fetch(ctx, c); err == nil {
				if len(msgs) > 0 {
					if meta, e := msgs[len(msgs)-1].Metadata(); e == nil && meta.Sequence.Stream > sample.sequence {
						sample = observationMark{meta.Sequence.Stream, meta.Timestamp}
					}
				}
				i.take(ctx, msgs)
				// Do not count central downtime or a backlog as device silence.
				now := i.cfg.Now()
				if now.Sub(last) >= 15*time.Second || last.After(now.Add(time.Minute)) {
					last = now
					copy(marks[1:], marks[:])
					marks[0] = sample
					info, e := c.Info(ctx)
					ok := e == nil && caughtUp(info, marks[:], now)
					window.check(now, ok)
					if ok {
						_, e = i.pool.Exec(ctx, `INSERT INTO single_caught_up(singleton,since,seen,drained_at) VALUES(true,$1,$2,$3)
       ON CONFLICT(singleton) DO UPDATE SET seen=excluded.seen,drained_at=excluded.drained_at,since=CASE WHEN single_caught_up.seen<excluded.seen-interval '1 minute' OR single_caught_up.seen>now()+interval '1 minute' THEN excluded.seen ELSE greatest(single_caught_up.since,excluded.since) END WHERE single_caught_up.seen<=excluded.seen OR single_caught_up.seen>now()+interval '1 minute'`, window.since, now, drainedThrough(info, marks[:], now))
						if e != nil {
							i.log.WarnContext(ctx, "couldn't record when observations caught up", "error", e)
						}
					}
				}
			}
		}
		if ctx.Err() == nil {
			if last := *i.ready.Load(); last == nil || last.Error() != err.Error() {
				i.log.WarnContext(ctx, "can't read observations", "error", err)
			}
			i.ready.Store(&err)
			pause(ctx, time.Second)
		}
	}
	return nil
}

// fetch returns the messages that are waiting, or waits for the first one. It returns none if
// nothing came for a while.
func fetch(ctx context.Context, c jetstream.Consumer) ([]jetstream.Msg, error) {
	msgs, err := collect(c.FetchNoWait(batchSize))
	if err != nil || len(msgs) > 0 {
		return msgs, err
	}
	wait, cancel := context.WithTimeout(ctx, idleWait)
	defer cancel()
	msgs, err = collect(c.Fetch(1, jetstream.FetchContext(wait)))
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		err = nil
	}
	return msgs, err
}

func collect(b jetstream.MessageBatch, err error) ([]jetstream.Msg, error) {
	if err != nil {
		return nil, err
	}
	var msgs []jetstream.Msg
	for m := range b.Messages() {
		msgs = append(msgs, m)
	}
	if err := b.Error(); err != nil && len(msgs) == 0 && !errors.Is(err, nats.ErrTimeout) && !errors.Is(err, jetstream.ErrNoMessages) {
		return nil, err
	}
	return msgs, nil
}

// incoming is a message from the stream.
type incoming struct {
	jetstream.Msg
	delivery
	tries uint64
}

// take handles messages: new ones together, and those that have come before one by one, in case
// one of them brings down this program.
func (i *Ingest) take(ctx context.Context, msgs []jetstream.Msg) {
	defer stillWorking(msgs)()
	var fresh []jetstream.Msg
	failed := false
	for _, msg := range msgs {
		if i.aside.New(msg) {
			fresh = append(fresh, msg)
			continue
		}
		end, ok, err := i.aside.Begin(ctx, msg)
		if err != nil {
			if !failed {
				i.log.WarnContext(ctx, "couldn't begin to work on a message; trying again", "error", err)
			}
			failed = true
			_ = msg.NakWithDelay(5 * time.Second)
			continue
		}
		if ok {
			i.handle(ctx, []jetstream.Msg{msg})
		}
		end()
	}
	if failed {
		pause(ctx, time.Second)
	}
	i.handle(ctx, fresh)
}

// handle works on messages, and settles each of them.
func (i *Ingest) handle(ctx context.Context, msgs []jetstream.Msg) {
	all := msgs
	msgs, err := i.admit(ctx, msgs)
	if err != nil {
		if ctx.Err() == nil {
			i.log.WarnContext(ctx, "couldn't take in messages; trying again", "messages", len(all), "error", err)
		}
		for _, msg := range all {
			_ = msg.NakWithDelay(5 * time.Second) // it fails for those that were dropped
		}
		pause(ctx, time.Second)
		return
	}
	var list []*incoming
	for _, msg := range msgs {
		in, err := i.open(msg)
		if err != nil {
			i.terminate(msg, err)
			continue
		}
		list = append(list, in)
	}
	for _, group := range shareOut(list) {
		i.work(ctx, group)
	}
}

// shareOut says which messages share a transaction. A snapshot can be big, so each has its own. But after a switch was read, how all of
// them are wired is worked out again, and that takes longer the more there are. So the switches that wait share one, up to a limit. The
// rest of an organization's messages go together too.
//
// No two of a group are the same table of a switch. What happened from one reading to the next would be lost: somebody who was
// somewhere else in between, or a cable that was out.
func shareOut(list []*incoming) [][]*incoming {
	type current struct {
		number, bytes int
		tables        map[string]bool
	}
	groups, switches := map[string][]*incoming{}, map[string]*current{}
	for _, in := range list {
		key := in.org
		h := in.snapshot.GetHeader()
		switch {
		case in.snapshot == nil:
		case h.GetTarget().GetDevice() != nil && in.snapshot.GetChunkCount() == 1:
			c := switches[in.org]
			if c == nil {
				c = &current{tables: map[string]bool{}}
				switches[in.org] = c
			}
			size, table := len(in.Data()), fmt.Sprint(h.GetTarget().GetDevice().GetInfrastructureDeviceId(), " ", h.GetMethod(), " ", contextOf(&run{header: h}))
			if c.tables[table] || c.bytes > 0 && c.bytes+size > switchBytes {
				c.number, c.bytes = c.number+1, 0
				clear(c.tables)
			}
			c.bytes, c.tables[table] = c.bytes+size, true
			key += fmt.Sprintf(" switches %03d", c.number)
		default:
			key += " " + in.id
		}
		groups[key] = append(groups[key], in)
	}
	out := make([][]*incoming, 0, len(groups))
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		out = append(out, groups[key])
	}
	return out
}

func (i *Ingest) open(msg jetstream.Msg) (*incoming, error) {
	meta, err := msg.Metadata()
	if err != nil {
		return nil, malformed("it isn't from a stream: %v", err)
	}
	received := meta.Timestamp
	if i.cfg.received != nil {
		received = i.cfg.received(msg)
	}
	m, err := open(msg.Subject(), received, msg.Data())
	if err != nil {
		return nil, err
	}
	return &incoming{Msg: msg, delivery: delivery{message: m}, tries: meta.NumDelivered}, nil
}

// stillWorking keeps the server from giving the messages to someone else, until the function
// it returns is called.
func stillWorking(msgs []jetstream.Msg) (stop func()) {
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(relay.Consumers()[relay.StreamObservations].AckWait / 4)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				for _, m := range msgs {
					_ = m.InProgress() // it fails for those that are settled
				}
			}
		}
	}()
	return sync.OnceFunc(func() { close(done) })
}

// work applies messages of one organization and settles them. If they fail together, each is
// tried alone, so that one bad message can't hold up the others. One that fails alone isn't bad for certain:
// see sortOut.
func (i *Ingest) work(ctx context.Context, list []*incoming) {
	deliveries := make([]*delivery, len(list))
	for n, in := range list {
		deliveries[n] = &in.delivery
	}
	err := i.apply(ctx, list[0].org, deliveries)
	if err != nil && len(list) == 1 && i.sortOut(ctx, list[0].org, i.cfg.Now(), err) {
		err = i.apply(ctx, list[0].org, deliveries)
	}
	switch {
	case err == nil:
		for _, in := range list {
			if in.refused != nil {
				i.terminate(in.Msg, in.refused)
			} else if err := in.Ack(); err != nil {
				// It will come again, and change nothing.
				i.log.DebugContext(ctx, "couldn't acknowledge a message", "error", err)
			}
		}
	case ctx.Err() != nil:
		handBack(list, 0)
	case passing(err):
		i.log.WarnContext(ctx, "couldn't store observations; trying again", "messages", len(list), "error", err)
		handBack(list, 5*time.Second)
		pause(ctx, time.Second)
	case len(list) > 1:
		for _, in := range list {
			i.work(ctx, []*incoming{in})
		}
	case list[0].tries >= giveUpAfter:
		i.putAside(ctx, list[0], err)
	default:
		i.log.WarnContext(ctx, "couldn't work on a message; trying again", "subject", list[0].Subject(), "id", limited(list[0].id, 80), "error", err)
		handBack(list, i.cfg.retry)
	}
}

func handBack(list []*incoming, delay time.Duration) {
	for _, in := range list {
		_ = in.NakWithDelay(delay) // or the server notices by itself that nobody answers
	}
}

// putAside keeps a message that can't be worked on, and tells people.
func (i *Ingest) putAside(ctx context.Context, in *incoming, why error) {
	n := i.counters.add(map[string]int{"message_" + string(ReasonFailed): 1})
	i.log.ErrorContext(ctx, "couldn't work on a message", "subject", in.Subject(), "id", in.id, "tries", in.tries, "error", why, "put_aside", n)
	if err := i.aside.Put(ctx, in.Msg); err != nil {
		i.log.WarnContext(ctx, "couldn't put a message aside, so it will be tried again", "subject", in.Subject(), "error", err)
		handBack([]*incoming{in}, i.cfg.retry)
	}
}

// passing reports whether an error is about the database or the connection to it, and not
// about what was being written.
func passing(err error) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code[:2] {
		case "08", "25", "40", "53", "55", "57", "58": // connection, transaction state, rollback, resources, not ready, intervention, system
			return true
		}
		// No message can take away a privilege, a table or a column, or damage data or an index. That
		// happens when somebody has restored a database, say, and it can be put right. Any other internal
		// error, XX000, can come from what's in the message.
		return slices.Contains([]string{"42501", "42P01", "42703", "XX001", "XX002"}, pe.Code)
	}
	var ne net.Error
	var ce *pgconn.ConnectError
	return errors.Is(err, inventory.ErrConflict) || errors.Is(err, identity.ErrBindingsChanged) ||
		errors.As(err, &ne) || errors.As(err, &ce) ||
		pgconn.SafeToRetry(err) || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "conn closed") ||
		strings.Contains(err.Error(), "unexpected EOF") || strings.Contains(err.Error(), "closed pool")
}

// terminate gives up on a message for good.
func (i *Ingest) terminate(msg jetstream.Msg, why error) {
	reason := reasonOf(why)
	n := i.counters.add(map[string]int{"message_" + string(reason): 1})
	i.log.Error("dropped a message", "subject", msg.Subject(), "id", limited(msg.Headers().Get(nats.MsgIdHdr), 80), "error", limited(why.Error(), 300), "dropped", n)
	if err := msg.TermWithReason(string(reason)); err != nil {
		i.log.Warn("couldn't terminate a message, so it will be delivered again", "subject", msg.Subject(), "error", err)
	}
}

// Counts returns how many rows and messages were ignored since the start, by reason. Those
// about whole messages start with "message_".
func (i *Ingest) Counts() map[string]int { return i.counters.all() }

type counters struct {
	mu sync.Mutex
	n  map[string]int
}

// add adds to the counters. It returns the count of the last one.
func (c *counters) add(more map[string]int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	last := 0
	for reason, n := range more {
		c.n[reason] += n
		last = c.n[reason]
	}
	return last
}

func (c *counters) all() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.n)
}

// The broker's acknowledgement floor covers every earlier observation, even
// when more than one ingest process is reading. The broker's timestamp on
// that observation bounds the age of anything still outstanding.
type observationMark struct {
	sequence uint64
	at       time.Time
}

// drainedThrough is a lower bound on the time through which every
// observation was acknowledged. A recent observation alone is not a
// guarantee that a later reading has also been processed.
func drainedThrough(info *jetstream.ConsumerInfo, marks []observationMark, now time.Time) *time.Time {
	if info.NumPending == 0 && info.NumAckPending == 0 {
		return &now
	}
	var through time.Time
	for _, m := range marks {
		if m.sequence > 0 && m.sequence <= info.AckFloor.Stream && !m.at.After(now) && m.at.After(through) {
			through = m.at
		}
	}
	if through.IsZero() {
		return nil
	}
	return &through
}

func caughtUp(info *jetstream.ConsumerInfo, marks []observationMark, now time.Time) bool {
	if info.NumPending == 0 && info.NumAckPending == 0 {
		return true
	}
	for _, m := range marks {
		if m.sequence > 0 && m.sequence <= info.AckFloor.Stream && !m.at.After(now) && now.Sub(m.at) < time.Minute {
			return true
		}
	}
	return false
}

// One failed broker call should not restart a printer's 75-minute wait.
type observationWindow struct{ since, good time.Time }

func (w *observationWindow) check(now time.Time, ok bool) {
	if now.Sub(w.good) >= time.Minute || w.good.After(now.Add(time.Minute)) {
		w.since = time.Time{}
	}
	if ok {
		if w.since.IsZero() {
			w.since = now
		}
		w.good = now
	}
}
