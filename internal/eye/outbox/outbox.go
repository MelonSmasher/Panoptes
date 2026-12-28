// Package outbox keeps what an eye has collected on disk until the message bus has it.
//
// It's a queue with a limit on its size and on the age of what's in it. When it's over one of
// them, it drops the oldest messages. In the same step, it puts a gap marker where they were,
// so the marker goes ahead of everything that was collected after the loss. Markers are never
// dropped.
//
// What the eye has only overheard can't take up more than half of the room, because anybody on
// the network can make it hear a lot. When there's more, the oldest of that goes first, and what
// the eye has found itself stays.
//
// A message keeps its ID however often it's sent, and once it has been delivered, it's deleted with the next
// write. If the eye loses power in between, it's sent again under the same ID.
//
// What the eye had collected and not written down is gone with the power, though, or if it's killed.
// It may also know of something that's missing and can't write that down, because its disk is full. So while
// an outbox is in use, there's a note in it that says until when nothing is missing. It goes away when the
// eye says that nothing more will come. If the next one finds it, it says with a gap marker that something
// may be missing since.
package outbox

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/outbox/boottime"
)

const (
	// DefaultMaxBytes is enough for days on most networks.
	DefaultMaxBytes = 512 << 20
	// DefaultMaxAge is how long data waits. After a week, most of it says nothing about the
	// network any more.
	DefaultMaxAge = 7 * 24 * time.Hour

	// Window is the most messages that Next returns, and the most that wait for being deleted. So after a crash, only
	// twice that many at the front can have been sent already. An eye far away waits for the bus once for each of them, so
	// with fewer it catches up more slowly. And the bus takes 250 on a subject, so more are only refused.
	Window = 200

	// unwritten is more than the time between when something is collected and when it's in the outbox.
	unwritten = time.Minute

	// overheardShare is the part of the room that's for what the eye has overheard: a half.
	overheardShare = 2
)

// Options are the limits of an outbox, and what it needs for its gap markers.
type Options struct {
	// Owner is who the messages are from. An outbox that belongs to someone else is emptied.
	Owner string
	// MaxBytes is how much it holds, and MaxAge how long. Zero means the default.
	MaxBytes int64
	MaxAge   time.Duration
	// ConfigVersion returns the version of the config in force. A gap marker carries it. It
	// can be nil.
	ConfigVersion func() uint64
	Log           *slog.Logger
	// Now is the clock. The default is the system's.
	Now  func() time.Time
	boot func() (boottime.Moment, error)
}

// Message is a message in the outbox.
type Message struct {
	key uint64
	// ID is the message's ID, which stays the same however often it's sent.
	ID   string
	Kind envelopev1.Kind
	// Added is when it went into the outbox.
	Added time.Time
	// envelope is encoded, and has no producer.
	envelope []byte
}

// Size is about how large the message is when it's sent.
func (m Message) Size() int { return len(m.envelope) }

// Envelope returns the encoded envelope, from this producer. It's only filled in now, because
// the eye can have been moved to another site since it collected the data. It may only publish
// under its new one then.
func (m Message) Envelope(from *envelopev1.Producer) ([]byte, error) {
	// Fields of a message that's in several pieces are merged when it's decoded.
	producer, err := proto.Marshal(&envelopev1.Envelope{Producer: from})
	if err != nil {
		return nil, err
	}
	return append(m.envelope[:len(m.envelope):len(m.envelope)], producer...), nil
}

// Outbox is an open outbox. Its methods can be called at the same time.
type Outbox struct {
	opts  Options
	db    *bolt.DB
	added chan struct{}

	mu sync.Mutex
	totals
	dropped uint64
	// tried are the keys of messages that may have been sent, but aren't known to have arrived.
	tried map[uint64]bool
	// delivered are the ones that have arrived, by their keys, and are still in the file. See Done.
	delivered map[uint64]stored
	// waiting is what Waiting was given.
	waiting func() time.Time
	// owed is what was lost without a marker, because nothing could be written.
	owed *loss
	// finished says that nothing more is to come, so there's no note.
	finished bool
	// problem is why the last write failed.
	problem error
}

// stored is a message in the file: its ID and its size there.
type stored struct {
	id   string
	size int64
}

// totals are about what's in the outbox.
type totals struct {
	clock      ageClock
	latest     time.Time
	disordered bool

	messages  int
	bytes     int64
	overheard int64 // the bytes of passive events
	// No passive event has a key before eventsFrom.
	eventsFrom uint64
	// overheardGap is the key of the last marker about passive events alone.
	overheardGap uint64
}

var (
	queueBucket = []byte("queue")
	metaBucket  = []byte("meta")
	ownerKey    = []byte("owner")
	// sinceKey has the time until when nothing is missing, as long as something is still to come.
	sinceKey = []byte("complete-until")
)

// Open opens the outbox in the file at path, or makes one. If the file is damaged, it's moved
// out of the way, and a new outbox starts with a gap marker. If the last one to use it wasn't finished,
// there's a gap marker at the end of what it left.
func Open(path string, opts Options) (*Outbox, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}
	if opts.Now == nil {
		opts.Now = time.Now
		opts.boot = boottime.Now
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("outbox: %w", err)
	}
	o := &Outbox{opts: opts, added: make(chan struct{}, 1), tried: map[uint64]bool{}, delivered: map[uint64]stored{}}
	err := o.load(path)
	if err == nil {
		if o.owed != nil {
			opts.Log.Warn("the eye was interrupted the last time, so something may be missing", "since", o.owed.from)
		}
		// Even a clean shutdown can be followed by days offline. Enforce
		// the limits before the courier gets its first batch.
		if o.owed != nil || o.messages > 0 {
			if err := o.Tidy(); err != nil {
				opts.Log.Error("couldn't tidy up the outbox; trying again later", "error", err)
			}
		}
		return o, nil
	}
	var damaged *damagedError
	if !errors.As(err, &damaged) {
		return nil, fmt.Errorf("outbox: %w", err)
	}
	// One is kept, in case someone wants to look at it.
	aside := path + ".damaged"
	if err := os.Rename(path, aside); err != nil {
		return nil, fmt.Errorf("outbox: %w, and moving it away failed: %w", damaged, err)
	}
	opts.Log.Error("the outbox is damaged, so what was in it is lost", "error", err, "moved_to", aside)
	o = &Outbox{opts: opts, added: make(chan struct{}, 1), tried: map[uint64]bool{}, delivered: map[uint64]stored{}, owed: &loss{interrupted: true}}
	o.owed.unknown(opts.Now().Add(-opts.MaxAge), opts.Now())
	if err := o.load(path); err != nil {
		return nil, fmt.Errorf("outbox: %w", err)
	}
	if err := o.Add(); err != nil {
		return nil, errors.Join(err, o.db.Close())
	}
	return o, nil
}

// damagedError means that the file isn't an outbox, or not any more.
type damagedError struct{ err error }

func (e *damagedError) Error() string { return "the file is damaged: " + e.err.Error() }
func (e *damagedError) Unwrap() error { return e.err }

// load opens the file, and counts what's in it.
func (o *Outbox) load(path string) (err error) {
	// The library finds most damage by itself, but some of it only by falling over: it panics,
	// or it reads from a part of the file that isn't there.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			err = &damagedError{fmt.Errorf("%v", r)}
		}
		if err != nil && o.db != nil {
			closeQuietly(o.db)
			o.db = nil
		}
	}()
	o.db, err = bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second, FreelistType: bolt.FreelistMapType})
	var system *fs.PathError
	switch {
	case err == nil:
	case errors.Is(err, bolterrors.ErrTimeout):
		return errors.New("another process has it open")
	case errors.As(err, &system):
		return err
	default:
		return &damagedError{err}
	}
	return o.db.Update(func(tx *bolt.Tx) error {
		queue, err := tx.CreateBucketIfNotExists(queueBucket)
		if err != nil {
			return err
		}
		meta, err := tx.CreateBucketIfNotExists(metaBucket)
		if err != nil {
			return err
		}
		if owner := meta.Get(ownerKey); owner != nil && string(owner) != o.opts.Owner {
			o.opts.Log.Warn("emptied the outbox: what was in it is from another eye", "eye", string(owner))
			if err := tx.DeleteBucket(queueBucket); err != nil {
				return err
			}
			if queue, err = tx.CreateBucket(queueBucket); err != nil {
				return err
			}
			if err := meta.Delete(sinceKey); err != nil {
				return err
			}
		}
		if err := meta.Put(ownerKey, []byte(o.opts.Owner)); err != nil {
			return err
		}
		sample, err := o.sample()
		if err != nil {
			return err
		}
		if data := meta.Get(ageKey); data != nil {
			if err := json.Unmarshal(data, &o.clock); err != nil {
				o.opts.Log.Warn("could not read the outbox clock, using the stored insertion times", "error", err)
				o.clock = ageClock{}
			}
		}
		o.advance(queue, sample)
		if err := o.clock.save(meta); err != nil {
			return err
		}
		now := sample.Time
		if v := meta.Get(sinceKey); len(v) == 8 {
			since := time.Unix(0, int64(binary.BigEndian.Uint64(v))).Add(-unwritten) //nolint:gosec // it was positive
			if longest := now.Add(-o.opts.MaxAge); since.Before(longest) {
				since = longest
			}
			// The note stays until there's a marker for this.
			o.owed = &loss{interrupted: true}
			o.owed.unknown(since, now)
		} else if err := note(meta, now); err != nil {
			return err
		}
		return queue.ForEach(func(k, v []byte) error {
			m, err := decode(k, v)
			if err != nil {
				return &damagedError{err}
			}
			if m.Kind != envelopev1.Kind_KIND_GAP {
				o.track(o.clock.added(m))
			}
			if o.messages++; o.messages <= 2*Window {
				o.tried[m.key] = true
			}
			o.bytes += int64(len(v))
			o.overheard += overheard(v)
			return nil
		})
	})
}

// closeQuietly closes a damaged database, which can make the library fall over again.
func closeQuietly(db *bolt.DB) {
	defer func() { _ = recover() }()
	_ = db.Close()
}

// note writes down that nothing is missing until a time.
func note(meta *bolt.Bucket, until time.Time) error {
	return meta.Put(sinceKey, binary.BigEndian.AppendUint64(nil, uint64(max(until.UnixNano(), 0)))) //nolint:gosec // not negative
}

// Finish says that nothing more will be added. It writes down what's still missing, and then whoever opens
// the outbox next knows that this is all. If it fails, they'll take it that something may be missing.
//
// What's in the outbox can still be sent. If something is added after all, it's as if it hadn't been finished.
func (o *Outbox) Finish() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.finish()
}

func (o *Outbox) finish() error {
	if o.finished && len(o.delivered) == 0 {
		return nil
	}
	return o.update(func(c *change) error {
		c.finished = true
		return c.settle()
	})
}

// Close finishes the outbox, and closes it. What's in it stays.
func (o *Outbox) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.finish(); err != nil {
		o.opts.Log.Warn("couldn't write down that the eye has stopped; the next one will say that something may be missing", "error", err)
	}
	return o.db.Close()
}

// Add puts messages at the end, all of them or none. They need everything but a producer. If
// that takes the outbox over its limit, it drops the oldest ones.
//
// If it returns an error, the messages are lost, and it remembers that. The next time that it
// can write, it says so with a gap marker.
func (o *Outbox) Add(envelopes ...*envelopev1.Envelope) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.finished = o.finished && len(envelopes) == 0
	var records []record
	var good []*envelopev1.Envelope
	var bad error
	for _, env := range envelopes {
		r, err := newRecord(env, o.opts.Now())
		if err != nil {
			// It can't be sent, now or ever.
			o.lose(env)
			bad = errors.Join(bad, fmt.Errorf("outbox: encoding a message: %w", err))
			continue
		}
		records, good = append(records, r), append(good, env)
	}
	err := o.update(func(c *change) error {
		if err := c.settle(); err != nil {
			return err
		}
		for _, r := range records {
			if err := c.push(r); err != nil {
				return err
			}
		}
		return c.trim()
	})
	if err != nil {
		for _, env := range good {
			o.lose(env)
		}
	}
	return errors.Join(bad, err)
}

// Lost says that messages were lost before they got here. The next Add puts a gap marker in
// front of what it adds.
func (o *Outbox) Lost(envelopes ...*envelopev1.Envelope) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, env := range envelopes {
		o.lose(env)
	}
}

func (o *Outbox) lose(env *envelopev1.Envelope) {
	if o.owed == nil {
		o.owed = &loss{}
	}
	o.finished = false
	o.owed.add(env)
	o.dropped++
}

// Tidy drops what has become too old, and tries again to write down a loss that couldn't be.
// Call it now and then: when nothing is added, nothing else does this.
func (o *Outbox) Tidy() error { return o.Add() }

// Next returns the messages at the front, in order: Window of them at most, and about maxBytes
// at most, but at least one if there are any. They stay in the outbox.
//
// Gap markers come by themselves, without any data. Send what Next returns in any order, but
// only go on once a marker has been delivered.
func (o *Outbox) Next(maxBytes int) ([]Message, error) { return o.NextFew(maxBytes, Window) }

// NextFew is Next for up to so many messages.
func (o *Outbox) NextFew(maxBytes, most int) ([]Message, error) {
	most = min(max(most, 1), Window)
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []Message
	sample, err := o.sample()
	if err != nil {
		return nil, err
	}
	now := sample.Time
	expired := errors.New("expired")
	read := func(tx *bolt.Tx) error {
		size := 0
		c := tx.Bucket(queueBucket).Cursor()
		for k, v := c.First(); k != nil && len(out) < most; k, v = c.Next() {
			m, err := decode(k, v)
			if err != nil {
				return err
			}
			if o.delivered[m.key].id == m.ID {
				continue
			}
			marker := m.Kind == envelopev1.Kind_KIND_GAP
			m.Added = o.clock.added(m)
			if !marker && m.Added.Before(now.Add(-o.opts.MaxAge)) {
				return expired
			}
			if size += m.Size(); len(out) > 0 && (size > maxBytes || marker != (out[0].Kind == envelopev1.Kind_KIND_GAP)) {
				break
			}
			m.envelope = append([]byte(nil), m.envelope...) // the page goes away with the transaction
			out = append(out, m)
		}
		return nil
	}
	// A busy courier may never reach its idle tidy, even during a long drain.
	err = expired
	if !o.disordered && !o.latest.After(now) && o.clock.jump(sample).Abs() < time.Second {
		err = o.db.View(read)
	}
	if errors.Is(err, expired) {
		if err := o.update(func(c *change) error { return c.trim() }); err != nil {
			return nil, err
		}
		out = nil
		err = o.db.View(read)
	}
	if err != nil {
		return nil, fmt.Errorf("outbox: %w", err)
	}
	for _, m := range out {
		o.tried[m.key] = true
	}
	return out, nil
}

// Done says that messages have been delivered. Next doesn't return them any more, and the next write deletes them. There's one at least
// every minute, see Tidy. Each write waits for the disk, and there would be twice as many if each delivery was one.
//
// From Window of them on, it writes by itself. If that fails, these ones don't count as delivered and are sent again, so what's
// remembered never gets larger, and Open knows how many can have been sent.
func (o *Outbox) Done(messages ...Message) error {
	if len(messages) == 0 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	more := map[uint64]stored{}
	err := o.db.View(func(tx *bolt.Tx) error {
		queue := tx.Bucket(queueBucket)
		for _, m := range messages {
			if o.delivered[m.key].id == m.ID {
				continue
			}
			// A marker may have taken its place since.
			k := binary.BigEndian.AppendUint64(nil, m.key)
			if v := queue.Get(k); v != nil {
				if now, err := decode(k, v); err == nil && now.ID == m.ID {
					more[m.key] = stored{m.ID, int64(len(v))}
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("outbox: %w", err)
	}
	if len(o.delivered)+len(more) < Window {
		maps.Copy(o.delivered, more)
		return nil
	}
	return o.update(func(c *change) error {
		for key := range more {
			if err := c.remove(key); err != nil {
				return err
			}
		}
		return nil
	})
}

// Waiting has the outbox ask since when something waits that is to be added, by the clock of then. It's zero if nothing does. After a crash, what may be
// missing goes back to that, also if the clock has jumped in between.
func (o *Outbox) Waiting(since func() time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.waiting = since
}

// Reject drops a message that the bus will never take. A gap marker replaces it. A marker
// that's rejected is gone.
func (o *Outbox) Reject(m Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.update(func(c *change) error {
		now := c.get(m.key)
		if now == nil || now.ID != m.ID {
			return nil
		}
		if m.Kind == envelopev1.Kind_KIND_GAP {
			return c.remove(m.key)
		}
		l := &loss{}
		last, err := c.drop(now, l)
		if err != nil {
			return err
		}
		return c.mark(last, l, envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE)
	})
}

// Added returns a channel that gets a value after something has been added.
func (o *Outbox) Added() <-chan struct{} { return o.added }

// Health is how full an outbox is.
type Health struct {
	Messages int
	Bytes    int64
	MaxBytes int64
	// Oldest is when the first message was added. It's zero if there's none.
	Oldest time.Time
	// Dropped is how many messages were lost since the outbox was opened.
	Dropped uint64
	// Problem is why the last write failed. It's nil if it didn't.
	Problem error
}

// Health returns how the outbox is doing.
func (o *Outbox) Health() Health {
	o.mu.Lock()
	defer o.mu.Unlock()
	h := Health{Messages: o.messages - len(o.delivered), Bytes: o.bytes, MaxBytes: o.opts.MaxBytes, Dropped: o.dropped, Problem: o.problem}
	for _, m := range o.delivered {
		h.Bytes -= m.size
	}
	err := o.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(queueBucket).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			m, err := decode(k, v)
			if err != nil {
				return err
			}
			if o.delivered[m.key].id != m.ID {
				h.Oldest = o.clock.added(m)
				return nil
			}
		}
		return nil
	})
	if h.Problem == nil {
		h.Problem = err
	}
	return h
}

// change is one transaction, with what it does to the outbox's totals.
type change struct {
	*Outbox
	queue *bolt.Bucket
	now   time.Time
	totals
	dropped uint64
	gone    []uint64
	added   bool
	settled bool
	// finished says that nothing more is to come after it.
	finished bool
}

// update makes a change to the file, and then to the totals, or none at all. Whatever has been delivered goes first.
func (o *Outbox) update(f func(*change) error) error {
	c := &change{Outbox: o, totals: o.totals, finished: o.finished}
	err := o.db.Update(func(tx *bolt.Tx) error {
		c.queue = tx.Bucket(queueBucket)
		for key := range o.delivered {
			if err := c.remove(key); err != nil {
				return err
			}
		}
		sample, err := o.sample()
		if err != nil {
			return err
		}
		c.now = sample.Time
		c.advance(c.queue, sample)
		if err := f(c); err != nil {
			return err
		}
		if err := c.clock.save(tx.Bucket(metaBucket)); err != nil {
			return err
		}
		switch meta := tx.Bucket(metaBucket); {
		case c.owed != nil && !c.settled:
			return nil // the note still says since when something is missing
		case c.finished:
			return meta.Delete(sinceKey)
		default:
			until := o.opts.Now()
			if o.waiting != nil {
				if since := o.waiting(); !since.IsZero() && since.Before(until) {
					until = since
				}
			}
			return note(meta, until)
		}
	})
	o.problem = err
	if err != nil {
		return fmt.Errorf("outbox: %w", err)
	}
	o.totals = c.totals
	clear(o.delivered)
	o.dropped += c.dropped
	for _, key := range c.gone {
		delete(o.tried, key)
	}
	if o.finished = c.finished; c.settled {
		o.owed = nil
	}
	if c.added {
		select {
		case o.added <- struct{}{}:
		default:
		}
	}
	return nil
}

func (c *change) get(key uint64) *Message {
	k := binary.BigEndian.AppendUint64(nil, key)
	v := c.queue.Get(k)
	if v == nil {
		return nil
	}
	m, err := decode(k, v)
	if err != nil {
		return nil
	}
	return &m
}

func (c *change) push(r record) error {
	key, err := c.queue.NextSequence()
	if err != nil {
		return err
	}
	if envelopev1.Kind(r[1]) != envelopev1.Kind_KIND_GAP {
		binary.BigEndian.PutUint64(r[2:], uint64(max(c.now.UnixNano(), 0))) //nolint:gosec // not negative
		c.track(c.now)
	}
	return c.put(key, r)
}

// put stores a record under a key that's free.
func (c *change) put(key uint64, r record) error {
	c.messages++
	c.bytes += int64(len(r))
	c.overheard += overheard(r)
	c.added = true
	return c.queue.Put(binary.BigEndian.AppendUint64(nil, key), r)
}

func (c *change) remove(key uint64) error {
	k := binary.BigEndian.AppendUint64(nil, key)
	v := c.queue.Get(k)
	c.bytes -= int64(len(v))
	c.overheard -= overheard(v)
	c.messages--
	c.gone = append(c.gone, key)
	return c.queue.Delete(k)
}

// bbolt can loop in Last when this transaction emptied every leaf of a
// multi-page bucket. The count already includes all pending deletions.
func (c *change) last(cur *bolt.Cursor) ([]byte, []byte) {
	if c.messages == 0 {
		return nil, nil
	}
	return cur.Last()
}

// settle writes the marker for what was lost while nothing could be written. If there's another one like it at
// the end, with nothing after it, they become one. Otherwise there would be more and more of them if the eye was
// killed again and again.
func (c *change) settle() error {
	if c.owed == nil {
		return nil
	}
	l, reason := *c.owed, c.owed.reason() // if this fails, it's still owed
	l.messages, l.broken = maps.Clone(l.messages), slices.Clone(l.broken)
	if k, v := c.last(c.queue.Cursor()); k != nil {
		if m, err := decode(k, v); err == nil && m.Kind == envelopev1.Kind_KIND_GAP {
			if g := open(m).env.GetGap(); g.GetReason() == reason {
				l.addMarker(g)
				if err := c.remove(m.key); err != nil {
					return err
				}
			}
		}
	}
	r, err := c.marker(&l, reason)
	if err != nil {
		return err
	}
	c.settled = true
	return c.push(r)
}

func (t *totals) track(at time.Time) {
	t.disordered = t.disordered || at.Before(t.latest)
	t.latest = at
}

// trim drops the oldest data until the outbox is within its limits. When it's too large, it
// makes a little more room than it has to. Otherwise a full outbox would drop something, and
// replace the marker, every time that something is added.
func (c *change) trim() error {
	now := c.now
	if c.disordered || c.latest.After(now) {
		if err := c.orderTimes(now); err != nil {
			return err
		}
	}
	oldest := now.Add(-c.opts.MaxAge)
	most := c.opts.MaxBytes
	if c.bytes > most {
		most -= most / 64
	}
	if err := c.trimOverheard(most); err != nil {
		return err
	}
	for _, limit := range []struct {
		reason envelopev1.GapReason
		over   func(*Message) bool
	}{
		{envelopev1.GapReason_GAP_REASON_OUTBOX_AGE, func(m *Message) bool { return c.clock.added(*m).Before(oldest) }},
		{envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE, func(*Message) bool { return c.bytes > most }},
	} {
		l := &loss{}
		var last uint64
		cur := c.queue.Cursor()
		for k, v := cur.First(); k != nil; {
			m, err := decode(k, v)
			if err != nil {
				return err
			}
			if m.Kind == envelopev1.Kind_KIND_GAP {
				k, v = cur.Next()
				continue
			}
			if !limit.over(&m) {
				break
			}
			if last, err = c.drop(&m, l); err != nil {
				return err
			}
			// Deletion invalidates the position and can remove a whole
			// snapshot. Resume at its last key, past the emptied pages.
			k, v = cur.Seek(binary.BigEndian.AppendUint64(nil, last))
		}
		if l.empty() {
			continue
		}
		if err := c.mark(last, l, limit.reason); err != nil {
			return err
		}
	}
	return nil
}

// trimOverheard drops the oldest passive events while the outbox is too large and they take up more
// than their share.
func (c *change) trimOverheard(most int64) error {
	share := c.opts.MaxBytes / overheardShare
	if c.bytes <= most || c.overheard <= share {
		return nil
	}
	l := &loss{}
	var gone []uint64
	bytes, events := c.bytes, c.overheard
	cur := c.queue.Cursor()
	for k, v := cur.Seek(binary.BigEndian.AppendUint64(nil, c.eventsFrom)); k != nil && bytes > most && events > share; k, v = cur.Next() {
		size := overheard(v)
		if size == 0 {
			continue
		}
		m, err := decode(k, v)
		if err != nil {
			continue
		}
		if p := open(m); p.env != nil {
			l.add(p.env)
		} else {
			l.unknown(m.Added, m.Added)
		}
		bytes, events = bytes-size, events-size
		gone = append(gone, m.key)
	}
	if len(gone) == 0 {
		return nil
	}
	for _, key := range gone {
		if err := c.remove(key); err != nil {
			return err
		}
	}
	c.dropped += uint64(len(gone))
	c.eventsFrom = gone[len(gone)-1] + 1
	// The marker goes where the first of them was, or where the last marker like it still is. There
	// can be other messages in between, so there would be more and more markers.
	at := gone[0]
	if m := c.get(c.overheardGap); m != nil && m.Kind == envelopev1.Kind_KIND_GAP {
		l.addMarker(open(*m).env.GetGap())
		at = m.key
		if err := c.remove(at); err != nil {
			return err
		}
	}
	r, err := c.marker(l, envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE)
	if err != nil {
		return err
	}
	c.overheardGap = at
	return c.put(at, r)
}

// overheard returns the size of a stored message if it's a passive event, and 0 otherwise.
func overheard(v []byte) int64 {
	if len(v) < recordHeader || envelopev1.Kind(v[1]) != envelopev1.Kind_KIND_PASSIVE {
		return 0
	}
	return int64(len(v))
}

// drop deletes a message and notes the loss. If it's part of a snapshot, the other parts go
// too, because they're worth nothing without it. It returns the key of the last one.
func (c *change) drop(m *Message, l *loss) (last uint64, err error) {
	parts := []part{open(*m)}
	if id := parts[0].snapshot(); id != "" {
		// They were added together, so they're next to each other.
		start := binary.BigEndian.AppendUint64(nil, m.key)
		for _, step := range []func(*bolt.Cursor) (k, v []byte){(*bolt.Cursor).Prev, (*bolt.Cursor).Next} {
			cur := c.queue.Cursor()
			cur.Seek(start)
			for k, v := step(cur); k != nil; k, v = step(cur) {
				other, err := decode(k, v)
				if err != nil || other.Kind != envelopev1.Kind_KIND_SNAPSHOT {
					break
				}
				p := open(other)
				if p.snapshot() != id {
					break
				}
				parts = append(parts, p)
			}
		}
		sent := len(parts) < int(parts[0].env.GetSnapshot().GetChunkCount())
		for _, p := range parts {
			sent = sent || c.tried[p.key]
		}
		if sent {
			l.broken = append(l.broken, id)
		}
	}
	for _, p := range parts {
		if p.env == nil {
			l.unknown(p.added, p.added)
		} else {
			l.add(p.env)
		}
		c.dropped++
		last = max(last, p.key)
		if err := c.remove(p.key); err != nil {
			return 0, err
		}
	}
	return last, nil
}

// part is a message with its envelope. That's nil if the disk has damaged it.
type part struct {
	key   uint64
	added time.Time
	env   *envelopev1.Envelope
}

func open(m Message) part {
	env := &envelopev1.Envelope{}
	if proto.Unmarshal(m.envelope, env) != nil {
		env = nil
	}
	return part{m.key, m.Added, env}
}

func (p part) snapshot() string { return p.env.GetSnapshot().GetHeader().GetSnapshotId() }

// mark puts a marker for a loss where the last lost message was. It takes in the markers for
// the same reason that are ahead of it, so that there's never more than a few.
func (c *change) mark(at uint64, l *loss, reason envelopev1.GapReason) error {
	var older []uint64
	cur := c.queue.Cursor()
	for k, v := cur.First(); k != nil; k, v = cur.Next() {
		m, err := decode(k, v)
		if err != nil || m.key > at || m.Kind != envelopev1.Kind_KIND_GAP {
			break
		}
		if g := open(m).env.GetGap(); g.GetReason() == reason {
			l.addMarker(g)
			older = append(older, m.key)
		}
	}
	for _, key := range older {
		if err := c.remove(key); err != nil {
			return err
		}
	}
	r, err := c.marker(l, reason)
	if err != nil {
		return err
	}
	// It has an ID of its own: a marker that it takes in may have been sent already, and the
	// bus ignores an ID that it has seen.
	return c.put(at, r)
}

func (c *change) marker(l *loss, reason envelopev1.GapReason) (record, error) {
	now := c.opts.Now()
	if l.from.IsZero() {
		l.span(now, now)
	}
	env := &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1,
		MessageId:     ulid.Make().String(),
		CreatedAt:     timestamppb.New(now),
		Kind:          envelopev1.Kind_KIND_GAP,
		Payload:       &envelopev1.Envelope_Gap{Gap: l.marker(reason)},
	}
	if c.opts.ConfigVersion != nil {
		if v := c.opts.ConfigVersion(); v > 0 {
			env.ConfigVersion = &v
		}
	}
	return newRecord(env, now)
}

// record is a message as it's stored: a version, the kind, when it was added, the message's ID
// and the envelope.
type record []byte

const (
	recordVersion = 1
	recordHeader  = 1 + 1 + 8 + ulid.EncodedSize
)

func newRecord(env *envelopev1.Envelope, now time.Time) (record, error) {
	if env.GetProducer() != nil {
		return nil, errors.New("it has a producer already")
	}
	if len(env.GetMessageId()) != ulid.EncodedSize {
		return nil, fmt.Errorf("%q isn't a message ID", env.GetMessageId())
	}
	r := record{recordVersion, byte(env.GetKind())}                      //nolint:gosec // the kinds of observations are small numbers
	r = binary.BigEndian.AppendUint64(r, uint64(max(now.UnixNano(), 0))) //nolint:gosec // not negative
	r = append(r, env.GetMessageId()...)
	return proto.MarshalOptions{}.MarshalAppend(r, env)
}

// decode reads a stored message. It points into v.
func decode(k, v []byte) (Message, error) {
	if len(k) != 8 || len(v) < recordHeader || v[0] != recordVersion {
		return Message{}, errors.New("a stored message makes no sense")
	}
	return Message{
		key:      binary.BigEndian.Uint64(k),
		Kind:     envelopev1.Kind(v[1]),
		Added:    time.Unix(0, int64(binary.BigEndian.Uint64(v[2:]))), //nolint:gosec // it was positive
		ID:       string(v[10:recordHeader]),
		envelope: v[recordHeader:],
	}, nil
}
