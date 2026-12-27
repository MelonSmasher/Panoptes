package eye

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
)

const (
	// What's collected is written together, because each write waits for the disk, and wears it out if it's an SD card. gather is how long the
	// first waits for others, and writeEvery how far apart the writes are at least. Until then, it's only in memory, see outbox.
	gather     = 200 * time.Millisecond
	writeEvery = 5 * time.Second
	// With this many events, or about so many bytes of snapshots, the next write doesn't wait.
	gatherMax   = 1000
	gatherBytes = 4 << 20
	// eventsWaiting is how many events there's room for while the disk is busy.
	eventsWaiting = 8192
)

// recorder puts what the engine collects into the outbox, in the order in which it comes in. The center relies on that: once something has
// arrived, whatever was lost before it is in a gap marker that has arrived too.
type recorder struct {
	box *outbox.Outbox
	log *slog.Logger
	// chunk is about how large the chunks of a snapshot get, room how many events can wait, and most how many bytes of snapshots.
	chunk, room, most int
	// put is box.Add, and now is the clock.
	put func(...*envelopev1.Envelope) error
	now func() time.Time

	news, full chan struct{} // there's something in waiting, and there's enough that nobody waits for more

	// writing is held during a write, so that there's only one at a time.
	writing sync.Mutex
	wrote   time.Time

	mu      sync.Mutex
	waiting batch
	// running is whether run makes the writes. Otherwise, whoever has a snapshot does.
	running bool
	// writes is since when what's being written has waited. See batch.
	writes time.Time
}

// batch is what the next write has.
type batch struct {
	list   []*envelopev1.Envelope
	events int
	bytes  int                 // of its snapshots
	missed outbox.MissedEvents // what there was no room for
	done   chan struct{}       // closed once it's written, or lost
	// since is the earliest time at which any of it came, by the clock of then, which can jump. It's zero if there's nothing.
	since time.Time
}

// earlier returns the earlier one of two times. A zero one is none.
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func newRecorder(box *outbox.Outbox, log *slog.Logger) *recorder {
	r := &recorder{
		box: box, log: log, chunk: maxChunk, room: eventsWaiting, most: gatherBytes, put: box.Add, now: time.Now,
		news: make(chan struct{}, 1), full: make(chan struct{}, 1), waiting: batch{done: make(chan struct{})},
	}
	box.Waiting(r.since)
	return r
}

// since is since when something is only in memory, or zero if there's nothing.
func (r *recorder) since() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return earlier(r.writes, r.waiting.since)
}

// envelope returns an envelope for something that was collected under a version of the config.
// Who it's from is only filled in when it's sent.
func envelope(configVersion uint64) *envelopev1.Envelope {
	return &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1,
		MessageId:     ulid.Make().String(),
		CreatedAt:     timestamppb.Now(),
		ConfigVersion: &configVersion,
	}
}

func passiveEnvelope(e collect.Event) *envelopev1.Envelope {
	env := envelope(e.ConfigVersion)
	env.Kind = envelopev1.Kind_KIND_PASSIVE
	env.Payload = &envelopev1.Envelope_Passive{Passive: e.Event}
	return env
}

// event takes in something that was heard. The interface isn't read while it runs, so it never waits.
func (r *recorder) event(e collect.Event) {
	env := passiveEnvelope(e)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiting.events >= r.room {
		r.waiting.missed.Add(e.Event)
		return
	}
	r.waiting.events++
	r.take(env)
}

// snapshot takes in what a run has found. If there's a lot already, it waits until that's written. Otherwise it's only in memory for a moment, so whoever
// notes on the disk that something is done needs stored.
func (r *recorder) snapshot(configVersion uint64, s *envelopev1.SnapshotChunk) {
	if done, much := r.keep(configVersion, s); much {
		<-done
	}
}

// stored does the same, and returns once it's in the outbox, or lost. It doesn't wait for others.
func (r *recorder) stored(configVersion uint64, s *envelopev1.SnapshotChunk) {
	done, _ := r.keep(configVersion, s)
	signal(r.full)
	<-done
}

// keep puts a snapshot at the end of what waits. done is closed once that's written, and much is whether there's a lot. If run doesn't make the writes,
// this does.
func (r *recorder) keep(configVersion uint64, s *envelopev1.SnapshotChunk) (done <-chan struct{}, much bool) {
	var list []*envelopev1.Envelope
	bytes := 0
	for _, chunk := range split(s, r.chunk) {
		env := envelope(configVersion)
		env.Kind = envelopev1.Kind_KIND_SNAPSHOT
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: chunk}
		list, bytes = append(list, env), bytes+proto.Size(env)
	}
	r.mu.Lock()
	r.waiting.bytes += bytes
	r.take(list...)
	running := r.running
	done, much = r.waiting.done, r.waiting.bytes >= r.most
	r.mu.Unlock()
	if !running {
		r.write()
	}
	return done, much
}

// take puts something at the end of what waits. r.mu is held.
func (r *recorder) take(list ...*envelopev1.Envelope) {
	r.waiting.list = append(r.waiting.list, list...)
	r.waiting.since = earlier(r.waiting.since, r.now().Round(0)) // by the time of day, since that's what jumps
	signal(r.news)
	if r.waiting.events >= gatherMax || r.waiting.bytes >= r.most {
		signal(r.full)
	}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default: // it's known already
	}
}

// run writes what's collected until ctx ends, and then what's left of it. After that, a snapshot is written at once.
func (r *recorder) run(ctx context.Context) {
	r.mu.Lock()
	r.running = true
	r.mu.Unlock()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-r.news:
			r.untilDue(ctx)
			r.write()
		}
	}
	r.mu.Lock()
	r.running = false
	r.mu.Unlock()
	r.write()
}

// untilDue waits until it's time for the next write.
func (r *recorder) untilDue(ctx context.Context) {
	r.writing.Lock()
	at := r.wrote.Add(writeEvery)
	r.writing.Unlock()
	due := time.NewTimer(max(gather, time.Until(at)))
	defer due.Stop()
	select {
	case <-due.C:
	case <-r.full:
	case <-ctx.Done():
	}
}

// write writes everything that waits, in the order in which it came.
func (r *recorder) write() {
	r.writing.Lock()
	defer r.writing.Unlock()
	r.mu.Lock()
	now := r.waiting
	r.waiting, r.writes = batch{done: make(chan struct{})}, now.since
	for _, c := range []chan struct{}{r.news, r.full} { // what they were about is in now
		select {
		case <-c:
		default:
		}
	}
	r.mu.Unlock()
	defer close(now.done)
	if now.missed.Protocols() > 0 {
		lost := r.box.LostEvents(now.missed)
		r.log.Error("the disk is too slow for everything that the eye hears", "lost", lost)
	} else if len(now.list) == 0 {
		return // somebody else has written it
	}
	if err := r.put(now.list...); err != nil {
		r.log.Error("couldn't store what was collected; it's lost", "messages", len(now.list), "error", err)
	} else if r.log.Enabled(context.Background(), slog.LevelDebug) {
		var runs []string
		for _, env := range now.list {
			if s := env.GetSnapshot(); s != nil && s.GetChunkIndex() == 0 {
				runs = append(runs, methodName(s.GetHeader().GetMethod()))
			}
		}
		r.log.Debug("what was collected is in the outbox", "messages", len(now.list), "runs", runs)
	}
	r.wrote = time.Now()
	r.mu.Lock()
	r.writes = time.Time{}
	r.mu.Unlock()
}
