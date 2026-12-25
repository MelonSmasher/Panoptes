package eye

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
)

const (
	// Events are written together, because each write waits for the disk. This is how long the
	// first of them waits for others, and how many there can be.
	gather    = 200 * time.Millisecond
	gatherMax = 1000
	// eventsWaiting is how many events there's room for while the disk is busy.
	eventsWaiting = 8192
)

// recorder puts what the engine collects into the outbox.
type recorder struct {
	box *outbox.Outbox
	log *slog.Logger
	// chunk is about how large the chunks of a snapshot get.
	chunk int

	events chan *envelopev1.Envelope

	mu     sync.Mutex
	missed outbox.MissedEvents // what there was no room for
}

func newRecorder(box *outbox.Outbox, log *slog.Logger) *recorder {
	return &recorder{box: box, log: log, chunk: maxChunk, events: make(chan *envelopev1.Envelope, eventsWaiting)}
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

// event takes in something that was heard. The interface isn't read while it runs, so it never
// waits.
func (r *recorder) event(e collect.Event) {
	env := passiveEnvelope(e)
	select {
	case r.events <- env:
	default:
		r.mu.Lock()
		defer r.mu.Unlock()
		r.missed.Add(e.Event)
	}
}

// snapshot stores what a run has found.
func (r *recorder) snapshot(configVersion uint64, s *envelopev1.SnapshotChunk) {
	var list []*envelopev1.Envelope
	for _, chunk := range split(s, r.chunk) {
		env := envelope(configVersion)
		env.Kind = envelopev1.Kind_KIND_SNAPSHOT
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: chunk}
		list = append(list, env)
	}
	r.add(list)
}

// run stores events until ctx ends, and then what's left of them.
func (r *recorder) run(ctx context.Context) {
	for {
		select {
		case first := <-r.events:
			r.add(r.together(ctx, first))
		case <-ctx.Done():
			for len(r.events) > 0 {
				r.add(r.together(ctx, <-r.events))
			}
			r.add(nil) // what there was no room for, if nothing came after it
			return
		}
	}
}

func (r *recorder) together(ctx context.Context, first *envelopev1.Envelope) []*envelopev1.Envelope {
	list := []*envelopev1.Envelope{first}
	full := time.After(gather)
	for len(list) < gatherMax {
		select {
		case next := <-r.events:
			list = append(list, next)
			continue
		default:
		}
		select {
		case next := <-r.events:
			list = append(list, next)
		case <-full:
			return list
		case <-ctx.Done():
			return list
		}
	}
	return list
}

func (r *recorder) add(list []*envelopev1.Envelope) {
	r.mu.Lock()
	missed := r.missed
	r.missed = outbox.MissedEvents{}
	r.mu.Unlock()
	if missed.Protocols() > 0 {
		lost := r.box.LostEvents(missed)
		r.log.Error("the disk is too slow for everything that the eye hears", "lost", lost)
	}
	if err := r.box.Add(list...); err != nil {
		r.log.Error("couldn't store what was collected; it's lost", "messages", len(list), "error", err)
	}
}
