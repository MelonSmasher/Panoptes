package results

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/outbox/aside"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

const (
	// idle is how long one request for a message waits for it.
	idle = 30 * time.Second
	// maxPause is the longest wait after something that failed.
	maxPause = 30 * time.Second
	// maxDeliveries is how often a result is tried that fails because of what's in it. One that fails
	// for any other reason is tried for as long as it takes.
	maxDeliveries = 20
	// maxWait is the longest wait between two tries.
	maxWait = 5 * time.Minute
)

// consume applies results as they come, until ctx is cancelled.
func (r *Results) consume(ctx context.Context) {
	var c jetstream.Consumer
	failures, phase := 0, startup.Begin()
	for ctx.Err() == nil {
		var err error
		if c == nil {
			c, err = r.consumer(ctx)
		}
		if err == nil {
			var msg jetstream.Msg
			if msg, err = next(ctx, c); err != nil {
				c = nil // it may have been deleted
			} else if msg != nil {
				r.take(ctx, msg)
			}
		}
		if err == nil || ctx.Err() != nil {
			failures = 0
			continue
		}
		pause := min(time.Second<<min(failures, 10), maxPause)
		failures++
		r.log.Log(ctx, phase.Level(), "can't read results; they wait in NATS", "error", err, "retry_in", pause)
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

func (r *Results) consumer(ctx context.Context) (jetstream.Consumer, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := r.js.Consumer(ctx, relay.StreamResults, relay.ConsumerResults)
	if err != nil {
		return nil, fmt.Errorf("results: consumer %s of stream %s: %w", relay.ConsumerResults, relay.StreamResults, err)
	}
	return c, nil
}

// unread reports whether there are results on the bus that haven't been dealt with.
func (r *Results) unread(ctx context.Context) (bool, error) {
	if r.js == nil {
		return false, nil
	}
	c, err := r.consumer(ctx) // which asks how it's doing
	if err != nil {
		return false, err
	}
	info := c.CachedInfo()
	return info.NumPending > 0 || info.NumAckPending > 0, nil
}

// next returns the next message, or nil if there's none for a while.
func next(ctx context.Context, c jetstream.Consumer) (jetstream.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	msg, err := c.Next(jetstream.FetchContext(ctx))
	if errors.Is(err, nats.ErrTimeout) || errors.Is(err, jetstream.ErrNoMessages) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return nil, nil
	}
	return msg, err
}

// diagnosticResult supplies data only to the keeper. It may put a delivery
// aside long after permission was withdrawn. Leave the original message alone
// for normal handling, including retries.
type diagnosticResult struct{ jetstream.Msg }

func (m diagnosticResult) Data() []byte {
	data := m.Msg.Data()
	env := &envelopev1.Envelope{}
	res := &enrichv1.Result{}
	if proto.Unmarshal(data, env) != nil || env.GetAreaMessage() == nil || env.GetAreaMessage().UnmarshalTo(res) != nil {
		// No safe way to separate a picture from an unreadable delivery.
		return []byte{}
	}
	changed := false
	for _, target := range res.GetTargets() {
		for _, s := range target.GetServices() {
			if needsPicturePermission(s) && s.GetScreenshot() != nil {
				s.Screenshot = nil
				changed = true
			}
		}
	}
	if !changed {
		return data
	}
	if err := env.GetAreaMessage().MarshalFrom(res); err != nil {
		return []byte{}
	}
	b, err := proto.Marshal(env)
	if err != nil {
		return []byte{}
	}
	return b
}

// take deals with one message, unless it keeps bringing down this program.
func (r *Results) take(ctx context.Context, msg jetstream.Msg) {
	end, ok, err := r.aside.Begin(ctx, diagnosticResult{msg})
	if err != nil {
		r.log.WarnContext(ctx, "can't work on a result now; trying again later", "subject", msg.Subject(), "error", err)
		wait := r.cfg.retry
		if meta, err := msg.Metadata(); err == nil {
			wait = again(wait, meta.NumDelivered)
		}
		_ = msg.NakWithDelay(wait)
		return
	}
	defer end()
	if ok {
		r.handle(ctx, msg)
	} else {
		r.giveUpOn(ctx, msg)
	}
}

// giveUpOn lets the job of a message end that nobody will work on any more.
func (r *Results) giveUpOn(ctx context.Context, msg jetstream.Msg) {
	meta, err := msg.Metadata()
	if err != nil {
		return
	}
	res, err := contract.OpenResult(msg.Subject(), msg.Data())
	if err != nil {
		return // there's no telling which job that is, so it counts as lost after a while
	}
	if err := r.skip(ctx, res, meta.Timestamp); err != nil {
		r.log.WarnContext(ctx, "couldn't end the job of a result that can't be used; it counts as lost after a while", "job", res.GetJobId(), "error", err)
	}
}

// again returns how long a message waits that has failed so many times.
func again(first time.Duration, deliveries uint64) time.Duration {
	return min(first<<min(max(deliveries, 1)-1, 10), maxWait)
}

// handle deals with one message.
func (r *Results) handle(ctx context.Context, msg jetstream.Msg) {
	log := r.log.With("subject", msg.Subject())
	drop := func(reason string, err error) {
		log.WarnContext(ctx, "dropped a result", "reason", reason, "error", err)
		if err := msg.TermWithReason(reason); err != nil {
			log.WarnContext(ctx, "couldn't take a result off the bus", "error", err)
		}
	}
	meta, err := msg.Metadata()
	if err != nil {
		drop("malformed", err)
		return
	}
	res, err := contract.OpenResult(msg.Subject(), msg.Data())
	if err != nil {
		drop("malformed", err)
		return
	}
	if err = r.collect(ctx, res); err == nil {
		err = r.apply(ctx, res, meta.Timestamp)
	}
	if err == nil && res.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
		select {
		case r.ended <- struct{}{}:
		default: // it hasn't looked since the last one
		}
	}
	refused, isRefusal := errors.AsType[*refusal](err)
	switch {
	case isRefusal:
		drop(refused.reason, err)
		if refused.reason == notAskedFor {
			r.giveUpOn(ctx, msg)
		}
	case err != nil && ctx.Err() != nil:
		_ = msg.Nak()
	case err != nil:
		if meta.NumDelivered >= maxDeliveries && aside.ItsOwnFault(err) {
			log.ErrorContext(ctx, "a result can't be applied", "error", err, "job", res.GetJobId())
			if err = r.aside.Put(ctx, diagnosticResult{msg}); err == nil {
				r.giveUpOn(ctx, msg)
				return
			}
		}
		log.WarnContext(ctx, "applying a result failed; trying again later", "error", err, "job", res.GetJobId())
		_ = msg.NakWithDelay(again(r.cfg.retry, meta.NumDelivered))
	default:
		if err := msg.Ack(); err != nil {
			// Then it comes again, and changes nothing.
			log.WarnContext(ctx, "couldn't acknowledge a result", "error", err)
		}
	}
}
