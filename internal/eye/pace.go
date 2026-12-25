package eye

import (
	"context"
	"time"
)

const (
	// MaxSent is the most messages a second that an eye publishes, over any 5 seconds. What's
	// refused or sent again counts too, because it's just as much work for the bus.
	//
	// It's a promise. The central services cut off whoever sends far more, and work out how much
	// that is from this (Limits.Eyes in internal/natsauth/keeper). Raising it needs a higher
	// limit there first, on every installation that the eye may connect to. Without a pace, the
	// eye's disk would decide: from a fast one, it sent 33,000 a second.
	MaxSent = 5000

	// MaxSentBytes is the most bytes a second, over any 5 seconds as well. It's a promise like
	// MaxSent, and the limit that goes with it is there too. All central services share one
	// connection to the bus, and a flood of large messages would cut them off.
	MaxSentBytes = 20_000_000

	// observationPace and observationBytes are how much of those observations get. The rest is for
	// heartbeats, for answers, and for the batch that a stretch of 5 seconds starts with.
	observationPace  = MaxSent - 200
	observationBytes = MaxSentBytes - 2_000_000
	// overhead is about what a message has besides its envelope: the subject, the headers, and
	// who it's from.
	overhead = 512
)

// pace keeps messages under observationPace and observationBytes. Time that isn't used is lost,
// not saved up: after a pause, the eye doesn't get to send faster. Only one goroutine at a time
// can use it.
type pace struct{ next time.Time }

// wait returns when more may be sent, or false if ctx ends first.
func (p *pace) wait(ctx context.Context) bool {
	if d := time.Until(p.next); d > 0 {
		return pause(ctx, d, nil)
	}
	return ctx.Err() == nil
}

// sending says that so many messages go out now, with so many bytes in their envelopes.
func (p *pace) sending(messages, size int) {
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	size += messages * overhead
	p.next = p.next.Add(max(time.Duration(messages)*time.Second/observationPace, time.Duration(size)*time.Second/observationBytes))
}
