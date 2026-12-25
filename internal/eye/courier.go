package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

const (
	// loadBytes is about how much is on its way at a time, at most. How much it is depends on the line:
	// as much as gets through in loadTime. With more, heartbeats and answers would wait behind it, and
	// if the connection breaks, all of it is sent again. It starts with firstLoad, and one message is
	// always allowed.
	loadBytes = 4 << 20
	firstLoad = 64 << 10
	leastLoad = 4 << 10
	// fewest is how many messages may always be on their way. With fewer, ingest runs out of work
	// between two batches; `task eye-runtime:drain` measures that.
	fewest   = 64
	loadTime = 5 * time.Second
	// answerWait is how long the bus has to say that it has another message, once that's there.
	answerWait = 10 * time.Second
	// slowestLine is what a line has to manage, in bytes a second: 128 kbit/s. It's how much longer
	// than answerWait the bus gets for a large message.
	slowestLine = 16_000
	// The wait after a delivery that failed. It doubles each time.
	firstDelay = 500 * time.Millisecond
	lastDelay  = 30 * time.Second
	// crowdedWait is how long to wait when a subject is full, before one message tries whether
	// there's room again. That's normal for an eye that catches up, so it doesn't grow. Ingest
	// works through what fits on a subject in about this time, and with a longer wait it would
	// run out of work. `task eye-runtime:drain` measures that.
	crowdedWait = 100 * time.Millisecond
	// tidyEvery is how often to look for what has become too old, and offlineCheck how often to
	// look whether the connection is back, in case nobody says so.
	tidyEvery    = time.Minute
	offlineCheck = 2 * time.Second
)

// courier delivers the outbox to the message bus.
type courier struct {
	box *outbox.Outbox
	nc  *nats.Conn
	js  jetstream.JetStream
	// who returns who the eye is right now. Its site can change.
	who func() bus.Eye
	log *slog.Logger
	// These are for run and flush, which never run at the same time.
	pace pace
	load load
	// wait is answerWait, except in tests.
	wait time.Duration

	mu      sync.Mutex
	problem error // why the last delivery failed
}

func newCourier(box *outbox.Outbox, nc *nats.Conn, who func() bus.Eye, log *slog.Logger) (*courier, error) {
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, err
	}
	return &courier{box: box, nc: nc, js: js, who: who, log: log, wait: answerWait}, nil
}

// run delivers until ctx ends.
func (c *courier) run(ctx context.Context) {
	up := c.nc.StatusChanged(nats.CONNECTED)
	defer c.nc.RemoveStatusListener(up)
	delay, tidied, probe := firstDelay, time.Now(), false
	for ctx.Err() == nil {
		var d delivery
		if c.nc.IsConnected() {
			d = c.deliver(ctx, probe)
		}
		c.setProblem(ctx, d.err)
		probe = d.crowded()
		switch {
		case d.err != nil:
			// The outage may be over sooner than that, but not without the connection.
			if !pause(ctx, delay, up) {
				return
			}
			delay = min(2*delay, lastDelay)
			continue
		case probe:
			delay = firstDelay
			if !pause(ctx, crowdedWait, nil) {
				return
			}
			continue
		case d.taken > 0:
			delay = firstDelay
			continue
		}
		delay = firstDelay
		if time.Since(tidied) >= tidyEvery {
			if err := c.box.Tidy(); err != nil {
				c.log.ErrorContext(ctx, "couldn't tidy up the outbox", "error", err)
			}
			tidied = time.Now()
		}
		// There's nothing to send, or nobody to send it to.
		added, again := c.box.Added(), tidyEvery
		if !c.nc.IsConnected() {
			added, again = nil, offlineCheck
		}
		select {
		case <-ctx.Done():
		case <-added:
		case <-up:
		case <-time.After(again):
		}
	}
}

// pause waits for d, or until the connection is back. It returns false if ctx ends first.
func pause(ctx context.Context, d time.Duration, up <-chan nats.Status) bool {
	select {
	case <-ctx.Done():
		return false
	case <-up:
	case <-time.After(d):
	}
	return true
}

func (c *courier) setProblem(ctx context.Context, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if err != nil && (c.problem == nil || c.problem.Error() != err.Error()) {
		c.log.WarnContext(ctx, "couldn't deliver everything; trying again", "error", err)
	}
	c.problem = err
}

func (c *courier) health() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.problem
}

// flush delivers what's in the outbox, until something goes wrong or ctx ends.
func (c *courier) flush(ctx context.Context) {
	probe := false
	for c.nc.IsConnected() {
		d := c.deliver(ctx, probe)
		probe = d.crowded()
		if d.err != nil || d.taken+d.refused == 0 || probe && !pause(ctx, crowdedWait, nil) {
			return
		}
	}
}

// delivery is what became of some messages.
type delivery struct {
	// taken is how many the bus has now, and refused how many it had no room for on their
	// subject. Those are still in the outbox, at the front.
	taken, refused int
	// err is what else went wrong.
	err error
}

// crowded is whether to give the central services some time before sending more. While they
// take most of what's sent, there's no need to.
func (d delivery) crowded() bool { return d.err == nil && d.refused > 0 && d.refused >= d.taken }

// load is how much may be on its way: so many bytes, by how fast the line is, and so many messages, by
// how much room there was for them on their subject. While an eye catches up, ingest makes room for some
// at a time. More would only be refused, after they've taken their time on the line.
type load struct {
	bytes, messages int
	// stuck is whether some of what was sent may still be on its way, although nobody waits for it any
	// more. More would only queue up behind it.
	stuck bool
	// reconnects is for noticing a new connection, which may be over another line.
	reconnects uint64
}

// went says how it went: so many bytes were on their way, and all of them had an answer after so long.
func (l *load) went(bytes int, took time.Duration) {
	fits := int(float64(bytes) * float64(loadTime) / float64(max(took, time.Millisecond)))
	switch {
	case took > loadTime:
		l.bytes = max(min(fits, l.bytes), l.bytes/2, leastLoad)
	case bytes >= l.bytes/2: // or it says nothing about how much more there could be
		l.bytes = min(max(fits, l.bytes), 4*l.bytes, loadBytes)
	}
}

// room says how many messages the bus has taken, and how many it had no room for.
func (l *load) room(taken, refused int) {
	if refused > 0 {
		l.messages = max(taken, fewest)
	} else {
		l.messages = min(2*l.messages, outbox.Window)
	}
}

// failed says that there was no answer for too long.
func (l *load) failed() { l.bytes, l.stuck = max(l.bytes/2, leastLoad), true }

// ready makes sure that the line is clear.
func (c *courier) ready(ctx context.Context) error {
	if n := c.nc.Stats().Reconnects; c.load.bytes == 0 || n != c.load.reconnects {
		c.load = load{bytes: firstLoad, messages: outbox.Window, reconnects: n}
	}
	if !c.load.stuck {
		return nil
	}
	// The bus answers this only when it has everything that was sent before.
	ctx, cancel := context.WithTimeout(ctx, c.patience(c.load.bytes))
	defer cancel()
	if err := c.nc.FlushWithContext(ctx); err != nil {
		return fmt.Errorf("what was sent before is still on its way: %w", err)
	}
	c.load.stuck = false
	return nil
}

// patience is how long to wait for an answer that has so many bytes ahead of it.
func (c *courier) patience(bytes int) time.Duration {
	return c.wait + time.Duration(bytes)*time.Second/slowestLine
}

// deliver sends the messages at the front of the outbox, or only the first one to see whether
// there's room for it. It deletes those that the bus has taken.
func (c *courier) deliver(ctx context.Context, probe bool) delivery {
	if !c.pace.wait(ctx) {
		return delivery{err: ctx.Err()}
	}
	if err := c.ready(ctx); err != nil {
		return delivery{err: err}
	}
	most := c.load.messages
	if probe {
		most = 1
	}
	list, err := c.box.NextFew(c.load.bytes, most)
	if err != nil || len(list) == 0 {
		return delivery{err: err}
	}
	bytes := 0
	for _, m := range list {
		bytes += m.Size()
	}
	c.pace.sending(len(list), bytes)
	began := time.Now()
	results := c.sendAll(ctx, list)
	became := func(what error) bool {
		return slices.ContainsFunc(results, func(err error) bool { return errors.Is(err, what) })
	}
	switch {
	case became(errNoAnswer):
		c.load.failed()
	case !probe && !became(errGone):
		c.load.went(bytes, time.Since(began))
	}

	var d delivery
	var taken []outbox.Message
	for i, m := range list {
		switch err := results[i]; {
		case err == nil:
			taken = append(taken, m)
		case neverTaken(err):
			c.log.ErrorContext(ctx, "the message bus will never take this message, so it's dropped", "id", m.ID, "bytes", m.Size(), "error", err)
			if err := c.box.Reject(m); err != nil {
				d.err = err
			}
		case subjectFull(err):
			d.refused++
		case d.err == nil:
			d.err = err
		}
	}
	if err := c.box.Done(taken...); err != nil {
		return delivery{err: err} // they'll be sent again
	}
	d.taken = len(taken)
	if d.err == nil && !probe {
		c.load.room(d.taken, d.refused)
	}
	return d
}

var (
	errNoAnswer = errors.New("the message bus doesn't answer")
	errGone     = errors.New("the connection to the message bus is gone")
)

// sendAll sends messages, and returns what became of each. It waits for as long as answers keep coming:
// on a slow line, the last message is only there long after it was sent.
func (c *courier) sendAll(ctx context.Context, list []outbox.Message) []error {
	ctx, giveUp := context.WithCancelCause(ctx)
	defer giveUp(nil)
	// Whatever is on its way when the connection breaks gets no answer any more.
	down := c.nc.StatusChanged(nats.DISCONNECTED, nats.RECONNECTING, nats.CLOSED)
	defer c.nc.RemoveStatusListener(down)

	from, results, answers := c.who(), make([]error, len(list)), make(chan struct{}, len(list))
	largest := 0
	for i, m := range list {
		largest = max(largest, m.Size())
		go func() {
			results[i] = c.send(ctx, from, m)
			answers <- struct{}{}
		}()
	}
	// Between two answers, no more than one message has to get through.
	most := c.patience(largest)
	late := time.NewTimer(most)
	defer late.Stop()
	for left := len(list); left > 0; {
		select {
		case <-answers:
			left--
			late.Reset(most)
		case <-late.C:
			giveUp(fmt.Errorf("%w: nothing for %v", errNoAnswer, most.Round(time.Second)))
		case <-down:
			giveUp(errGone)
		}
	}
	return results
}

func (c *courier) send(ctx context.Context, from bus.Eye, m outbox.Message) error {
	data, err := m.Envelope(from.Producer())
	if err != nil {
		return err
	}
	// sendAll says when it's too late. But without a limit of its own, the client takes 5 seconds.
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	msg := nats.NewMsg(natsauth.EyeSubject("obs." + from.OrgID + "." + from.SiteID + "." + from.EyeID + "." + enumName(m.Kind, "KIND_")))
	msg.Data = data
	// If it has been there before, the bus only confirms it.
	if _, err = c.js.PublishMsg(ctx, msg, jetstream.WithMsgID(m.ID)); err != nil {
		if why := context.Cause(ctx); why != nil {
			err = why
		}
		return fmt.Errorf("sending an observation: %w", err)
	}
	return nil
}

// neverTaken is whether it's no use to try again.
func neverTaken(err error) bool {
	if errors.Is(err, nats.ErrMaxPayload) {
		return true
	}
	var api *jetstream.APIError
	return errors.As(err, &api) && api.ErrorCode == jetstream.JSErrCodeStreamMessageExceedsMaximum
}

// The stream holds only so many messages of one subject, so that one eye can't fill it. NATS has
// one code for everything that keeps a stream from storing a message, so the text has to tell
// this from a stream that's full.
const (
	codeNotStored   = 10077
	textSubjectFull = "maximum messages per subject exceeded"
)

// subjectFull is whether there are as many messages on the subject as the stream takes. An eye
// that catches up after an outage gets that until ingest has worked through some of them.
func subjectFull(err error) bool {
	var api *jetstream.APIError
	return errors.As(err, &api) && api.ErrorCode == codeNotStored && strings.Contains(api.Description, textSubjectFull)
}
