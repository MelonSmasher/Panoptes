package bus

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

const (
	// atOnce is how many heartbeats a reader has on its way to it at a time. They can be large.
	atOnce = 16
	// answerWait is how long the server may take to say what there is.
	answerWait = 10 * time.Second
	// listenRetry is how soon it tries again after something went wrong.
	listenRetry = 2 * time.Second
)

// Heard is a heartbeat as a reader gets it.
type Heard struct {
	Subject string
	Data    []byte
	// Came is how many heartbeats of all eyes there have been by this one, and Read how many of those the
	// readers of this role have had. What's between the two was replaced by a newer one of the same eye
	// before anybody got to see it.
	Came, Read uint64
	// Look is which look of the reader's it came in, from 1 on. It starts again when the reader has been
	// away, even if only for a moment.
	Look uint64
}

// Listen calls hear with the heartbeats of all eyes, until ctx is cancelled. Every so often it takes what
// there is, which is only the newest one of each eye. So an eye that sends a lot of them doesn't get more
// through than others. If readers took them as they came, all of that would go out to each reader, over
// the connection that it shares with everything else in its process.
//
// Processes of the same role share them. The api counts who sends too many, and that takes one process that
// gets to see all of them: see count in internal/api/heartbeats.go. The notifier's have no data in them: see
// relay.HeartbeatConsumers.
//
// It calls hearing, if there is one, with whether it's able to hear anything, whenever that changes.
func Listen(
	ctx context.Context, nc *nats.Conn, role string, every time.Duration, log *slog.Logger, hear func(Heard), hearing func(bool),
) {
	if hearing == nil {
		hearing = func(bool) {}
	}
	last, phase := "", startup.Begin()
	for ctx.Err() == nil {
		err := listen(ctx, nc, role, every, hear, func() { last = ""; hearing(true) })
		hearing(false)
		if ctx.Err() != nil {
			return
		}
		level := phase.Level()
		if text := level.String() + err.Error(); text != last {
			last = text
			log.Log(ctx, level, "can't hear the eyes; still trying", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(listenRetry):
		}
	}
}

func listen(ctx context.Context, nc *nats.Conn, role string, every time.Duration, hear func(Heard), ready func()) error {
	js, err := jetstream.New(nc)
	if err != nil {
		return err
	}
	consumer, err := js.Consumer(ctx, natsauth.HeartbeatStream, role)
	if err != nil {
		return err
	}
	ready()
	tick := time.NewTicker(every)
	defer tick.Stop()
	look, last := uint64(0), time.Now()
	for {
		if look++; time.Since(last) > 2*every {
			look = 1
		}
		if err := takeAll(ctx, consumer, look, hear); err != nil {
			return err
		}
		last = time.Now()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// takeAll takes the heartbeats that are there. Once an eye comes up again, it has had all of those, and
// the rest is new.
func takeAll(ctx context.Context, consumer jetstream.Consumer, look uint64, hear func(Heard)) error {
	had := map[string]bool{}
	for {
		batch, err := consumer.FetchNoWait(atOnce)
		if err != nil {
			return err
		}
		n, again := 0, false
		late := time.NewTimer(answerWait)
		for more := true; more; {
			select {
			case <-ctx.Done():
				late.Stop()
				return ctx.Err()
			case <-late.C:
				return errors.New("the server doesn't say whether there are any heartbeats")
			case m, ok := <-batch.Messages():
				if more = ok; ok {
					n, again = n+1, again || had[m.Subject()]
					had[m.Subject()] = true
					h := Heard{Subject: m.Subject(), Data: m.Data(), Look: look}
					if at, err := m.Metadata(); err == nil {
						h.Came, h.Read = at.Sequence.Stream, at.Sequence.Consumer
					}
					hear(h)
				}
			}
		}
		late.Stop()
		if err := batch.Error(); err != nil {
			return err
		}
		if n < atOnce || again {
			return nil
		}
	}
}
