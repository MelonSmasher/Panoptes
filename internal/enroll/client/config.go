package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const (
	// configWait is how long one request for a new config stays open. The bus may not notice that an
	// eye was stopped right after it had asked, and give the next config to nobody. So this is no
	// longer than the time after which the config is delivered again: see enroll.ConfigAckWait.
	configWait = 5 * time.Second
	// configRetry is how soon to ask again if there's no connection, or no consumer yet.
	configRetry = 2 * time.Second
)

// Config returns the newest config that the eye has, which may be from before it was
// restarted. It's nil if it never had one. Don't change it.
func (e *Eye) Config() *enrollv1.EyeConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.config
}

// Asked is closed once WatchConfigs has asked for a newer config than the stored one, and has the
// answer: Config returns it, or there was none. Until then, somebody may have changed something
// that the eye doesn't know about, such as what it has to leave alone.
func (e *Eye) Asked() <-chan struct{} { return e.asked }

// Applied returns what to say about it in heartbeats. It's nil if there's none.
func (e *Eye) Applied() *enrollv1.AppliedEyeConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.applied
}

// WatchConfigs calls apply with every new config until ctx is cancelled, one at a time. It
// doesn't call it with the one that Config returned beforehand.
//
// A config that isn't newer is ignored, and so is one that the api didn't seal for this eye.
// The last good one stays in force.
func (e *Eye) WatchConfigs(ctx context.Context, nc *nats.Conn, apply func(*enrollv1.EyeConfig)) error {
	id := e.Identity()
	reader, err := wire.NewConsumer(wire.EyeConfigs, id.OrgID, e.log)
	if err != nil {
		return err
	}
	take := func(msg *nats.Msg) {
		config, done := e.receive(ctx, reader, msg)
		if config != nil {
			apply(config)
		}
		if !done {
			return // it comes again soon
		}
		if err := msg.Ack(); err != nil {
			e.log.DebugContext(ctx, "acknowledging a config failed", "error", err)
		}
	}
	consumer := natsauth.EyeConfigConsumer(id.OrgID, id.EyeID)
	if !e.ask(ctx, nc, consumer, take) {
		return nil
	}
	e.askedOnce.Do(func() { close(e.asked) })

	js, err := nc.JetStream()
	if err != nil {
		return err
	}
	var sub *nats.Subscription
	for {
		// The eye may fetch from its consumer, but not look it up.
		sub, err = js.PullSubscribe("", "", nats.Bind(natsauth.EyeConfigStream, consumer), nats.SkipConsumerLookup())
		if err == nil {
			break
		}
		e.log.DebugContext(ctx, "can't ask for a config yet", "error", err)
		if !sleep(ctx, configRetry) {
			return nil
		}
	}
	defer func() { _ = sub.Unsubscribe() }()

	for ctx.Err() == nil {
		fetch, cancel := context.WithTimeout(ctx, configWait)
		msgs, err := sub.Fetch(1, nats.Context(fetch))
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, nats.ErrTimeout) {
			// The relay or the api hasn't got round to it, or there's no connection.
			e.log.DebugContext(ctx, "asking for a config failed", "error", err)
			sleep(ctx, configRetry)
		}
		for _, msg := range msgs {
			take(msg)
		}
	}
	return nil
}

// ask asks the bus once whether it has a config for the eye. It returns true when it has the answer,
// and false when ctx is over. Fetching can't tell "there's none" from "nobody has answered yet".
func (e *Eye) ask(ctx context.Context, nc *nats.Conn, consumer string, take func(*nats.Msg)) bool {
	var answers *nats.Subscription
	var lost time.Time // when the last request was given up on
	if e.Config() != nil {
		// The eye may have been stopped a moment ago, while it waited for a config. The bus doesn't notice,
		// and gives the next one to nobody. So "there's none" only counts once that's over.
		lost = time.Now()
	}
	for ctx.Err() == nil {
		msg, err := func() (*nats.Msg, error) {
			if answers == nil {
				sub, err := nc.SubscribeSync(nc.NewInbox())
				if err != nil {
					return nil, err
				}
				answers = sub
			}
			// This is answered at once, whether there's a config or not.
			err := nc.PublishRequest("$JS.API.CONSUMER.MSG.NEXT."+natsauth.EyeConfigStream+"."+consumer, answers.Subject, []byte(`{"batch":1,"no_wait":true}`))
			if err != nil {
				return nil, err
			}
			wait, cancel := context.WithTimeout(ctx, configWait)
			defer cancel()
			return answers.NextMsgWithContext(wait) // an answer to an earlier request is just as good
		}()
		switch {
		case ctx.Err() != nil:
		case errors.Is(err, context.DeadlineExceeded):
			lost = time.Now()
			continue
		case err != nil:
		case msg.Header.Get("Status") == "":
			take(msg)
			_ = answers.Unsubscribe()
			return true
		case msg.Header.Get("Status") == "404":
			// A config that got lost on the way to an earlier request isn't offered again yet.
			if rest := enroll.ConfigAckWait - time.Since(lost); rest > 0 {
				sleep(ctx, rest)
				continue
			}
			_ = answers.Unsubscribe()
			return true
		default:
			err = fmt.Errorf("%s %s", msg.Header.Get("Status"), msg.Header.Get("Description"))
		}
		e.log.DebugContext(ctx, "can't ask for a config yet", "error", err)
		sleep(ctx, configRetry)
	}
	return false // whoever ends ctx closes the connection too
}

// receive returns the config in a message if it's news, and stores it. If it isn't done, that didn't
// work: the message has to come again. After a restart, the eye would go by the config from before that,
// and might send something to a device that it has to leave alone.
func (e *Eye) receive(ctx context.Context, reader *wire.Consumer, msg *nats.Msg) (config *enrollv1.EyeConfig, done bool) {
	m, err := reader.Decode(msg.Subject, msg.Header, msg.Data)
	if err == nil {
		config, err = e.open.Open(m.Body.(*enrollv1.SealedEyeConfig))
	}
	if err != nil {
		e.log.ErrorContext(ctx, "ignored a config that isn't good", "error", err)
		return nil, true
	}
	news, version := e.accept(config, msg.Data), config.GetVersion()
	if !news && version != e.unstored {
		e.log.InfoContext(ctx, "ignored a config that isn't newer", "version", version)
		return nil, true
	}
	// As it came, so still sealed.
	if err := writeFile(filepath.Join(e.dir, configFile), msg.Data); err != nil {
		if news {
			e.log.ErrorContext(ctx, "storing the config failed; the eye goes by it, and keeps trying", "version", version, "error", err)
		}
		e.unstored = version
	} else {
		if !news {
			e.log.InfoContext(ctx, "stored the config after all", "version", version)
		}
		e.unstored = 0
		if err := e.forgetBefore(); err != nil {
			e.log.WarnContext(ctx, "couldn't delete the key from before the eye enrolled again", "error", err)
		}
	}
	if !news {
		return nil, e.unstored == 0
	}
	e.log.InfoContext(ctx, "got a new config", "version", version)
	return config, e.unstored == 0
}

// accept makes a config the current one if it's newer.
func (e *Eye) accept(config *enrollv1.EyeConfig, value []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if config.GetVersion() <= e.config.GetVersion() {
		return false
	}
	e.config, e.applied = config, enroll.Applied(config.GetVersion(), value)
	if config.GetSiteId() != e.id.SiteID {
		e.renewSoon() // the JWT still lets it publish from the old one, and nowhere else
	}
	return true
}

// forgetBefore deletes the key from before the eye enrolled again. Nothing takes it any more.
func (e *Eye) forgetBefore() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.id.Before == nil {
		return nil
	}
	e.id.Before = nil
	return e.id.save(e.dir)
}

// loadConfig reads the stored config, with the eye's keys or those from before it enrolled again.
func (e *Eye) loadConfig() {
	config, value, err := readConfig(e.dir, e.open)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil && e.id.Before != nil {
		if opener, bad := e.id.Before.opener(e.id); bad == nil {
			config, value, err = readConfig(e.dir, opener)
		}
	}
	if err != nil {
		e.log.Error("the stored config is no good, so the eye waits for a new one", "error", err)
		return
	}
	e.accept(config, value)
}

// opener returns what opens the configs from back then.
func (b *before) opener(id Identity) (enroll.Opener, error) {
	key, err := nkeys.FromCurveSeed([]byte(b.Curve))
	if err != nil {
		return enroll.Opener{}, errors.New("the eye's old curve key is damaged")
	}
	return enroll.Opener{OrgID: id.OrgID, EyeID: id.EyeID, Key: key, API: b.APICurveKey}, nil
}

// readConfig opens the stored config, and returns it as it's stored too.
func readConfig(dir string, opener enroll.Opener) (*enrollv1.EyeConfig, []byte, error) {
	value, err := os.ReadFile(filepath.Join(dir, configFile)) //nolint:gosec // the eye's own directory
	if err != nil {
		return nil, nil, err
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if err := proto.Unmarshal(value, sealed); err != nil {
		return nil, nil, err
	}
	config, err := opener.Open(sealed)
	return config, value, err
}

// cachedVersion returns the version of the stored config, or 0. Nobody has to be able to open
// it: this is for an eye that's about to get new keys.
func cachedVersion(dir string) uint64 {
	value, err := os.ReadFile(filepath.Join(dir, configFile)) //nolint:gosec // the eye's own directory
	if err != nil {
		return 0
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if proto.Unmarshal(value, sealed) != nil {
		return 0
	}
	return sealed.GetVersion()
}

// sleep reports whether ctx is still good afterwards.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
