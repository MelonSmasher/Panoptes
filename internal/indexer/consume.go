package indexer

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

// ConsumerName is the durable consumer on relay.StreamIndex that every indexer shares.
const ConsumerName = "indexer"

// ackWait is how long NATS waits for a trigger to be acknowledged before it hands it out
// again.
const ackWait = 3 * time.Minute

// idle is how long to wait for a trigger before asking again.
const idle = 30 * time.Second

var errNoIndex = errors.New("indexer: there's no search index yet")

// consume handles triggers as they come.
func (x *Indexer) consume(ctx context.Context) {
	var c jetstream.Consumer
	failures, phase := 0, startup.Begin()
	for ctx.Err() == nil {
		var err error
		if c == nil {
			c, err = x.consumer(ctx)
		}
		if err == nil {
			var msgs []jetstream.Msg
			if msgs, err = x.fetch(ctx, c); err != nil {
				c = nil // it may have been deleted
			} else if len(msgs) > 0 {
				err = x.take(ctx, msgs)
			}
		}
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			failures = 0
			continue
		case errors.Is(err, errNoIndex):
			select {
			case x.missing <- struct{}{}:
			default:
			}
		}
		failures++
		pause := x.backoff(failures)
		x.log.Log(ctx, phase.Level(), "indexing is held up; triggers wait in NATS", "error", err, "retry_in", pause)
		wait(ctx, pause, nil)
	}
}

// consumer looks up the consumer. Whoever is allowed to makes it, if it's not there: with
// authentication on, that's the relay and not the indexer.
func (x *Indexer) consumer(ctx context.Context) (jetstream.Consumer, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := x.js.Consumer(ctx, relay.StreamIndex, ConsumerName)
	if errors.Is(err, jetstream.ErrConsumerNotFound) {
		c, err = x.js.CreateConsumer(ctx, relay.StreamIndex, jetstream.ConsumerConfig{
			Durable:     ConsumerName,
			Description: "Brings the search index up to date",
			AckPolicy:   jetstream.AckExplicitPolicy,
			AckWait:     ackWait,
			MaxDeliver:  -1, // a trigger is never given up on
		})
	}
	if err != nil {
		return nil, fmt.Errorf("indexer: consumer %s of stream %s: %w", ConsumerName, relay.StreamIndex, err)
	}
	return c, nil
}

// fetch waits for a trigger, and returns it with the others that are ready.
func (x *Indexer) fetch(ctx context.Context, c jetstream.Consumer) ([]jetstream.Msg, error) {
	waiting, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	first, err := c.Next(jetstream.FetchContext(waiting))
	switch {
	case errors.Is(err, nats.ErrTimeout), errors.Is(err, jetstream.ErrNoMessages), errors.Is(err, context.DeadlineExceeded):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("indexer: waiting for triggers: %w", err)
	}
	msgs := []jetstream.Msg{first}
	if x.cfg.Batch > 1 {
		// If this fails, there's still the first one. The others come again.
		if more, err := c.FetchNoWait(x.cfg.Batch - 1); err == nil {
			for msg := range more.Messages() {
				msgs = append(msgs, msg)
			}
		}
	}
	return msgs, nil
}

// take handles triggers: new ones together, and those that have come before one by one, in case
// one of them brings down this program.
func (x *Indexer) take(ctx context.Context, msgs []jetstream.Msg) error {
	var fresh []jetstream.Msg
	var errs []error
	for _, msg := range msgs {
		if x.aside.New(msg) {
			fresh = append(fresh, msg)
			continue
		}
		end, ok, err := x.aside.Begin(ctx, msg)
		if err != nil {
			_ = msg.NakWithDelay(x.retryIn(msg))
			errs = append(errs, err)
			continue
		}
		if ok {
			errs = append(errs, x.handle(ctx, []jetstream.Msg{msg}))
		}
		end()
	}
	if len(fresh) > 0 {
		errs = append(errs, x.handle(ctx, fresh))
	}
	return errors.Join(errs...)
}

// handle indexes the devices that triggers are about, and acknowledges the triggers. What
// failed is tried again later, and the error is one of the reasons.
func (x *Indexer) handle(ctx context.Context, msgs []jetstream.Msg) error {
	working, cancel := context.WithTimeout(ctx, x.cfg.Timeout)
	defer cancel()
	byKey := map[Key][]jetstream.Msg{}
	var keys []Key
	for _, msg := range msgs {
		m, ok := x.triggers.Open(msg)
		if !ok {
			continue
		}
		k := Key{m.OrgID, m.Rest[0]}
		if byKey[k] == nil {
			keys = append(keys, k)
		}
		byKey[k] = append(byKey[k], msg)
	}
	if len(keys) == 0 {
		return nil
	}
	failed, err := x.refresh(working, keys)
	for k, msgs := range byKey {
		reason := err
		if reason == nil {
			reason = failed[k]
		}
		for _, msg := range msgs {
			// If the answer gets lost, the trigger comes again, which does no harm.
			switch {
			case reason == nil:
				_ = msg.Ack()
			case ctx.Err() != nil:
				_ = msg.Nak() // shutting down; someone else may be there
			default:
				_ = msg.NakWithDelay(x.retryIn(msg))
			}
		}
	}
	for k, reason := range failed {
		return fmt.Errorf("indexer: %d of %d devices, such as %s: %w", len(failed), len(keys), k.DeviceID, reason)
	}
	return err
}

func (x *Indexer) retryIn(msg jetstream.Msg) time.Duration {
	meta, err := msg.Metadata()
	if err != nil {
		return x.cfg.RetryMax
	}
	return x.backoff(int(min(meta.NumDelivered, 64))) //nolint:gosec // it's small
}

// refresh brings the documents of these devices up to date, in every index that takes
// writes. It returns the devices that failed, or an error if all of them did.
func (x *Indexer) refresh(ctx context.Context, keys []Key) (failed map[Key]error, err error) {
	// The triggers are here already, so an index that shows up after this will be given what
	// they're about by whoever is building it.
	targets, err := x.targets(ctx)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, errNoIndex
	}
	x.step("targets")
	devices, err := x.src.Devices(ctx, keys)
	if err != nil {
		return nil, fmt.Errorf("indexer: reading devices: %w", err)
	}
	if len(devices) < len(keys) {
		// Those that were deleted have a version to delete the document with. Of the others, nothing is known: the trigger is from
		// before the database was restored.
		there := map[Key]bool{}
		for _, d := range devices {
			there[d.Key] = true
		}
		missing := slices.DeleteFunc(slices.Clone(keys), func(k Key) bool { return there[k] })
		states, err := x.src.States(ctx, missing)
		if err != nil {
			return nil, err
		}
		for _, s := range states {
			if s.Gone {
				devices = append(devices, Device{State: s})
			}
		}
		if n := len(keys) - len(devices); n > 0 {
			x.log.WarnContext(ctx, "got triggers for devices that don't exist", "devices", n)
		}
	}
	x.step("devices")
	return x.store(ctx, targets, devices), nil
}

// store writes devices to indices, and returns the ones that need another try. It notes what the
// indices lack.
func (x *Indexer) store(ctx context.Context, targets []string, devices []Device) map[Key]error {
	failed := map[Key]error{}
	gaps := map[Key]Gap{}
	lacks := func(d Device, l Lacks) { gaps[d.Key] = Gap{d.Key, d.Version, l, len(d.Services)} }
	refused, cut := x.storeOnce(ctx, targets, devices, failed)
	for k, services := range cut {
		gaps[k] = Gap{Lacks: Some, Services: services}
	}
	if len(refused) > 0 {
		// Something about these devices isn't what the mapping expects. Trying again can't help.
		// But no device may keep itself out of the index by what it says, so leave that out.
		whole := map[Key]Device{}
		for i, d := range refused {
			x.log.ErrorContext(ctx, "OpenSearch refused a device's document; indexing it without services and names",
				"device", d.DeviceID, "version", d.Version, "error", failed[d.Key])
			delete(failed, d.Key)
			whole[d.Key] = d
			lacks(d, Details)
			refused[i].Services, refused[i].Names, refused[i].DHCP = nil, nil, DHCP{}
		}
		refused, _ = x.storeOnce(ctx, targets, refused, failed)
		for i, d := range refused {
			x.log.ErrorContext(ctx, "OpenSearch refused that too, removing any older document",
				"device", d.DeviceID, "version", d.Version, "error", failed[d.Key])
			delete(failed, d.Key)
			lacks(whole[d.Key], All)
			refused[i].Gone = true
		}
		// Delete at the refused version. A newer document (or a target
		// that accepted this version) wins. Keep failures for redelivery.
		if len(refused) > 0 {
			x.storeOnce(ctx, targets, refused, failed)
		}
	}
	var stored []Gap
	for _, d := range devices {
		if failed[d.Key] == nil {
			g := gaps[d.Key]
			g.Key, g.Version = d.Key, d.Version
			stored = append(stored, g)
		}
	}
	if len(stored) == 0 {
		return failed
	}
	if err := x.src.PutGaps(ctx, stored); err != nil {
		for _, g := range stored {
			failed[g.Key] = err // the documents are there, and are written once more
		}
	}
	return failed
}

// storeOnce adds the devices that failed to failed. Of those, it returns the ones whose
// documents were refused. cut has the devices that didn't fit into a document as they are, and how many
// services were left out.
func (x *Indexer) storeOnce(ctx context.Context, targets []string, devices []Device, failed map[Key]error) (refused []Device, cut map[Key]int) {
	cut = map[Key]int{}
	var writes []opensearch.Write
	var of []int // the device of each write
	for i, d := range devices {
		var doc []byte
		if !d.Gone {
			projected := Project(d)
			if projected.Truncated {
				cut[d.Key] = projected.MissingServices
			}
			var err error
			if doc, err = projected.encode(); err != nil {
				failed[d.Key] = err
				refused = append(refused, d)
				continue
			}
		}
		for _, t := range targets {
			writes = append(writes, opensearch.Write{Index: t, ID: DocumentID(d.Key), Version: d.Version, Doc: doc})
			of = append(of, i)
		}
	}
	for j, err := range x.os.Bulk(ctx, writes) {
		if err == nil {
			continue
		}
		d := devices[of[j]]
		before, again := failed[d.Key], opensearch.Refused(err)
		// A write that may still work outweighs one that was refused.
		if before == nil || opensearch.Refused(before) && !again {
			failed[d.Key] = err
		}
	}
	for _, d := range devices {
		if opensearch.Refused(failed[d.Key]) {
			refused = append(refused, d)
		}
	}
	return refused, cut
}
