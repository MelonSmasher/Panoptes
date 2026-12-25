package ingest

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/relay"
)

// EnsureStream creates the stream of observations and ingest's consumer, or brings them up to
// date. The relay does the same for every stream, and with authentication on, nobody else may.
// Ingest itself may only read, so it looks for the consumer first and tries this if there's
// none.
func EnsureStream(ctx context.Context, js jetstream.JetStream, maxBytes int64, replicas int) error {
	all := relay.Streams(replicas)
	stream := all[slices.IndexFunc(all, func(s jetstream.StreamConfig) bool { return s.Name == relay.StreamObservations })]
	if maxBytes > 0 {
		stream.MaxBytes = maxBytes
	}
	if _, err := js.CreateOrUpdateStream(ctx, stream); err != nil {
		return fmt.Errorf("ingest: stream %s: %w", stream.Name, err)
	}
	if _, err := js.CreateOrUpdateConsumer(ctx, stream.Name, relay.Consumers()[stream.Name]); err != nil {
		return fmt.Errorf("ingest: consumer %s: %w", relay.ConsumerIngest, err)
	}
	return nil
}

// findConsumer returns the consumer, making it if it's missing and this process may.
func findConsumer(ctx context.Context, js jetstream.JetStream, maxBytes int64, replicas int) (jetstream.Consumer, error) {
	c, err := js.Consumer(ctx, relay.StreamObservations, relay.ConsumerIngest)
	if errors.Is(err, jetstream.ErrStreamNotFound) || errors.Is(err, jetstream.ErrConsumerNotFound) {
		if err := EnsureStream(ctx, js, maxBytes, replicas); err != nil {
			return nil, err
		}
		c, err = js.Consumer(ctx, relay.StreamObservations, relay.ConsumerIngest)
	}
	if err != nil {
		return nil, fmt.Errorf("ingest: consumer %s: %w", relay.ConsumerIngest, err)
	}
	return c, nil
}
