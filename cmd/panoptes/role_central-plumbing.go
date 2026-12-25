package main

import (
	"errors"

	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles"
)

func init() {
	registry.Register(roles.Role{
		Name:    "relay",
		Summary: "publishes events, index triggers, enrichment jobs and eye configs from the outbox to NATS",
		Setup: func(env *roles.Env) (roles.RunFunc, error) {
			pool, dbErr := env.DB()
			nc, natsErr := env.NATS()
			if err := errors.Join(dbErr, natsErr); err != nil {
				return nil, err
			}
			r, err := relay.New(pool, nc, relay.Config{
				Replicas: env.Settings.Int("NATS_REPLICAS", 1),
				// The relay makes the stream that eyes publish to, because nobody else may.
				ObservationBytes: int64(env.Settings.Int("INGEST_STREAM_BYTES", relay.DefaultObservationBytes)),
			}, env.Log)
			if err != nil {
				return nil, err
			}
			return r.Run, nil
		},
	})
}
