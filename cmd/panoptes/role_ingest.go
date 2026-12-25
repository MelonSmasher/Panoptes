package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/oui"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/results"
	"github.com/melonsmasher/panoptes/internal/roles"
)

func init() {
	registry.Register(roles.Role{
		Name:    "ingest",
		Summary: "works out devices, addresses and services from what the eyes observe",
		Setup: func(env *roles.Env) (roles.RunFunc, error) {
			pool, dbErr := env.DB()
			nc, natsErr := env.NATS()
			if err := errors.Join(dbErr, natsErr); err != nil {
				return nil, err
			}
			s := env.Settings
			i, err := ingest.New(pool, nc, ingest.Config{
				StreamBytes:       int64(s.Int("INGEST_STREAM_BYTES", relay.DefaultObservationBytes)),
				Replicas:          s.Int("NATS_REPLICAS", 1),
				ProxyARPAddresses: s.Int("INGEST_PROXY_ARP_ADDRESSES", 0),
				NewDevices:        s.Int("INGEST_NEW_DEVICES", 0),
				NewDevicesPerHour: s.Int("INGEST_NEW_DEVICES_PER_HOUR", 0),
				EyeBytes:          s.Int("INGEST_EYE_BYTES", 0),
				EyeBytesPerHour:   s.Int("INGEST_EYE_BYTES_PER_HOUR", 0),
				SearchDomains:     s.List("SEARCH_DOMAINS"),
				HistoryKept:       s.Duration("HISTORY_KEPT", 0),
				Deletions:         s.String("DELETIONS_DIR", ""),
				Freshness:         s.Duration("INGEST_FRESHNESS", 0),
				FirstCycle:        s.Duration("INGEST_FIRST_CYCLE", 0),
				Vendor:            func(m identity.MAC) string { return oui.Embedded().Lookup(m).Name },
				Enrich: func(ctx context.Context, tx pgx.Tx, org identity.OrgID, r identity.EnrichRequest) error {
					return results.Ask(ctx, tx, org, r.Device, r.Space, r.Reason)
				},
			}, env.Log)
			if err != nil {
				return nil, err
			}
			env.Ready("ingest", i.Ready)
			return i.Run, nil
		},
	})
}
