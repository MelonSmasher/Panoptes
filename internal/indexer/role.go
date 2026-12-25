package indexer

import (
	"context"
	"errors"

	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Role is the indexer as a central service. It reads the settings that
// opensearch.FromSettings lists, and
//
//	PANOPTES_SEARCH_SHARDS   how many parts the index is split into (default 1)
//	PANOPTES_SEARCH_REBUILD  any text; changing it rebuilds the index, which is needed after
//	                         the database was restored from a backup
//
// Without an OpenSearch it does nothing. Triggers wait in NATS then, one for each device.
// Whenever OpenSearch is added, the index is built from the database.
func Role() roles.Role {
	return roles.Role{
		Name:    "indexer",
		Summary: "keeps the search index in OpenSearch up to date, and rebuilds it",
		Setup: func(env *roles.Env) (roles.RunFunc, error) {
			cfg := Config{
				Shards:  env.Settings.Int("SEARCH_SHARDS", 1),
				Rebuild: env.Settings.String("SEARCH_REBUILD", ""),
			}
			client, err := opensearch.FromSettings(env.Settings)
			if err != nil {
				return nil, err
			}
			if client == nil {
				return func(ctx context.Context) error {
					env.Log.WarnContext(ctx, "there's no search: "+roles.EnvPrefix+"OPENSEARCH_URL isn't set")
					<-ctx.Done()
					return nil
				}, nil
			}
			pool, dbErr := env.DB()
			nc, natsErr := env.NATS()
			if err := errors.Join(dbErr, natsErr); err != nil {
				return nil, err
			}
			x, err := New(NewPostgres(pool), pool, client, nc, cfg, env.Log)
			if err != nil {
				return nil, err
			}
			env.Ready("opensearch", client.Ping)
			return x.Run, nil
		},
	}
}
