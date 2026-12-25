package trends

import (
	"errors"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Role is what counts, as a central service. It reads the settings for the database, those that
// opensearch.FromSettings lists, and
//
//	PANOPTES_TRENDS_EVERY      how often today is counted (default 1h)
//	PANOPTES_TRENDS_KEPT_DAYS  how long the numbers stay (default 732, which is two years)
//
// Without OpenSearch, tracked searches have no numbers.
func Role() roles.Role {
	return roles.Role{
		Name:    "trends",
		Summary: "counts devices day by day, for the trends",
		Setup: func(env *roles.Env) (roles.RunFunc, error) {
			s := env.Settings
			every, kept := s.Duration("TRENDS_EVERY", DefaultEvery), s.Int("TRENDS_KEPT_DAYS", int(DefaultKept/(24*time.Hour)))
			var problems []error
			if every < MinEvery {
				problems = append(problems, fmt.Errorf("%sTRENDS_EVERY has to be at least %s", roles.EnvPrefix, MinEvery))
			}
			if kept < 1 || kept > 36500 {
				problems = append(problems, errors.New(roles.EnvPrefix+"TRENDS_KEPT_DAYS has to be from 1 to 36500"))
			}
			client, err := opensearch.FromSettings(s) // nil if there's none
			problems = append(problems, err)
			pool, err := env.DB()
			if err := errors.Join(append(problems, err)...); err != nil {
				return nil, err
			}
			c := &Counter{Pool: pool, Search: client, Log: env.Log, Every: every, Kept: time.Duration(kept) * 24 * time.Hour}
			return c.Run, nil
		},
	}
}
