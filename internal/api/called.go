package api

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// calledAs is what to call some devices from the index, by their IDs. The index has the plain names, which is what
// searches go by. One that has no name isn't in there.
func calledAs(ctx context.Context, q db.Querier, orgID string, docs []indexer.Document) (map[string]string, error) {
	as := map[string]string{}
	var ids, names, sources []string
	for _, d := range docs {
		if len(d.Names) == 0 {
			continue
		}
		as[d.DeviceID] = d.Names[0].Name
		ids, names, sources = append(ids, d.DeviceID), append(names, d.Names[0].Name), append(sources, d.Names[0].Source)
	}
	if len(ids) == 0 {
		return as, nil
	}
	rows, _ := q.Query(ctx, called.Again, orgID, ids, names, sources)
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		as[id] = name
		return nil
	}); err != nil {
		return nil, fmt.Errorf("telling devices apart: %w", err)
	}
	return as, nil
}
