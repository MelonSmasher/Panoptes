// Package conventions reads which locally administered MAC addresses an organization gives out itself. Whoever
// decides or shows whether an address is made up goes by the same list.
package conventions

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rules returns an organization's rules for MAC addresses: the built-in ones, and what an administrator has
// added. It reads them anew each time, so that a change counts at once. The list is short.
func Rules(ctx context.Context, q db.Querier, orgID string) (*identity.MACRules, error) {
	rows, _ := q.Query(ctx, `SELECT prefix FROM mac_conventions WHERE org_id = $1 ORDER BY prefix`, orgID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (identity.MACPrefix, error) {
		var text string
		if err := row.Scan(&text); err != nil {
			return identity.MACPrefix{}, err
		}
		return identity.ParseMACPrefix(text)
	})
	if err != nil {
		return nil, fmt.Errorf("reading the conventions for MAC addresses: %w", err)
	}
	return identity.NewMACRules(list...), nil
}
