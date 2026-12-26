package rules

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// seen leaves out what was found on devices of which the newest sign is that somebody signed in to the network on them. Nobody has seen those,
// or not for long. It's news once an eye, a switch or a router sees them, as for the alert about new devices. What the rule still knows stays, or
// it would be new again then. before is when the rule looked the last time.
func seen(ctx context.Context, tx pgx.Tx, orgID string, found []Match, have map[key]known, before time.Time) ([]Match, error) {
	knows := map[string]bool{}
	for k, was := range have {
		knows[k.device] = knows[k.device] || was.Gone.IsZero() || before.Sub(was.Gone) < forgetAfter // as decide has it
	}
	var ids []string
	for _, m := range found {
		if !knows[m.DeviceID] {
			ids = append(ids, m.DeviceID)
		}
	}
	if len(ids) == 0 {
		return found, nil
	}
	rows, _ := tx.Query(ctx, `SELECT m.device_id FROM device_macs m, jsonb_array_elements(m.presence) p, jsonb_array_elements(coalesce(p->'sources', '[]')) s
		WHERE m.org_id = $1 AND m.device_id = ANY ($2) GROUP BY m.device_id
		HAVING max((s->>'last')::timestamptz) FILTER (WHERE s->>'method' = 'sign_in') >= coalesce(max((s->>'last')::timestamptz) FILTER (WHERE s->>'method' <> 'sign_in'), '-infinity')`, orgID, ids)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("finding devices that nobody has seen: %w", err)
	}
	unseen := map[string]bool{}
	for _, id := range list {
		unseen[id] = true
	}
	return slices.DeleteFunc(found, func(m Match) bool { return unseen[m.DeviceID] }), nil
}
