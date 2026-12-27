package api

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// inBrief returns what a list says about its devices beside their names, by ID. It asks once, however long the list is. OFFSET 0 has
// Postgres work out each view for these devices only, and not for all that there are. Those that nobody knows anything about aren't in it.
//
// people is whether whoever asks may see who has a device, which only administrators may.
func inBrief(ctx context.Context, q db.Querier, orgID string, ids []string, people bool) (map[string]*apiv1.Brief, error) {
	about := make(map[string]*apiv1.Brief, len(ids))
	if len(ids) == 0 {
		return about, nil
	}
	rows, _ := q.Query(ctx, `
		SELECT k.id, coalesce(t.type, ''), coalesce(f.value, v.vendor, ''), coalesce(f.probably, false), coalesce(w.account, ''), coalesce(p.full_name, '')
		FROM (SELECT DISTINCT id FROM unnest($2::text[]) u (id)) k JOIN devices d ON d.org_id = $1 AND d.device_id = k.id
		LEFT JOIN LATERAL (SELECT n.type FROM device_types_now n WHERE n.org_id = $1 AND n.device_id = k.id OFFSET 0) t ON true
		LEFT JOIN LATERAL (SELECT n.value, n.probably FROM device_facts_now n WHERE n.org_id = $1 AND n.device_id = k.id AND n.fact = 'maker' AND n.value <> '' OFFSET 0) f ON true
		LEFT JOIN LATERAL (SELECT m.vendor FROM device_macs m WHERE m.org_id = $1 AND m.device_id = k.id AND m.vendor <> '' ORDER BY m.mac, m.address_space_id LIMIT 1) v ON true
		LEFT JOIN LATERAL (SELECT n.account, n.person FROM device_whose_now n WHERE $3 AND n.org_id = $1 AND n.device_id = k.id OFFSET 0) w ON true
		LEFT JOIN directory_people p ON p.org_id = $1 AND p.identity_key = w.person AND w.person <> ''`, orgID, ids, people)
	var id string
	var b apiv1.Brief
	if _, err := pgx.ForEachRow(rows, []any{&id, &b.Type, &b.Maker, &b.MakerProbable, &b.Person, &b.PersonFullName}, func() error {
		if b.GetType() != "" || b.GetMaker() != "" || b.GetPerson() != "" {
			about[id] = &apiv1.Brief{Type: b.GetType(), Maker: b.GetMaker(), MakerProbable: b.GetMakerProbable(), Person: b.GetPerson(), PersonFullName: b.GetPersonFullName()}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what the devices of a list are: %w", err)
	}
	return about, nil
}
