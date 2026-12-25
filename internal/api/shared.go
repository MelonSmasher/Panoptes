package api

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// maxShared is how many shared addresses a device's page has at most.
const maxShared = 100

// shared returns the addresses that a device and others use in turns. What a device did before it was merged into
// another counts for that one, and so nobody shares an address with itself.
func (s *Server) shared(ctx context.Context, orgID, id string) ([]*apiv1.Device_SharedAddress, error) {
	names := newTimeline()
	rows, _ := s.pool.Query(ctx, `
		WITH now AS (
			SELECT s.ip, s.address_space_id, coalesce(h.new_device_id, s.holder_device_id) AS holder, coalesce(o.new_device_id, s.other_device_id) AS other, s.since
			FROM shared_addresses s LEFT JOIN device_aliases h ON h.org_id = s.org_id AND h.old_device_id = s.holder_device_id
			LEFT JOIN device_aliases o ON o.org_id = s.org_id AND o.old_device_id = s.other_device_id
			WHERE s.org_id = $1)
		SELECT host(ip), address_space_id, CASE holder WHEN $2 THEN other ELSE holder END, holder = $2, min(since) FROM now
		WHERE $2 IN (holder, other) AND holder <> other GROUP BY ip, address_space_id, holder, other ORDER BY ip, address_space_id, 3 LIMIT $3`, orgID, id, maxShared)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Device_SharedAddress, error) {
		var space, other string
		var since time.Time
		d := &apiv1.Device_SharedAddress{}
		err := row.Scan(&d.Ip, &space, &other, &d.HasIt, &since)
		d.AddressSpace, d.Other, d.Since = refTo(names.spaces, space), refTo(names.names, other), timestamp(&since)
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking for shared addresses: %w", err)
	}
	return list, names.fill(ctx, s.pool, orgID)
}
