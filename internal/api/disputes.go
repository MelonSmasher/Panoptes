package api

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// maxDisputes is how many addresses in doubt a device's page has at most. With two networks in one address
// space by mistake, a router can have very many.
const maxDisputes = 100

// disputes returns the addresses at which one eye sees a device, and another eye something else. Ingest keeps
// them for a while after that's over, so only those count whose holder still has the address.
func (s *Server) disputes(ctx context.Context, orgID, id string, eyes map[string]string) ([]*apiv1.Device_Dispute, error) {
	rows, _ := s.pool.Query(ctx, identities+`, now AS (
			SELECT t.ip, t.address_space_id, coalesce(h.new_device_id, t.device_id) AS holder, coalesce(o.new_device_id, t.other_device_id) AS other, t.eye_id, t.other_eye_id, t.started_at
			FROM address_disputes t LEFT JOIN device_aliases h ON h.org_id = $1 AND h.old_device_id = t.device_id LEFT JOIN device_aliases o ON o.org_id = $1 AND o.old_device_id = t.other_device_id
			WHERE t.org_id = $1 AND (t.device_id IN (SELECT device_id FROM ids) OR t.other_device_id IN (SELECT device_id FROM ids)))
		SELECT host(now.ip), now.address_space_id, coalesce(now.holder, ''), coalesce(now.other, ''), now.eye_id, now.other_eye_id, now.started_at FROM now
		WHERE now.holder IS DISTINCT FROM now.other AND (now.holder IS NULL OR EXISTS (SELECT 1 FROM bindings b LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = b.device_id
			WHERE b.org_id = $1 AND b.address_space_id = now.address_space_id AND b.ip = now.ip AND b.closed_at IS NULL AND coalesce(a.new_device_id, b.device_id) = now.holder))
		ORDER BY now.started_at DESC, now.ip, now.address_space_id LIMIT $3`, orgID, id, maxDisputes)
	names := newTimeline()
	named := func(eye string) *apiv1.Named { return &apiv1.Named{Id: eye, Name: cmp.Or(eyes[eye], eye)} }
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Device_Dispute, error) {
		var space, holder, other, eye, otherEye string
		var since time.Time
		d := &apiv1.Device_Dispute{}
		err := row.Scan(&d.Ip, &space, &holder, &other, &eye, &otherEye, &since)
		d.AddressSpace, d.Since, d.HasIt, d.GatewayHasIt = refTo(names.spaces, space), timestamp(&since), holder == id, holder == ""
		if !d.GetHasIt() {
			eye, otherEye, other = otherEye, eye, holder
		}
		if d.Eye, d.OtherEye = named(eye), named(otherEye); other != "" {
			d.Other = refTo(names.names, other)
		}
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking for addresses in doubt: %w", err)
	}
	return list, names.fill(ctx, s.pool, orgID)
}
