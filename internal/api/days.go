package api

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/trends"
)

const (
	// deviceDays is how many days a device page shows. What they're made of is kept for as long, and
	// what eyes missed for longer: see inventory.MissedKept.
	deviceDays = inventory.KnownDays
	// mayMiss is how much of a day an eye can miss and still count as watching.
	mayMiss = time.Hour
)

// GetDeviceDays implements the service.
func (s deviceService) GetDeviceDays(ctx context.Context, req *connect.Request[apiv1.GetDeviceDaysRequest]) (*connect.Response[apiv1.GetDeviceDaysResponse], error) {
	orgID, now := caller(ctx).orgID, s.now()
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	today := trends.DayOf(now)
	resp := &apiv1.GetDeviceDaysResponse{From: (today - deviceDays + 1).String()}
	// An eye was watching if it was enrolled all day, has told of all of it by now, and wasn't offline or
	// lost what it saw for too long.
	rows, _ := s.pool.Query(ctx, `
		WITH ids AS MATERIALIZED (SELECT $2::text AS id UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2),
		days AS (SELECT $3::date + n AS day, ($3::date + n)::timestamp AT TIME ZONE 'UTC' AS since, ($3::date + n + 1)::timestamp AT TIME ZONE 'UTC' AS until FROM generate_series(0, $4::integer - 1) n),
		older AS MATERIALIZED (SELECT unnest(o.days) AS day FROM device_older_days o WHERE o.org_id = $1 AND o.device_id IN (SELECT id FROM ids)),
		missed AS MATERIALIZED (
			SELECT o.eye_id, o.last_heard_at AS since, coalesce(o.ended_at, 'infinity') AS until FROM eye_outages o JOIN eyes e USING (org_id, eye_id) JOIN devices d ON d.org_id = $1 AND d.device_id = $2 AND d.site_id = e.site_id
			WHERE o.org_id = $1
			UNION ALL SELECT g.eye_id, g.lost_from, g.lost_to FROM collection_gaps g JOIN eyes e USING (org_id, eye_id) JOIN devices d ON d.org_id = $1 AND d.device_id = $2 AND d.site_id = e.site_id
			WHERE g.org_id = $1 AND g.lost_to >= $3::date),
		eyes_there AS MATERIALIZED (
			SELECT e.eye_id, r.heard_until, (SELECT min(k.enrolled_at) FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id) AS enrolled,
				(SELECT max(coalesce(k.revoked_at, 'infinity')) FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id) AS revoked
			FROM devices d JOIN eyes e USING (org_id, site_id) JOIN eye_reception r USING (org_id, eye_id) WHERE d.org_id = $1 AND d.device_id = $2)
		SELECT EXISTS (SELECT 1 FROM ids JOIN device_days s ON s.org_id = $1 AND s.day = days.day AND s.device_id = ids.id) OR days.day IN (SELECT day FROM older),
			-- While it was a part of another device, or another one was a part of it, nobody told the two apart.
			days.day >= o.days_known_since AND days.until > d.first_seen AND NOT EXISTS (SELECT 1 FROM device_decisions m WHERE m.org_id = $1 AND m.kind = 'merge' AND m.undone_at > days.since AND m.decided_at < days.until
					AND (m.device_id IN (SELECT id FROM ids) OR m.other_device_id IN (SELECT id FROM ids)))
				AND EXISTS (SELECT 1 FROM eyes_there e WHERE e.heard_until >= days.until AND e.enrolled <= days.since AND e.revoked >= days.until
				AND coalesce((SELECT sum(least(m.until, days.until) - greatest(m.since, days.since)) FROM missed m WHERE m.eye_id = e.eye_id AND m.since < days.until AND m.until > days.since), '0') <= $5::interval)
		FROM days, organizations o, devices d WHERE o.org_id = $1 AND d.org_id = $1 AND d.device_id = $2 ORDER BY days.day`, orgID, id, (today - deviceDays + 1).Start(), deviceDays, mayMiss)
	var seen, watched bool
	if _, err := pgx.ForEachRow(rows, []any{&seen, &watched}, func() error {
		state := apiv1.DayState_DAY_STATE_UNKNOWN
		switch {
		case seen:
			state = apiv1.DayState_DAY_STATE_SEEN
		case watched && len(resp.GetDays()) < deviceDays-1:
			state = apiv1.DayState_DAY_STATE_NOT_SEEN
		}
		resp.Days = append(resp.Days, state)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("looking up when a device was there: %w", err)
	}
	return connect.NewResponse(resp), nil
}
