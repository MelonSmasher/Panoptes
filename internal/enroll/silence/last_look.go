package silence

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// A LastLook is either a request for fresh evidence or a question for a person.
// Neither authorizes retirement. The final decision needs a new check of the
// address, reachability and delivery, and a recheck of these facts under lock.
type LastLook struct {
	ID       string
	Days     int
	LastDay  *time.Time
	Question string
}

// Reasons for leaving a decision to a person. These describe the current state,
// so an unanswered question doesn't create a succession of alerts.
const (
	FellSilentTogether = "together"
	NobodyNearby       = "nobody_nearby"
	LoginWithheld      = "login_withheld"
	AddressAnswers     = "address_answers"
)

// A known device has taken the address. That explains a reply without
// identifying the missing switch or authorizing its retirement.
const anotherMAC = `EXISTS (SELECT 1 FROM bindings b JOIN device_macs m ON m.org_id=b.org_id AND m.mac=b.mac
	WHERE b.org_id=d.org_id AND b.address_space_id=d.address_space_id AND b.ip=d.address AND b.closed_at IS NULL
		AND (m.address_space_id=d.address_space_id OR m.address_space_id='' AND NOT EXISTS (
			SELECT 1 FROM device_macs x WHERE x.org_id=b.org_id AND x.mac=b.mac AND x.address_space_id=d.address_space_id))
		AND NOT b.contested AND m.device_id IS DISTINCT FROM d.device_id AND b.last_confirmed_alive>=c.there_at
		AND EXISTS (SELECT 1 FROM devices k WHERE k.org_id=b.org_id AND k.device_id=m.device_id AND k.status='active'))`

// LastLooks returns the devices worth checking after the configured number of
// whole weeks. Call after NoteSigns, with the same trusted time. A gap adds no
// days. A timeout at the start of an outage can still have a recent neighbor
// reading or a working local interface. It needs a second day within 26 hours,
// far enough away that the same reading cannot prove both.
//
// Compare the last accepted readings, not when the reports arrived. If several
// stopped within half an hour, wait at least two weeks. One other device read
// at the same site every day by that eye for a fortnight lets us check them individually again.
func LastLooks(ctx context.Context, q db.Querier, org string, now time.Time) ([]LastLook, error) {
	rows, _ := q.Query(ctx, `WITH readers AS MATERIALIZED (
		SELECT d.infrastructure_device_id AS id, d.site_id,d.address_space_id,d.address,t.last_read_eye_id AS eye, d.poller_eye_id, t.answered_at,
			greatest(t.answered_at, c.confirmed_at) AS seen, c.unanswered_at,
			greatest(c.refused_at, c.maybe_at) AS doubtful,
			greatest(c.other_at, CASE WHEN c.there_at IS NOT NULL AND NOT `+replaced+` AND NOT `+someoneElses+` AND NOT `+anotherMAC+` THEN c.there_at END) AS occupied,
			(SELECT min(at) FROM unnest(c.timeouts) x(at)) AS first_try,
			s.withheld, s.withheld_since, g.gear_silent_weeks * 7 AS required,
			d.out_of_service_at IS NULL AND d.split_into IS NULL AND (
				d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL OR
				d.poller_eye_id IS NULL AND d.displaced_at IS NOT NULL AND d.other_at IS NOT NULL) AS eligible,
			t.fell_together OR t.answered_at - lag(t.answered_at) OVER by_eye <= interval '30 minutes'
				OR lead(t.answered_at) OVER by_eye - t.answered_at <= interval '30 minutes' AS grouped
		FROM organizations g JOIN infrastructure_devices d USING (org_id)
		JOIN infrastructure_state t USING (org_id,infrastructure_device_id)
		LEFT JOIN infrastructure_contact c USING (org_id,infrastructure_device_id)
		LEFT JOIN infrastructure_snmp s USING (org_id,infrastructure_device_id)
		WHERE g.org_id = $1 AND g.gear_silent_weeks > 0 AND t.answered_at IS NOT NULL
		WINDOW by_eye AS (PARTITION BY t.last_read_eye_id ORDER BY t.answered_at)),
	witnessed AS (
		SELECT DISTINCT d.poller_eye_id AS eye, d.site_id
		FROM infrastructure_devices d JOIN infrastructure_state t USING (org_id,infrastructure_device_id)
		WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND d.out_of_service_at IS NULL AND d.displaced_at IS NULL
			AND t.read_here_at BETWEEN $2::timestamptz - interval '26 hours' AND $2
			AND t.read_here_days @> daterange(($2 AT TIME ZONE 'UTC')::date - 14, ($2 AT TIME ZONE 'UTC')::date, '[)'))
	SELECT * FROM (SELECT r.id, history.days, history.last_day,
		CASE WHEN r.withheld IN ('other_mac', 'not_seen_now', 'mac_not_seen', 'address_needs_another_press', 'other_hardware', 'no_approved_mac')
				THEN CASE WHEN least(r.first_try, history.first_day, r.withheld_since) <= $2 - interval '168 hours' THEN $3::text END
			WHEN r.withheld <> '' THEN NULL
			WHEN r.occupied > coalesce(history.last_day, r.seen + interval '2 hours')
				THEN CASE WHEN least(r.first_try, history.first_day) <= $2 - interval '168 hours' THEN $6::text END
			WHEN history.days >= r.required AND r.doubtful > history.last_day THEN NULL
			WHEN history.days >= r.required AND r.grouped AND r.eye IS NOT NULL AND w.eye IS NULL AND current_eye.eye IS NULL THEN $4::text
			WHEN history.days>=r.required AND w.eye IS NULL AND current_eye.eye IS NULL AND NOT EXISTS (
                SELECT FROM ranges a WHERE a.org_id=$1 AND a.eye_id IN (r.eye,r.poller_eye_id) AND a.site_id=r.site_id AND a.address_space_id=r.address_space_id
                    AND a.kind='attached' AND a.cidr >>= r.address) THEN $5::text
            WHEN history.days < r.required AND (history.last_day IS NULL OR history.last_day < $2 - interval '336 hours')
				AND r.first_try <= $2 - interval '168 hours'
				AND r.unanswered_at BETWEEN $2 - interval '26 hours' AND $2
				AND (r.doubtful IS NULL OR r.doubtful < r.unanswered_at - interval '26 hours') THEN $5::text
			WHEN history.days >= r.required THEN ''
		END AS question
	FROM readers r LEFT JOIN witnessed w USING (eye,site_id)
	LEFT JOIN witnessed current_eye ON current_eye.eye=r.poller_eye_id AND current_eye.site_id=r.site_id
	CROSS JOIN LATERAL (
		SELECT count(*)::integer AS days, min(at) AS first_day, max(at) AS last_day FROM (
			SELECT at, reason, lead(at) OVER (ORDER BY day) AS following FROM infrastructure_silent_days
			WHERE org_id = $1 AND infrastructure_device_id = r.id AND at > r.seen + interval '2 hours' AND at <= $2
		) h WHERE reason IN ('sweep','discovery') OR following > at + interval '4 hours' AND following <= at + interval '26 hours'
	) history
	WHERE r.eligible AND r.seen <= $2 - r.required * interval '24 hours'
		AND (r.eye IS NULL OR r.grouped IS NOT TRUE OR r.answered_at <= $2 - interval '336 hours')
	) choices WHERE question IS NOT NULL ORDER BY id COLLATE "C"`, org, now, LoginWithheld, FellSilentTogether, NobodyNearby, AddressAnswers)
	looks, err := pgx.CollectRows(rows, pgx.RowToStructByPos[LastLook])
	if err != nil {
		return nil, fmt.Errorf("silence: choosing devices for a last look: %w", err)
	}
	return looks, nil
}
