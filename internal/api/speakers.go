package api

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// maxSpeakers is how many machines that speak for others there are at most in an answer. Anybody on a
// network can look like one.
const maxSpeakers = 100

// repeatsFor is how long a machine counts as one that repeats things after the last time, as it does for ingest.
const repeatsFor = 24 * time.Hour

// speakForOthers returns the machines that answer or speak for others: a device's, or those that an eye has
// noticed. The other ID is empty.
func (s *Server) speakForOthers(ctx context.Context, orgID, deviceID, eyeID string) ([]*apiv1.SpeaksForOthers, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT r.kind, r.mac::text, coalesce(m.device_id, ''), coalesce(`+calledName+`, ''), r.address_space_id, coalesce(a.name, r.address_space_id), r.eye_id, coalesce(e.name, r.eye_id),
			coalesce(CASE r.kind WHEN 'proxy_arp' THEN (SELECT cidr::text FROM ranges WHERE org_id = $1 AND range_id = r.target) ELSE r.target END, ''), r.addresses, r.since, r.last_seen
		FROM responders r LEFT JOIN address_spaces a USING (org_id, address_space_id) LEFT JOIN eyes e USING (org_id, eye_id)
		-- A MAC can be one device's in this address space, and another's everywhere else.
		LEFT JOIN LATERAL (SELECT device_id FROM device_macs WHERE org_id = r.org_id AND mac = r.mac AND address_space_id IN ('', r.address_space_id)
			ORDER BY address_space_id DESC LIMIT 1) m ON true
		LEFT JOIN devices d ON d.org_id = r.org_id AND d.device_id = m.device_id
		WHERE r.org_id = $1 AND ($2 = '' OR m.device_id = $2) AND ($3 = '' OR r.eye_id = $3) AND (r.kind = 'proxy_arp' OR r.last_seen > $4)
		ORDER BY r.last_seen DESC, r.mac, r.address_space_id, r.kind LIMIT $5`, orgID, deviceID, eyeID, s.now().Add(-repeatsFor), maxSpeakers)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.SpeaksForOthers, error) {
		o, d := &apiv1.SpeaksForOthers{AddressSpace: &apiv1.Named{}, Eye: &apiv1.Named{}}, &apiv1.Named{}
		var kind, where string
		var since, last time.Time
		err := row.Scan(&kind, &o.Mac, &d.Id, &d.Name, &o.AddressSpace.Id, &o.AddressSpace.Name, &o.Eye.Id, &o.Eye.Name, &where, &o.Addresses, &since, &last)
		if o.Since, o.LastAt = timestamp(&since), timestamp(&last); d.GetId() != "" {
			o.Device = d
		}
		if o.How, o.Range = apiv1.SpeaksForOthers_HOW_ANSWERS_ARP, where; kind != "proxy_arp" {
			o.How, o.Range, o.Interface, o.Addresses = apiv1.SpeaksForOthers_HOW_REPEATS, "", where, 0
		}
		return o, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking for machines that speak for others: %w", err)
	}
	return list, nil
}
