package ingest

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/wifi"
)

// takeWiFi stores what an access point's Wi-Fi is called, if it has said so this time. If that's something else than before, whoever is
// connected through it is indexed again. Which VLAN a name goes with is up to package wifi, and so is for how long it counts.
func (s *switches) takeWiFi(ctx context.Context, p *polled, rows *envelopev1.SnmpSystemRows, at time.Time) error {
	if rows.MoreWifiNames == nil {
		return nil
	}
	names, ports, numbers, more := []string{}, []string{}, []int64{}, rows.GetMoreWifiNames()
	for _, n := range rows.GetWifiNames() {
		if name := string(n.GetSsid()); wifi.IsName(name) {
			names, ports, numbers = append(names, name), append(ports, clean(n.GetInterface())), append(numbers, int64(n.GetIfIndex()))
		} else {
			more = true
		}
	}
	if len(names) == 0 {
		return s.withoutWiFi(ctx, p, at)
	}
	var changed bool
	if err := s.QueryRow(ctx, `
		WITH said AS (SELECT DISTINCT x.name, coalesce(i.name, '') AS port FROM unnest($3::text[], $4::text[], $5::bigint[]) x (name, port, if_index)
			LEFT JOIN LATERAL (SELECT i.name FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $2
				AND CASE WHEN x.if_index > 0 THEN i.if_index = x.if_index ELSE i.name = x.port END LIMIT 1) i ON true),
		was AS (SELECT name, port FROM infrastructure_wifi WHERE org_id = $1 AND infrastructure_device_id = $2),
		other AS (SELECT EXISTS (SELECT * FROM said EXCEPT SELECT * FROM was) OR EXISTS (SELECT * FROM was EXCEPT SELECT * FROM said)
			OR EXISTS (SELECT 1 FROM infrastructure_wifi WHERE org_id = $1 AND infrastructure_device_id = $2 AND more <> $7) AS changed),
		gone AS (DELETE FROM infrastructure_wifi w WHERE w.org_id = $1 AND w.infrastructure_device_id = $2 AND NOT EXISTS (SELECT 1 FROM said WHERE said.name = w.name AND said.port = w.port)),
		put AS (INSERT INTO infrastructure_wifi AS w (org_id, infrastructure_device_id, name, port, more, since, read_at) SELECT $1::text, $2::text, name, port, $7::boolean, $6::timestamptz, $6 FROM said ORDER BY name, port
			ON CONFLICT (org_id, infrastructure_device_id, name, port) DO UPDATE SET more = EXCLUDED.more, missing_since = NULL, read_at = EXCLUDED.read_at, since = CASE WHEN (SELECT o.changed FROM other o) THEN EXCLUDED.since ELSE w.since END)
		SELECT changed FROM other`, s.org, p.ID, names, ports, numbers, at, more).Scan(&changed); err != nil {
		return fmt.Errorf("ingest: storing what an access point's Wi-Fi is called: %w", err)
	}
	if !changed {
		return nil
	}
	return s.touchConnected(ctx, p)
}

// withoutWiFi notes that an access point says that it has no names. Once can be a coincidence: some are off for a moment, or are just
// being set up. So what it had goes when it has none the next time either.
func (s *switches) withoutWiFi(ctx context.Context, p *polled, at time.Time) error {
	var gone bool
	if err := s.QueryRow(ctx, `
		WITH first AS (UPDATE infrastructure_wifi SET missing_since = $3 WHERE org_id = $1 AND infrastructure_device_id = $2 AND missing_since IS NULL),
		gone AS (DELETE FROM infrastructure_wifi WHERE org_id = $1 AND infrastructure_device_id = $2 AND missing_since IS NOT NULL RETURNING 1)
		SELECT EXISTS (SELECT 1 FROM gone)`, s.org, p.ID, at).Scan(&gone); err != nil {
		return fmt.Errorf("ingest: noting that an access point has no names of Wi-Fi: %w", err)
	}
	if !gone {
		return nil
	}
	return s.touchConnected(ctx, p)
}

// touchConnected has whoever is connected through an access point indexed again.
func (s *switches) touchConnected(ctx context.Context, p *polled) error {
	if p.Device == "" {
		return nil
	}
	rows, _ := s.Query(ctx, `SELECT connected_through($1, $2)`, s.org, p.Device)
	devices, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: finding who's connected through an access point: %w", err)
	}
	for _, id := range devices {
		s.Touch(identity.DeviceID(id))
	}
	return nil
}
