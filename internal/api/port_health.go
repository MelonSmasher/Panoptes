package api

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// healthShown is for how long what a switch said about its ports still counts. It's asked about once an hour, or once a day if it has
// enough to do.
const healthShown = 36 * time.Hour

// yesterday is when the day before a moment began, in UTC, as the errors of ports are counted.
func yesterday(now time.Time) time.Time {
	return now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
}

// onSwitch is a port of a switch, by the ID that it's polled under.
type onSwitch struct{ polled, port string }

// health is how a port is doing. Both are nil if the switch wasn't asked, or doesn't say.
type health struct {
	errors *apiv1.PortErrors
	power  *apiv1.PortPower
}

// portHealth returns how some ports are doing.
func (s *Server) portHealth(ctx context.Context, orgID string, ports []onSwitch) (map[onSwitch]health, error) {
	out := map[onSwitch]health{}
	if len(ports) == 0 {
		return out, nil
	}
	polled, names := make([]string, len(ports)), make([]string, len(ports))
	for i, p := range ports {
		polled[i], names[i] = p.polled, p.port
	}
	now := s.now()
	since := yesterday(now)
	rows, err := s.pool.Query(ctx, `
		SELECT p.polled, p.port, c.counted_since IS NOT NULL OR coalesce(e.errors, 0) > 0, coalesce(e.errors, 0)::text, coalesce(e.damaged, 0)::text,
			-- Without errors from before, they've only been counted since then.
			CASE WHEN c.counted_since > $6 AND coalesce(e.first >= (c.counted_since AT TIME ZONE 'UTC')::date, true) THEN c.counted_since ELSE $6 END,
			w.state, w.class, w.milliwatts, w.read_at, CASE WHEN w.milliwatts IS NULL THEN m.asks END
		FROM unnest($2::text[], $3::text[]) AS p (polled, port)
		LEFT JOIN port_counters c ON c.org_id = $1 AND c.infrastructure_device_id = p.polled AND c.port = p.port AND c.read_at > $5
		LEFT JOIN LATERAL (SELECT sum(x.errors) AS errors, sum(x.damaged) AS damaged, min(x.day) AS first FROM port_errors x
			WHERE x.org_id = $1 AND x.infrastructure_device_id = p.polled AND x.port = p.port AND x.day >= $4::date) e ON c.port IS NOT NULL
		LEFT JOIN port_power w ON w.org_id = $1 AND w.infrastructure_device_id = p.polled AND w.port = p.port AND w.read_at > $5
		LEFT JOIN LATERAL (SELECT max((n.med ->> 'power')::integer) AS asks FROM infrastructure_neighbors n
			WHERE n.org_id = $1 AND n.infrastructure_device_id = p.polled AND n.port = p.port AND n.current) m ON w.port IS NOT NULL AND w.milliwatts IS NULL
		WHERE c.port IS NOT NULL OR w.port IS NOT NULL`, orgID, polled, names, since.Format(time.DateOnly), now.Add(-healthShown), since)
	if err != nil {
		return nil, fmt.Errorf("reading how ports are doing: %w", err)
	}
	var at onSwitch
	var counts bool
	var errors, damaged string
	var state *string
	var class, milliwatts, asks *uint32
	var read *time.Time
	var from time.Time
	if _, err := pgx.ForEachRow(rows, []any{&at.polled, &at.port, &counts, &errors, &damaged, &from, &state, &class, &milliwatts, &read, &asks}, func() error {
		var h health
		if counts {
			h.errors = &apiv1.PortErrors{Since: timestamp(&from)}
			if _, err := fmt.Sscan(errors+" "+damaged, &h.errors.Count, &h.errors.Damaged); err != nil {
				return fmt.Errorf("the errors of a port: %w", err)
			}
		}
		if state != nil {
			h.power = &apiv1.PortPower{State: *state, Class: class, Milliwatts: milliwatts, ReadAt: timestamp(read), AsksMilliwatts: asks}
		}
		out[at] = h
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading how ports are doing: %w", err)
	}
	return out, nil
}

// powerUnits returns how much power a switch has to give, and how much of it is used. Some say nonsense, such as that they give many times
// of what they have.
func (s *Server) powerUnits(ctx context.Context, orgID, polled string) ([]*apiv1.GetSwitchResponse_PowerUnit, error) {
	rows, err := s.pool.Query(ctx, `SELECT unit, used, capacity, read_at FROM power_units
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND read_at > $3 AND capacity > 0 AND used * 100 <= capacity * 110 ORDER BY unit`, orgID, polled, s.now().Add(-healthShown))
	if err != nil {
		return nil, fmt.Errorf("reading a switch's power: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.GetSwitchResponse_PowerUnit, error) {
		u := &apiv1.GetSwitchResponse_PowerUnit{}
		var at time.Time
		err := row.Scan(&u.Unit, &u.UsedWatts, &u.CapacityWatts, &at)
		u.ReadAt = timestamp(&at)
		return u, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading a switch's power: %w", err)
	}
	return list, nil
}

// powerOf fills in what power a device gets, where it's plugged in now. It has to be the one that gets it: a computer behind a
// telephone doesn't. If somebody announces itself on the port, it's that one, and otherwise the only one there.
func (s *Server) powerOf(ctx context.Context, orgID string, d *apiv1.Device, on map[string]map[string][]*apiv1.Device_Location) error {
	var ports []onSwitch
	for id, list := range on {
		for port := range list {
			ports = append(ports, onSwitch{id, port})
		}
	}
	known, err := s.portHealth(ctx, orgID, ports)
	if err != nil {
		return err
	}
	for at, h := range known {
		if h.power.GetState() != "delivering" && h.power.GetMilliwatts() == 0 {
			continue
		}
		first := on[at.polled][at.port][0]
		if first.GetBehind() != nil || first.GetSeveralOnPort() || !first.GetCurrent() {
			continue
		}
		its := false
		for _, n := range first.GetNeighbors() {
			its = its || n.GetKnown().GetId() == d.GetDeviceId()
		}
		if !its && len(first.GetNeighbors()) == 0 {
			// The locations go by MAC address, and one device can have several.
			if err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM locations l WHERE l.org_id = $1 AND l.infrastructure_device_id = $2 AND l.port = $3 AND l.current
				AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.device_id = $4))`, orgID, at.polled, at.port, d.GetDeviceId()).Scan(&its); err != nil {
				return fmt.Errorf("looking who's alone on a port: %w", err)
			}
		}
		if !its {
			continue
		}
		for _, l := range on[at.polled][at.port] {
			l.Power = h.power
		}
	}
	return nil
}
