package ingest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

const (
	// serialsKept and portsKept are how much is remembered of what a device is made of. It can say whatever it likes.
	serialsKept, portsKept = 64, 4096
	// hardwareKept is how many devices are remembered that were at one place, one after the other.
	hardwareKept = 20
)

// noteHardware compares what a device is made of with what was there before, whenever its interfaces have been read.
// before is when that was the last time. So far it's only written down: nothing else goes by it yet.
func (s *switches) noteHardware(ctx context.Context, p *polled, before, at time.Time) error {
	is := hardware.Facts{Ports: portsOf(p.ports)}
	// It's only asked about its serial numbers once a day. Older ones may be those of what was there before.
	if p.unitsAt.After(before) {
		rows, _ := s.Query(ctx, `SELECT DISTINCT serial_number FROM infrastructure_units
			WHERE org_id = $1 AND infrastructure_device_id = $2 AND class = 'chassis' AND serial_number <> '' ORDER BY 1 LIMIT $3`, s.org, p.ID, serialsKept)
		var err error
		if is.Serials, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("ingest: reading a device's serial numbers: %w", err)
		}
	}
	if len(is.Ports) == 0 && len(is.Serials) == 0 {
		return nil
	}

	var first time.Time
	var was hardware.Facts
	var macs []net.HardwareAddr
	var unclear *time.Time
	err := s.QueryRow(ctx, `SELECT first_at, serial_numbers, port_macs, unclear_since FROM infrastructure_hardware
		WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY first_at DESC LIMIT 1`, s.org, p.ID).Scan(&first, &was.Serials, &macs, &unclear)
	fresh := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !fresh {
		return fmt.Errorf("ingest: reading what a device was made of: %w", err)
	}
	for _, m := range macs {
		was.Ports = append(was.Ports, macOf(m))
	}
	keep := was
	switch v := hardware.CompareHere(was, is); {
	case fresh || v == hardware.Another:
		first, keep, unclear = at, is, nil
	case v == hardware.Same:
		unclear = nil
		if len(is.Ports) > 0 {
			keep.Ports = is.Ports
		}
		if len(is.Serials) > 0 {
			keep.Serials = is.Serials
		}
	case hardware.TellsNothing(was.Ports) || hardware.TellsNothing(is.Ports):
		// Nothing contradicts anything, there's only too little to compare. What's new is good to know.
		if len(keep.Ports) == 0 {
			keep.Ports = is.Ports
		}
		if len(keep.Serials) == 0 {
			keep.Serials = is.Serials
		}
	case unclear == nil:
		unclear = &at
	}

	ports := make([]string, len(keep.Ports))
	for i, m := range keep.Ports {
		ports[i] = m.String()
	}
	var id []byte
	var boots *int64
	var started *time.Time
	if e := p.engine; len(e.GetId()) > 0 && !p.late {
		n, t := int64(e.GetBoots()), at.Add(-time.Duration(e.GetSeconds())*time.Second)
		id, boots, started = e.GetId(), &n, &t
	}
	if _, err := s.Exec(ctx, `INSERT INTO infrastructure_hardware AS h (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at, unclear_since, identity_at)
		VALUES ($1, $2, $3, $4, coalesce($5::text[], '{}'), $6::text[]::macaddr[], $7, $8, $9, $10, $4)
		ON CONFLICT (org_id, infrastructure_device_id, first_at) DO UPDATE SET last_at = EXCLUDED.last_at, serial_numbers = EXCLUDED.serial_numbers, port_macs = EXCLUDED.port_macs,
			-- That it has ever taken SNMPv3 isn't forgotten when it's read over SNMPv2c.
			engine_id = coalesce(EXCLUDED.engine_id, h.engine_id), engine_boots = CASE WHEN EXCLUDED.engine_id IS NULL THEN h.engine_boots ELSE EXCLUDED.engine_boots END,
			engine_started_at = CASE WHEN EXCLUDED.engine_id IS NULL THEN h.engine_started_at ELSE EXCLUDED.engine_started_at END, unclear_since = EXCLUDED.unclear_since`,
		s.org, p.ID, first, at, keep.Serials, ports, id, boots, started, unclear); err != nil {
		return fmt.Errorf("ingest: storing what a device is made of: %w", err)
	}
	if p.late {
		return nil // which engine it has is known from a newer one
	}
	// The login is for that engine from now on, if two have the address. Under an older config, it can have been another
	// address, or another login.
	proven := id
	if unclear != nil {
		proven = nil
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_snmp SET engine_id = $3 WHERE org_id = $1 AND infrastructure_device_id = $2 AND engine_id IS DISTINCT FROM $3
		AND ($3::bytea IS NULL OR engine_after = 0 OR engine_after < $4)`, s.org, p.ID, proven, int64(p.configVersion)); err != nil { //nolint:gosec // versions count up from 1
		return fmt.Errorf("ingest: noting whom a login is for: %w", err)
	}
	if first.Equal(at) {
		if _, err := s.Exec(ctx, `DELETE FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2
			AND first_at NOT IN (SELECT first_at FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY first_at DESC LIMIT $3)`,
			s.org, p.ID, hardwareKept); err != nil {
			return fmt.Errorf("ingest: forgetting what a device was made of: %w", err)
		}
	}
	return nil
}

// engineOf is the SNMPv3 engine that answered a run, if there's one that can be.
func engineOf(h *envelopev1.SnapshotHeader) *envelopev1.SnmpEngine {
	if n := len(h.GetSnmpEngine().GetId()); n < 5 || n > 32 {
		return nil
	}
	return h.GetSnmpEngine()
}
