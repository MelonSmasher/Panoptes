package ingest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

const (
	// serialsKept and portsKept are how much is remembered of what a device is made of. It can say whatever it likes.
	serialsKept, portsKept = 64, 4096
	// hardwareKept is how many devices are remembered that were at one place, one after the other.
	hardwareKept = 20
	// ownKept is how many of its MAC addresses count that an eye has seen at its address.
	ownKept = 8
)

// noteHardware compares what a device is made of with what was there before, whenever its interfaces have been read.
// before is when its interfaces were last read.
func (s *switches) noteHardware(ctx context.Context, p *polled, before, at time.Time) error {
	is := hardware.Facts{Ports: portsOf(p.ports)}
	var first time.Time
	var was hardware.Facts
	var macs []net.HardwareAddr
	var unclear, since, identityAt *time.Time
	err := s.QueryRow(ctx, `SELECT first_at, serial_numbers, port_macs, unclear_since, part_since, identity_at FROM infrastructure_hardware
		WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY first_at DESC LIMIT 1`, s.org, p.ID).Scan(&first, &was.Serials, &macs, &unclear, &since, &identityAt)
	fresh := errors.Is(err, pgx.ErrNoRows)
	if err != nil && !fresh {
		return fmt.Errorf("ingest: reading what a device was made of: %w", err)
	}
	// A first look can have confirmed the remaining chassis of a stack since the last reading of its
	// interfaces. Don't put the old members back from a system table that predates that decision.
	if p.unitsAt.After(before) && (!p.ByNetwork || identityAt == nil || !p.unitsAt.Before(*identityAt)) {
		rows, _ := s.Query(ctx, `SELECT DISTINCT serial_number FROM infrastructure_units
			WHERE org_id = $1 AND infrastructure_device_id = $2 AND class = 'chassis' AND serial_number <> '' ORDER BY 1 LIMIT $3`, s.org, p.ID, serialsKept)
		if is.Serials, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("ingest: reading a device's serial numbers: %w", err)
		}
	}
	if len(is.Ports) == 0 && len(is.Serials) == 0 {
		return nil
	}

	for _, m := range macs {
		was.Ports = append(was.Ports, macOf(m))
	}
	keep := was
	switch v := hardware.CompareHere(was, is); {
	case since != nil:
		// It's only known in part who's there. What was there before stays as it was until the rest comes. See stillSet.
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
	if unclear != nil {
		return nil // it stays the engine that it was
	}
	if err := s.pin(ctx, p, first); err != nil {
		return err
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

// pin notes that a device's login is for the engine that has signed. It's the device's engine, and not the login's, so it stays if nobody has
// signed now, and if other hardware answers at the address: that one would have the login then, and the device itself wouldn't any more. If the
// same hardware has another engine than before, it's for that one from now on. first is since when this hardware is there. Without that, only
// what isn't known yet is filled in.
//
// Under an older config, it can have been another address. Somebody who has approved the MAC address of new hardware has said that it's the device.
func (s *switches) pin(ctx context.Context, p *polled, first time.Time) error {
	if len(p.engine.GetId()) == 0 || p.late {
		return nil
	}
	var since *time.Time
	var own []identity.MAC
	if !first.IsZero() { // its interfaces have just been read
		since, own = &first, p.ports.WithBase()
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_snmp s SET engine_id = $3 WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND s.version = 'v3' AND s.engine_id IS DISTINCT FROM $3
		AND (s.engine_after = 0 OR s.engine_after < $4)
		AND (s.engine_id IS NULL OR $5::timestamptz IS NOT NULL AND (s.approved_macs && $6::text[]::macaddr[]
			OR EXISTS (SELECT 1 FROM infrastructure_former_engines f WHERE f.org_id = $1 AND f.infrastructure_device_id = $2 AND f.engine_id = s.engine_id AND f.gone_at >= $5)))`,
		s.org, p.ID, p.engine.GetId(), int64(p.configVersion), since, macTexts(own)); err != nil { //nolint:gosec // versions count up from 1
		return fmt.Errorf("ingest: noting whom a login is for: %w", err)
	}
	return nil
}

// noteOwnMACs writes down which of the MAC addresses that a device lists an eye has seen at its address. If it answers with another engine
// one day, its login only goes there if one of them has the address. It has to have signed the list with the engine that the login is for, and it has to be clear who it is.
func (s *switches) noteOwnMACs(ctx context.Context, p *polled) error {
	if len(p.engine.GetId()) == 0 || p.late {
		return nil
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_snmp s SET own_macs = n.macs FROM (SELECT coalesce(array_agg(l.mac ORDER BY l.mac), '{}') AS macs FROM (
				SELECT m.mac FROM unnest($3::macaddr[]) m (mac) JOIN infrastructure_snmp o ON o.org_id = $1 AND o.infrastructure_device_id = $2
					LEFT JOIN interface_sightings t ON t.org_id = $1 AND t.mac = m.mac AND t.address_space_id = $4 AND t.ip = $5
					-- One that isn't an interface's, such as a bridge's, is only known from here.
					LEFT JOIN LATERAL (SELECT b.last_observed FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $4 AND b.ip = $5 AND b.closed_at IS NULL AND b.device_id IS NOT NULL AND b.mac = m.mac
						AND NOT (jsonb_array_length(b.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) x WHERE x ->> 'method' <> 'snmp_addresses')) LIMIT 1) b ON true
				WHERE t.mac IS NOT NULL OR b.last_observed IS NOT NULL OR m.mac = ANY (o.own_macs) ORDER BY greatest(t.last_at, b.last_observed) DESC NULLS LAST, m.mac LIMIT $7) l) n
		WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND s.version = 'v3' AND s.engine_id = $8 AND s.own_macs IS DISTINCT FROM n.macs AND (s.engine_after = 0 OR s.engine_after < $6)
			AND (SELECT h.unclear_since IS NULL FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 ORDER BY h.first_at DESC LIMIT 1)`,
		s.org, p.ID, macTexts(p.ports.WithBase()), p.Space, p.Address, int64(p.configVersion), ownKept, p.engine.GetId()); err != nil { //nolint:gosec // versions count up from 1
		return fmt.Errorf("ingest: noting which MAC addresses a device has at its address: %w", err)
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
