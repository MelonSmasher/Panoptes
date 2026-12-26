package ingest

import (
	"context"
	"fmt"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

func systemOf(rows *envelopev1.SnmpSystemRows) systemRow {
	return systemRow{
		Name: topology.Line(rows.GetSysName()), Description: topology.Text(rows.GetSysDescr()), ObjectID: clean(rows.GetSysObjectId()),
		Location: topology.Line(rows.GetSysLocation()), Contact: topology.Line(rows.GetSysContact()),
	}
}

// takeSystem notes what a device says it is.
func (s *switches) takeSystem(ctx context.Context, p *polled, rows *envelopev1.SnmpSystemRows, at time.Time) error {
	was := p.system.Description
	p.system = systemOf(rows)
	p.readAt["system_at"] = at
	if p.system.Description != was {
		p.liar = false // it may know better with another version
	}
	if err := s.takeWiFi(ctx, p, rows, at); err != nil {
		return err
	}
	return s.takeUnits(ctx, p, rows.GetUnits(), at)
}

// callsItselfElse reports whether a device that has said what it is before says something else now.
func (p *polled) callsItselfElse(rows *envelopev1.SnmpSystemRows) bool {
	is := systemOf(rows)
	return !p.readAt["system_at"].IsZero() && (len(rows.GetUnits()) > 0 || rows.MoreWifiNames != nil || is.Name != p.system.Name || is.Description != p.system.Description || is.ObjectID != p.system.ObjectID)
}

// putOffSystem has what a device says it is wait for its interfaces. It can have been renamed, or be another one: whatever is read
// over SNMPv2c at its address can come from there, and only the ports say whose that is.
func (s *switches) putOffSystem(ctx context.Context, p *polled, at time.Time) error {
	if _, err := s.Exec(ctx, `UPDATE infrastructure_snapshots SET pending = true WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_system' AND started_at = $3`, s.org, p.ID, at); err != nil {
		return fmt.Errorf("ingest: putting off what a device says it is: %w", err)
	}
	return nil
}

// takeSystemPutOff works that in once interfaces that were read after it have shown that it's still the same device. Its serial
// numbers belong to those, so it comes first.
func (s *switches) takeSystemPutOff(ctx context.Context, p *polled, at time.Time) error {
	if !p.ByNetwork || !p.V2C || p.unsure {
		return nil
	}
	kept, chunks, err := s.kept(ctx, p, "snmp_system", true)
	if err != nil {
		return err
	}
	for i, c := range chunks {
		if at.Before(kept[i].Started) {
			continue
		}
		if err := s.takeSystem(ctx, p, c.GetSnmpSystem(), kept[i].Started); err != nil {
			return err
		}
		if _, err := s.Exec(ctx, `UPDATE infrastructure_snapshots SET pending = false WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_system' AND started_at = $3`, s.org, p.ID, kept[i].Started); err != nil {
			return fmt.Errorf("ingest: noting that what a device says it is counts: %w", err)
		}
	}
	return nil
}
