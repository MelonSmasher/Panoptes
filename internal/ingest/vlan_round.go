package ingest

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// vlanRound names the reading that a VLAN's table belongs to: when it began, by the eye's own clock, however wrong that is. It's only
// for telling readings apart. Zero: the table stands on its own, as on older eyes.
func vlanRound(c *envelopev1.SnapshotChunk) time.Time {
	began := c.GetHeader().GetTarget().GetDevice().GetContext().GetVlanRound()
	if began == nil {
		return time.Time{}
	}
	return began.AsTime().UTC().Truncate(time.Microsecond)
}

// A switch can send a snapshot for every VLAN. They each have a transaction, but recounting every
// port and deciding where hosts are has to wait for the whole switch. Store the waiting tables with
// the snapshots we already keep, under the same limits and the same lock on the organization's switches.
//
// beginVLAN runs before keep can replace a table. A later round closes an incomplete one, without
// treating the tables that never came as empty. An older table goes straight to the forwarding
// history, where its own time decides what it changes. It mustn't release a newer round.
func (s *switches) beginVLAN(ctx context.Context, p *polled, r *run) (time.Time, error) {
	var waiting, arrived *time.Time
	if err := s.QueryRow(ctx, `SELECT max(vlan_round), min(received_at) FROM infrastructure_snapshots
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_fdb' AND vlan_round IS NOT NULL`, s.org, p.ID).Scan(&waiting, &arrived); err != nil {
		return time.Time{}, fmt.Errorf("ingest: reading which VLANs are waiting: %w", err)
	}
	round := vlanRound(r.rows)
	if waiting != nil && round.Equal(*waiting) {
		return round, nil
	}
	// Which one came first goes by the corrected time. The clock can have been set in between.
	at := r.started
	if !round.IsZero() {
		at, _ = hold(round, r.received)
	}
	if waiting != nil {
		if was, _ := hold(*waiting, *arrived); at.Before(was) {
			return time.Time{}, nil
		}
		if err := s.finishVLANs(ctx, p); err != nil {
			return time.Time{}, err
		}
	}
	if round.IsZero() || !at.After(p.readAt["forwarding_at"]) {
		return time.Time{}, nil
	}
	return round, nil
}

// waitForVLANs counts distinct contexts, not messages. A table can come twice or out of order.
func (s *switches) waitForVLANs(ctx context.Context, p *polled, r *run, round time.Time) error {
	if _, err := s.Exec(ctx, `UPDATE infrastructure_snapshots SET vlan_round = $4
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_fdb' AND context = $3`,
		s.org, p.ID, contextOf(r), round); err != nil {
		return fmt.Errorf("ingest: waiting for the other VLANs: %w", err)
	}
	var n int
	if err := s.QueryRow(ctx, `SELECT count(*) FROM infrastructure_snapshots
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_fdb' AND vlan_round = $3`,
		s.org, p.ID, round).Scan(&n); err != nil {
		return fmt.Errorf("ingest: counting the VLANs that have arrived: %w", err)
	}
	if n < int(r.header.GetTarget().GetDevice().GetContext().GetVlanCount()) {
		s.waiting = true
		return nil
	}
	return s.finishVLANs(ctx, p)
}

func (s *switches) finishVLANs(ctx context.Context, p *polled) error {
	kept, chunks, err := s.readKept(ctx, p, "snmp_fdb", false, true)
	if err != nil {
		return err
	}
	for i, c := range chunks {
		k := kept[i]
		p.answered = latestOf(p.answered, k.Started)
		if err := s.takeForwarding(ctx, p, k.Context, c.GetSnmpFdb(), k.Started, k.Received, vlanRound(c)); err != nil {
			return err
		}
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_snapshots SET vlan_round = NULL
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_fdb' AND vlan_round IS NOT NULL`, s.org, p.ID); err != nil {
		return fmt.Errorf("ingest: finishing a reading of the VLANs: %w", err)
	}
	return nil
}

type dueVLANs struct {
	device  string
	through time.Time
}

// The timer reviews switches every quietEvery or sooner. Leave one review interval
// so even a switch that never answers again has its tables applied within 20 minutes.
func (i *Ingest) finishDueVLANs(ctx context.Context, org string, now time.Time) error {
	// Release is work, not expiry. The trusted day may still be yesterday.
	// Admission and deletion checks use the same trusted time as in apply.
	through := now.Add(-20*time.Minute + quietEvery)
	rows, _ := i.pool.Query(ctx, `SELECT DISTINCT infrastructure_device_id FROM infrastructure_snapshots t
		WHERE org_id = $1 AND vlan_round IS NOT NULL AND received_at <= $2 AND `+inService("t")+` ORDER BY 1`, org, through)
	devices, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: finding unfinished VLAN readings: %w", err)
	}
	var errs []error
	for _, id := range devices {
		if err := i.applyBatch(ctx, org, nil, &dueVLANs{id, through}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// A newer round can have started while we waited for the lock. Check again under
// the same lock as an arriving table, and use the original receipt time.
func (s *switches) releaseVLANs(ctx context.Context, due *dueVLANs) (time.Time, error) {
	var received *time.Time
	if err := s.QueryRow(ctx, `SELECT max(received_at) FROM infrastructure_snapshots t
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND vlan_round IS NOT NULL AND `+inService("t")+`
		HAVING min(received_at) <= $3`, s.org, due.device, due.through).Scan(&received); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, nil
		}
		return time.Time{}, fmt.Errorf("ingest: checking an unfinished VLAN reading: %w", err)
	}
	p, err := s.device(ctx, due.device)
	if err != nil {
		return time.Time{}, err
	}
	return received.UTC(), s.finishVLANs(ctx, p)
}
