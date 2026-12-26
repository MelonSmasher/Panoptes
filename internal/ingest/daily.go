package ingest

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// noteDaily keeps evidence only for the temporary check. Never put an
// unverified reading in a switch's history, coverage or silent days.
func noteDaily(ctx context.Context, tx pgx.Tx, r *run, t tryRow) error {
	if r.eye != t.Eye {
		return nil
	}
	if !r.header.GetComplete() {
		return noteSaid(ctx, tx, r, t)
	}
	facts, table := madeOfWhat(r)
	if table == "" {
		return nil
	}
	engine := engineOf(r.header)
	wrong := !slices.Equal(engine.GetId(), t.Engine)
	started := r.started.Add(-time.Duration(engine.GetSeconds()) * time.Second)
	slices.Sort(facts.Serials)
	serials := slices.Compact(facts.Serials)
	serials = serials[:min(serialsKept, len(serials))]
	_, err := tx.Exec(ctx, `UPDATE gear_daily SET
      said=CASE WHEN $4 AND $12 THEN 'other' ELSE said END,
      conflict=conflict OR $4 OR (boots IS NOT NULL AND (boots<>$5 OR abs(extract(epoch FROM started_at-$6::timestamptz))>$7)),
      boots=CASE WHEN $8 THEN $5 END, started_at=CASE WHEN $8 THEN $6 END,
      serial_numbers=CASE WHEN $9='system_at' AND cardinality($10::text[])>0 THEN $10 ELSE serial_numbers END,
      port_macs=CASE WHEN $9='interfaces_at' THEN $11::text[]::macaddr[] ELSE port_macs END,
      system_at=CASE WHEN $9='system_at' THEN $3 ELSE system_at END,
      interfaces_at=CASE WHEN $9='interfaces_at' THEN $3 ELSE interfaces_at END
      WHERE org_id=$1 AND try_id=$2 AND NOT closed AND $3::timestamptz BETWEEN asked_at AND asked_at+interval '30 minutes'
        AND $3>=coalesce(CASE WHEN $9='interfaces_at' THEN interfaces_at ELSE system_at END,asked_at)`,
		r.org, t.ID, r.started, wrong, int64(engine.GetBoots()), started, oneLook.Seconds(), engine != nil, table, serials, macTexts(facts.Ports), len(t.Engine) > 0)
	if err != nil {
		return fmt.Errorf("ingest: keeping a daily check of retired gear: %w", err)
	}
	return nil
}

// noteSaid keeps that something else answers at the address of retired gear. Nobody has signed that, and nothing but a look follows from it. Only
// SNMPv3 says so: over SNMPv2c, whoever has another MAC address isn't asked, and whoever knows no such community string is silent.
func noteSaid(ctx context.Context, tx pgx.Tx, r *run, t tryRow) error {
	said := ""
	for _, e := range r.header.GetErrors() {
		switch e.GetCode() {
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
			said = "other"
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
			said = "refused"
		}
	}
	if said == "" || len(t.Engine) == 0 || t.LastVersion != 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE gear_daily SET said=$3 WHERE org_id=$1 AND try_id=$2 AND NOT closed AND system_at IS NULL AND interfaces_at IS NULL AND $4::timestamptz BETWEEN asked_at AND asked_at+interval '30 minutes'`,
		r.org, t.ID, said, r.started); err != nil {
		return fmt.Errorf("ingest: keeping what a daily check has heard: %w", err)
	}
	return nil
}
