package ingest

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// noteUnanswered notes the day on which a device that's read over SNMPv2c was asked and didn't answer. A community string stops
// after enough of those since its last answer, see AddressOver in mayuse. An eye that's off, may not send or has no way there
// hasn't asked. Readings can come in any order, and a clock that jumps makes one such day.
func (r *run) noteUnanswered(ctx context.Context, tx pgx.Tx, device string) error {
	if r.header.GetComplete() || rowCount(r.rows) > 0 || !slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
		// What can't be understood, or turns the question down, is no answer from whoever this is for.
		return slices.Contains([]envelopev1.SnapshotErrorCode{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER}, e.GetCode())
	}) {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO infrastructure_unanswered_days AS u (org_id, infrastructure_device_id, day, at)
		SELECT s.org_id, s.infrastructure_device_id, ($3::timestamptz AT TIME ZONE 'UTC')::date, $3 FROM infrastructure_snmp s WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND s.version <> 'v3'
		ON CONFLICT (org_id, infrastructure_device_id, day) DO UPDATE SET at = EXCLUDED.at WHERE u.at < EXCLUDED.at`, r.org, device, r.started); err != nil {
		return fmt.Errorf("ingest: noting a day without an answer: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_unanswered_days u USING infrastructure_state t WHERE u.org_id = $1 AND u.infrastructure_device_id = $2
		AND t.org_id = $1 AND t.infrastructure_device_id = $2 AND u.at <= t.answered_at`, r.org, device); err != nil {
		return fmt.Errorf("ingest: starting the days without an answer again: %w", err)
	}
	return nil
}
