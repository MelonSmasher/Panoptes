package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// anHour is hardware.Wait in SQL.
var anHour = fmt.Sprintf("interval '%d seconds'", int(hardware.Wait.Seconds()))

// WaitsForHardware is an SQL condition for the newest row h of infrastructure_hardware, of gear that somebody has set by hand: something else may be at its
// address, and that isn't decided yet. Once it is, part_since is still there if it's unclear. See the table at stillSet in internal/ingest/by_hand.go.
func WaitsForHardware(h string) string {
	return "(" + h + ".part_since IS NOT NULL AND (" + h + ".unclear_since IS NULL OR " + h + ".unclear_since < " + h + ".part_since + " + anHour + "))"
}

// EndWaits is line 6 of that table. Something else may have been at the address of gear, and since then, nobody there has said anything of its hardware. After an
// outage, say, the old one can be back. So whoever answers next is looked at anew, and that it has started since isn't held against it.
func EndWaits(ctx context.Context, q db.Querier, now time.Time) error {
	cutoff, err := Trusted(ctx, q, now)
	if err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `WITH silent AS MATERIALIZED (SELECT h.org_id, h.infrastructure_device_id, h.first_at
			FROM infrastructure_hardware h JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) LEFT JOIN infrastructure_snmp n USING (org_id, infrastructure_device_id)
			WHERE `+WaitsForHardware("h")+` AND NOT d.by_network AND d.displaced_at IS NULL AND h.identity_at < $1::timestamptz - greatest(`+anHour+`, 3 * n.topology_every) FOR UPDATE OF h SKIP LOCKED)
		UPDATE infrastructure_hardware h SET part_since = NULL, part_serials = '{}', part_ports = '{}', engine_started_at = NULL FROM silent s
		WHERE h.org_id = s.org_id AND h.infrastructure_device_id = s.infrastructure_device_id AND h.first_at = s.first_at`, cutoff); err != nil {
		return fmt.Errorf("ending the wait for gear that's silent: %w", err)
	}
	return nil
}

// ItWasReplaced is line 8 of that table. Somebody has said that other hardware is where they have set a device by hand, so nobody waits for an hour to see whether it
// is: the first that whoever answers next says of its hardware decides. If something else answers after that, it's waited for again.
func ItWasReplaced(ctx context.Context, q db.Querier, org, id string, now time.Time) (bool, error) {
	result, err := q.Exec(ctx, `UPDATE infrastructure_hardware h SET part_since = $3::timestamptz - `+anHour+`, identity_at = $3, unclear_since = NULL, part_serials = '{}', part_ports = '{}'
		FROM infrastructure_devices d CROSS JOIN LATERAL (SELECT max(x.first_at) AS first_at FROM infrastructure_hardware x WHERE x.org_id = $1 AND x.infrastructure_device_id = $2) newest
		WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND NOT d.by_network AND d.displaced_at IS NULL AND h.org_id = $1 AND h.infrastructure_device_id = $2 AND h.first_at = newest.first_at
		AND (h.part_since IS DISTINCT FROM $3::timestamptz - `+anHour+` OR h.identity_at IS DISTINCT FROM $3 OR h.unclear_since IS NOT NULL OR h.part_serials <> '{}' OR h.part_ports <> '{}')`,
		org, id, now)
	if err != nil {
		return false, fmt.Errorf("noting that a device was replaced: %w", err)
	}
	return result.RowsAffected() > 0, nil
}
