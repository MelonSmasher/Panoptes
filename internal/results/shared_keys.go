package results

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// shareEvery is how often to look for SSH host keys that several devices have. Who has one can change with every scan, and with
// every address that goes from one device to another, so it's looked at as a whole instead of following all of that.
const shareEvery = 5 * time.Minute

// sharedKeys is an SQL query for the devices of an organization, $1, that have the same host key as others that are there: device_id,
// fingerprint, and how many others.
//
// Some devices in the inventory are the same thing, and then it's no wonder:
//   - Gear answers at each of its addresses, and in a network where no eye is, each of those is a device. They have the same SNMP
//     engine, and its ID is made of a MAC address. Cloned machines can have the same engine as well, but theirs is a random number.
//   - Two switches that share LAGs are one to everybody else, and some makers have them share the key.
//   - A stack that has split is two devices until somebody has put it back together.
const sharedKeys = `
	WITH often AS MATERIALIZED (SELECT %[1]s AS fingerprint FROM active_services s WHERE s.org_id = $1 AND s.protocol = 'ssh' AND %[1]s IS NOT NULL GROUP BY 1 HAVING count(*) > 1),
	has AS MATERIALIZED (
		SELECT o.fingerprint, b.device_id, min((SELECT substring(e.data FROM 'engine ID: ([89a-f][0-9a-f]{7}03[0-9a-f]{12})\M') FROM active_services e WHERE e.org_id = $1
			AND e.address_space_id = b.address_space_id AND e.ip = b.ip AND e.generation = b.generation AND e.transport = 'udp' AND e.port = 161)) AS engine
		FROM often o JOIN active_services s ON s.org_id = $1 AND s.protocol = 'ssh' AND %[1]s = o.fingerprint
		JOIN bindings b ON b.org_id = $1 AND b.address_space_id = s.address_space_id AND b.ip = s.ip AND b.generation = s.generation AND b.closed_at IS NULL AND NOT b.contested
		JOIN devices d ON d.org_id = $1 AND d.device_id = b.device_id AND d.status = 'active'
		GROUP BY 1, 2),
	pairs AS MATERIALIZED (
		SELECT a.device_id AS one, z.device_id AS other FROM infrastructure_devices a JOIN infrastructure_state t ON t.org_id = $1 AND t.infrastructure_device_id = a.infrastructure_device_id
			CROSS JOIN LATERAL jsonb_array_elements(t.mlag_peers) p
			JOIN infrastructure_devices z ON z.org_id = $1 AND z.address_space_id = a.address_space_id AND (host(z.address) = p ->> 'ip' OR EXISTS (SELECT 1 FROM infrastructure_addresses x
				WHERE x.org_id = $1 AND x.infrastructure_device_id = z.infrastructure_device_id AND x.address_space_id = a.address_space_id AND host(x.ip) = p ->> 'ip'))
			WHERE a.org_id = $1
		UNION SELECT a.device_id, z.device_id FROM infrastructure_devices a JOIN infrastructure_devices z ON z.org_id = $1 AND z.infrastructure_device_id = a.split_into WHERE a.org_id = $1),
	together AS MATERIALIZED (SELECT one, other FROM pairs WHERE one <> other UNION SELECT other, one FROM pairs WHERE one <> other),
	counted AS (
		SELECT h.fingerprint, h.device_id, count(*) OVER (PARTITION BY h.fingerprint) - CASE WHEN h.engine IS NULL THEN 1 ELSE count(*) OVER (PARTITION BY h.fingerprint, h.engine) END
			- (SELECT count(*) FROM together t JOIN has o ON o.fingerprint = h.fingerprint AND o.device_id = t.other WHERE t.one = h.device_id AND (h.engine IS NULL OR o.engine IS DISTINCT FROM h.engine)) AS others
		FROM has h)
	SELECT device_id, fingerprint, others::integer FROM counted WHERE others > 0`

// noteSharedKeys writes down which devices share a host key, and has those indexed again for which that's news.
func (r *Results) noteSharedKeys(ctx context.Context) error {
	rows, _ := r.pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[identity.OrgID])
	if err != nil {
		return fmt.Errorf("results: looking for shared host keys: %w", err)
	}
	for _, org := range orgs {
		if err := r.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
			// Nearly always, there's nothing to write. How many others there are isn't in the index.
			rows, _ := tx.Query(ctx, `WITH now AS MATERIALIZED (`+fmt.Sprintf(sharedKeys, inventory.HostKey("s"))+`),
				gone AS (DELETE FROM shared_host_keys k WHERE k.org_id = $1 AND NOT EXISTS (SELECT 1 FROM now WHERE now.device_id = k.device_id AND now.fingerprint = k.fingerprint) RETURNING k.device_id),
				counted AS (UPDATE shared_host_keys k SET others = now.others FROM now WHERE k.org_id = $1 AND k.device_id = now.device_id AND k.fingerprint = now.fingerprint AND k.others <> now.others),
				new AS (INSERT INTO shared_host_keys (org_id, device_id, fingerprint, others) SELECT $1, now.device_id, now.fingerprint, now.others FROM now
					WHERE NOT EXISTS (SELECT 1 FROM shared_host_keys k WHERE k.org_id = $1 AND k.device_id = now.device_id AND k.fingerprint = now.fingerprint)
					ORDER BY 2, 3 ON CONFLICT DO NOTHING RETURNING device_id)
				SELECT device_id FROM gone UNION SELECT device_id FROM new ORDER BY 1`, org)
			devices, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
			if err != nil {
				return err
			}
			for _, d := range devices {
				tx.Touch(d)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("results: noting shared host keys: %w", err)
		}
	}
	return nil
}
