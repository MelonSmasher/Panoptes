package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// An address is asked at once, after 5 minutes at the earliest, and after an hour, by internal/enroll/server/looks.go. These
// are the waits after the first time and after the second. Whoever is only back is asked once.
const (
	askSecond = 5 * time.Minute
	askThird  = time.Hour - askSecond
	// askMissed is how long to wait if the eye couldn't ask, because its host has no way there, say. Each time in a row
	// it's twice as long, up to more than a day.
	askMissed = time.Hour
	// silentWithin is how late a report may come for silence to count. After that, nobody can say any more whether there
	// was a contest for the address.
	silentWithin = time.Hour
)

// lockLooks takes all looks that a batch reports, before anything is made of it, in the order in which whoever makes the looks
// takes them. The reports can come in any other.
func lockLooks(ctx context.Context, tx pgx.Tx, org string, list []*delivery) error {
	var ids []string
	for _, d := range list {
		if l := d.snapshot.GetHeader().GetTarget().GetAddresses(); l != nil {
			ids = append(ids, l.GetLookId())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT count(*) FROM (SELECT 1 FROM engine_looks WHERE org_id = $1 AND look_id = ANY ($2) ORDER BY management_network_id, eye_id, ip FOR UPDATE) l`, org, ids); err != nil {
		return fmt.Errorf("ingest: locking the looks: %w", err)
	}
	return nil
}

// noteLook notes what came of a look at single addresses. Each of them counts once for each look, and only if the eye was
// to ask it. Silence says something about that address alone, and only if it was asked and had the time to
// answer. That's kept by day for the addresses of gear, and whether it counts is settled here for good. So it comes after
// everything else in the batch, which can have a contest in it, and lockLooks before that.
func noteLook(ctx context.Context, tx pgx.Tx, r *run) error {
	look := r.header.GetTarget().GetAddresses()
	addresses := func(list [][]byte) []netip.Addr {
		out := []netip.Addr{}
		for _, b := range list {
			if ip, ok := netip.AddrFromSlice(b); ok && ip.Is4() {
				out = append(out, ip)
			}
		}
		return out
	}
	settled, answered := addresses(look.GetAskedIps()), []netip.Addr{}
	asked := append(addresses(look.GetUnsettledIps()), settled...)
	for _, a := range r.rows.GetEngineDiscovery().GetRows() {
		if ip, ok := netip.AddrFromSlice(a.GetIp()); ok && ip.Is4() {
			answered = append(answered, ip)
		}
	}
	if _, err := tx.Exec(ctx, `WITH took AS (UPDATE engine_looks SET look_id = NULL, put_at = NULL, times = times + 1, missed = 0, next_at = CASE
				WHEN ip = ANY ($6::inet[]) OR kind = 'back' THEN NULL WHEN times = 0 THEN $7::timestamptz + $8::interval WHEN times = 1 THEN $7::timestamptz + $9::interval END
			WHERE org_id = $1 AND management_network_id = $2 AND eye_id = $3 AND look_id = $4 AND ip = ANY ($5::inet[]) RETURNING ip),
			counted AS (INSERT INTO engine_asked (org_id, management_network_id, eye_id, ip, look_id, asked_at) SELECT $1, $2, $3, ip, $4, $7 FROM took ON CONFLICT DO NOTHING)
		INSERT INTO address_looks AS a (org_id, address_space_id, ip, eye_id, day, looked_at, answered)
			SELECT $1, $10, ip, $3, ($11::timestamptz AT TIME ZONE 'UTC')::date, $11, ip = ANY ($6::inet[]) FROM took
			WHERE ip = ANY ($12::inet[]) AND (ip = ANY ($6::inet[]) OR $11::timestamptz > $7::timestamptz - $13::interval
					-- An eye that never got an answer there may never get there.
					AND EXISTS (SELECT 1 FROM engine_answers e WHERE e.org_id = $1 AND e.address_space_id = $10 AND e.ip = took.ip AND e.eye_id = $3)
					AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $10 AND b.ip = took.ip AND b.closed_at IS NULL AND b.contested)
					AND NOT EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = $10 AND n.ip = took.ip AND n.contest_until >= $11))
				AND EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.address_space_id = $10 AND d.address = took.ip AND `+inventory.InService("d")+`)
		ON CONFLICT (org_id, address_space_id, ip, eye_id, day) DO UPDATE SET looked_at = greatest(a.looked_at, EXCLUDED.looked_at), answered = a.answered OR EXCLUDED.answered`,
		r.org, r.rng.ID, r.eye, look.GetLookId(), asked, answered, r.received, askSecond, askThird, r.rng.Space, r.started, settled, silentWithin); err != nil {
		return fmt.Errorf("ingest: noting who was asked: %w", err)
	}
	if !r.header.GetComplete() {
		return nil // the eye asks the others later
	}
	if _, err := tx.Exec(ctx, `UPDATE engine_looks SET look_id = NULL, put_at = NULL, missed = missed + 1, next_at = $5::timestamptz + $6::interval * (1 << least(missed, 5))
		WHERE org_id = $1 AND management_network_id = $2 AND eye_id = $3 AND look_id = $4`, r.org, r.rng.ID, r.eye, look.GetLookId(), r.received, askMissed); err != nil {
		return fmt.Errorf("ingest: noting who wasn't asked: %w", err)
	}
	return nil
}
