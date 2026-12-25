package results

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// shutOutAfter is how long everything has to have been refused to a worker before people hear that it's shut out. The usual
	// looks are 22 to 26 hours apart, so shutOutLooks is between the first and the last one of them.
	shutOutAfter = 24 * time.Hour
	shutOutLooks = 20 * time.Hour
	// findsAtOnce is how many parts of rounds one transaction looks through.
	findsAtOnce = 50
)

// RoundNews keeps an eye on what comes of trying every port. It writes down what was found, and has people told when something
// went wrong. Call it every minute or so. Several can do that at the same time.
type RoundNews struct {
	pool  *pgxpool.Pool
	store *inventory.Store
}

// NewRoundNews returns one that works on this database.
func NewRoundNews(pool *pgxpool.Pool) *RoundNews {
	return &RoundNews{pool: pool, store: inventory.New(pool, inventory.Config{})}
}

// Look does it once. Where it's switched off, there's nothing to do. If this version doesn't have it, it doesn't even ask.
func (n *RoundNews) Look(ctx context.Context, now time.Time) error {
	if !blocksInThisVersion(ctx) {
		return nil
	}
	rows, _ := n.pool.Query(ctx, `SELECT org_id FROM organizations WHERE whole_blocks ORDER BY org_id`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[identity.OrgID])
	if err != nil {
		return fmt.Errorf("results: looking for rounds: %w", err)
	}
	for _, org := range orgs {
		for more := true; more; {
			if err := n.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) (err error) {
				more, err = noteFinds(ctx, tx, org)
				return err
			}); err != nil {
				return fmt.Errorf("results: noting what a round found: %w", err)
			}
		}
		if err := n.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
			return tellTrouble(ctx, tx, org, now)
		}); err != nil {
			return fmt.Errorf("results: telling of what went wrong in rounds: %w", err)
		}
	}
	return nil
}

// tellTrouble has people told of whatever went wrong in rounds. One notifier does that at a time for an organization, or else two of them would
// each tell of the same.
func tellTrouble(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('round_news ' || $1, 0))`, string(org)); err != nil {
		return err
	}
	for _, tell := range []func(context.Context, *inventory.Tx, identity.OrgID, time.Time) error{tellShutOut, tellRangeStops, tellHarm, tellRoundsOff} {
		if err := tell(ctx, tx, org, now); err != nil {
			return err
		}
	}
	return nil
}

// noteFinds goes through the parts of rounds that have ended, and writes down which open ports they came across. Nothing else
// looks at the device meanwhile, so whatever turned up among the ports of that part, and wasn't tried in the usual scan
// before it, is from there. It reports whether there may be more.
func noteFinds(ctx context.Context, tx *inventory.Tx, org identity.OrgID) (more bool, err error) {
	rows, _ := tx.Query(ctx, `
		SELECT r.job_id, r.run_id, r.ended_at, j.device_id, j.address_space_id, j.issued_at, j.job
		FROM enrichment_runs r JOIN enrichment_jobs j USING (org_id, job_id)
		WHERE r.org_id = $1 AND r.is_block AND r.ended_at IS NOT NULL AND NOT r.finds_noted AND cardinality(r.parts) >= r.expected
		ORDER BY r.ended_at, r.job_id, r.run_id LIMIT $2 FOR UPDATE OF r SKIP LOCKED`, org, findsAtOnce)
	type part struct {
		Job, Run      string
		Ended         time.Time
		Device, Space string
		Issued        time.Time
		Raw           []byte
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[part])
	if err != nil {
		return false, err
	}
	var devices []string
	for _, p := range list {
		devices = append(devices, p.Device)
	}
	gone, err := deletion.Held(ctx, tx, string(org), devices)
	if err != nil {
		return false, err
	}
	for _, p := range list {
		if _, err := tx.Exec(ctx, `UPDATE enrichment_runs SET finds_noted = true WHERE org_id = $1 AND job_id = $2 AND run_id = $3`, org, p.Job, p.Run); err != nil {
			return false, err
		}
		if gone[p.Device] {
			continue
		}
		job := &enrichv1.Job{}
		if err := proto.Unmarshal(p.Raw, job); err != nil {
			return false, fmt.Errorf("job %s: %w", p.Job, err)
		}
		usual, err := contract.PortsIn(job.GetProfile().GetTcpPorts())
		if err != nil {
			return false, fmt.Errorf("job %s: %w", p.Job, err)
		}
		tried := []int32{}
		for _, port := range usual.List() {
			tried = append(tried, int32(port))
		}
		// It can have closed again by now. A service only has a line in the history for each time that it changed, so the first counts.
		if _, err := tx.Exec(ctx, `
			INSERT INTO round_finds (org_id, job_id, address_space_id, ip, port, device_id, found_at, ended_at)
			SELECT $1, $2, $3, s.ip, s.port, $4, min(s.at), $5 FROM (
				SELECT ip, port, first_seen AS at FROM active_services WHERE org_id = $1 AND address_space_id = $3 AND `+isDevice("device_id", "$4")+` AND transport = 'tcp'
				UNION ALL SELECT ip, port, since FROM active_service_history WHERE org_id = $1 AND address_space_id = $3 AND `+isDevice("device_id", "$4")+` AND transport = 'tcp' AND end_reason NOT IN ('changed', 'stand_in')
			) s WHERE s.at BETWEEN $6 AND $5 AND s.port BETWEEN $7 AND $8 AND NOT s.port = ANY ($9)
			GROUP BY s.ip, s.port ON CONFLICT DO NOTHING`,
			org, p.Job, p.Space, p.Device, p.Ended, p.Issued, job.GetBlock().GetStartPort(), job.GetBlock().GetEndPort(), tried); err != nil {
			return false, err
		}
	}
	return len(list) == findsAtOnce, nil
}

// tellShutOut has people told once if everything has been refused to a worker for a day on devices that had open ports.
func tellShutOut(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	rows, _ := tx.Query(ctx, `
		WITH refused AS (
			SELECT c.worker_id, count(DISTINCT c.device_id) AS devices, min(c.first_at) AS since FROM doubted_closings c
			WHERE c.org_id = $1 AND c.held AND c.transport = 'tcp' AND c.first_at <= $2::timestamptz - $3::interval AND c.at >= c.first_at + $4::interval
				AND NOT EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND s.device_id = c.device_id AND s.worker_id = c.worker_id AND s.transport = 'tcp' AND s.last_seen > c.first_at)
			GROUP BY 1)
		UPDATE workers w SET shut_out_told = x.devices IS NOT NULL
		FROM (SELECT v.worker_id, r.devices, r.since FROM workers v LEFT JOIN refused r USING (worker_id) WHERE v.org_id = $1) x
		WHERE w.org_id = $1 AND w.worker_id = x.worker_id AND w.shut_out_told <> (x.devices IS NOT NULL)
			AND (w.shut_out_told OR EXISTS (SELECT 1 FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL))
		RETURNING w.worker_id, w.name, coalesce(x.devices, 0), x.since`, org, now, shutOutAfter, shutOutLooks)
	var id, name string
	var devices uint32
	var since *time.Time
	_, err := pgx.ForEachRow(rows, []any{&id, &name, &devices, &since}, func() error {
		if since != nil {
			tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_WorkerShutOut{WorkerShutOut: &eventsv1.WorkerShutOut{
				WorkerId: id, Name: name, Devices: devices, Since: timestamppb.New(*since),
			}}})
		}
		return nil
	})
	return err
}

// tellRangeStops has people told of the ranges that are stopped because several devices had trouble. If one more has trouble while that
// holds, it's the same stop.
func tellRangeStops(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	rows, _ := tx.Query(ctx, `
		SELECT s.stop_id, s.address_space_id, s.cidr, coalesce(s.worker_id, ''), coalesce(w.name, ''), s.created_at, s.until_at,
			(SELECT count(DISTINCT h.device_id) FROM block_harm_events h WHERE h.org_id = s.org_id AND h.address_space_id = s.address_space_id AND h.worker_id = s.worker_id
				AND h.occurred_at BETWEEN s.created_at - $3::interval AND s.created_at AND (s.cidr IS NULL OR h.range_cidr = s.cidr)),
			coalesce(r.eye_id, ''), coalesce(r.site_id, ''),
			EXISTS (SELECT 1 FROM block_stops o WHERE o.org_id = s.org_id AND o.address_space_id = s.address_space_id AND o.worker_id IS NOT DISTINCT FROM s.worker_id
				AND (o.cidr IS NULL OR o.cidr >>= s.cidr) AND o.device_id IS NULL AND o.reason <> $4 AND o.stop_id <> s.stop_id AND (o.told OR (o.created_at, o.stop_id) < (s.created_at, s.stop_id)) AND o.until_at > s.created_at)
		FROM block_stops s LEFT JOIN workers w ON w.org_id = s.org_id AND w.worker_id = s.worker_id
		LEFT JOIN LATERAL (SELECT r.eye_id, r.site_id FROM ranges r WHERE r.org_id = s.org_id AND r.address_space_id = s.address_space_id AND r.cidr = s.cidr ORDER BY r.range_id LIMIT 1) r ON true
		WHERE s.org_id = $1 AND NOT s.told AND s.device_id IS NULL AND s.reason <> $4 AND s.until_at > $2
		ORDER BY s.created_at, s.stop_id FOR UPDATE OF s SKIP LOCKED`, org, now, blockRangeStopWindow, rangeStopReason)
	type stop struct {
		ID, Space      string
		Network        *netip.Prefix
		Worker, Name   string
		Created, Until time.Time
		Devices        uint32
		Eye, Site      string
		Known          bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stop])
	if err != nil {
		return err
	}
	for _, s := range list {
		if _, err := tx.Exec(ctx, `UPDATE block_stops SET told = true WHERE org_id = $1 AND stop_id = $2`, org, s.ID); err != nil {
			return err
		}
		if s.Known {
			continue
		}
		about := &eventsv1.RangeRoundsStopped{
			AddressSpaceId: s.Space, WorkerId: s.Worker, WorkerName: s.Name, Devices: max(s.Devices, blockRangeStopCount), Until: timestamppb.New(s.Until), EyeId: s.Eye, SiteId: s.Site,
		}
		if s.Network != nil {
			about.Cidr = s.Network.String()
		}
		tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(s.Created), Detail: &eventsv1.Event_RangeRoundsStopped{RangeRoundsStopped: about}})
	}
	return nil
}

// tellHarm has people told at once that a device has stopped answering while its ports were being tried, though it goes on by itself: somebody
// should look whether it still works. If its network is stopped, or if people know that so many are left alone there, that says it already.
func tellHarm(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	rows, _ := tx.Query(ctx, `
		UPDATE device_block_state t SET told_harm_at = t.last_harm_at
		FROM (SELECT device_id, address_space_id FROM device_block_state WHERE org_id = $1 AND last_harm_at > coalesce(told_harm_at, '-infinity') ORDER BY device_id, address_space_id LIMIT 200 FOR UPDATE SKIP LOCKED) n
		WHERE t.org_id = $1 AND t.device_id = n.device_id AND t.address_space_id = n.address_space_id
		RETURNING coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = t.org_id AND a.old_device_id = t.device_id), t.device_id), t.address_space_id, t.last_harm_at, t.harm_count, t.paused_until, t.blocked_off, EXISTS (SELECT 1 FROM device_block_state s WHERE s.org_id = t.org_id AND s.device_id = t.device_id AND s.address_space_id = t.address_space_id AND `+onlySlept+`), t.device_id,
			EXISTS (SELECT 1 FROM block_harm_events h WHERE h.org_id = t.org_id AND h.address_space_id = t.address_space_id AND h.device_id = t.device_id AND h.occurred_at = t.last_harm_at
				AND (EXISTS (SELECT 1 FROM block_stops s WHERE s.org_id = h.org_id AND s.address_space_id = h.address_space_id AND s.device_id IS NULL AND s.reason <> $3 AND s.until_at > $2 AND (s.cidr IS NULL OR s.cidr >>= h.ip))
					OR EXISTS (SELECT 1 FROM device_block_state o WHERE o.org_id = h.org_id AND o.address_space_id = h.address_space_id AND o.told_network >>= h.ip AND o.off_seen_at > $4)))`,
		org, now, rangeStopReason, now.Add(-offKnown))
	type harm struct {
		Device, Space string
		At            time.Time
		Times         uint32
		Until         *time.Time
		Off, Slept    bool
		Row           string
		Known         bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[harm])
	if err != nil {
		return err
	}
	var devices []string
	for _, h := range list {
		devices = append(devices, h.Device)
	}
	gone, err := deletion.Held(ctx, tx, string(org), devices)
	if err != nil {
		return err
	}
	for _, h := range list {
		third := h.Off && h.Times >= 3 && !h.Slept
		if h.Off && !third || h.Known || h.Until == nil || gone[h.Device] {
			continue
		}
		if third {
			// That it's left alone now belongs to the same news. See tellRoundsOff.
			if _, err := tx.Exec(ctx, `UPDATE device_block_state SET told_off = true, off_seen_at = coalesce(off_seen_at, $4) WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND blocked_off`, org, h.Row, h.Space, now); err != nil {
				return err
			}
			h.Until = nil
		}
		var until *timestamppb.Timestamp
		if h.Until != nil {
			until = timestamppb.New(*h.Until)
		}
		tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(h.At), DeviceId: &h.Device, Detail: &eventsv1.Event_DeviceRoundsOff{DeviceRoundsOff: &eventsv1.DeviceRoundsOff{
			AddressSpaceId: h.Space, Reason: eventsv1.DeviceRoundsOff_REASON_ROUNDS, Times: max(h.Times, 1), Until: until,
		}}})
	}
	return nil
}

const (
	// offTogether is how many devices of a network have to be left alone for one alert about all of them, and offWaits how long a single one
	// waits for others. If a security system shuts a worker out, that's most of a network, one after the other.
	offTogether = 3
	offWaits    = 24 * time.Hour
	// offKnown is how long people know of a network after that. Whatever is left alone there meanwhile is a part of it.
	offKnown = 30 * 24 * time.Hour
)

// tellRoundsOff has people told of the devices that are left alone until somebody allows it again. Once somebody has, the next time is
// news again. Nobody hears of those that are only asleep, since they're tried again by themselves. That a round came across a machine's or a printer's port is no trouble: the settings list it.
func tellRoundsOff(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE device_block_state SET told_off = false, off_seen_at = NULL, told_network = NULL WHERE org_id = $1 AND off_seen_at IS NOT NULL AND NOT blocked_off`, org); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE device_block_state t SET off_seen_at = $2 WHERE org_id = $1 AND blocked_off AND off_seen_at IS NULL AND blocked_reason NOT IN ('machine', 'printer')
			AND NOT EXISTS (SELECT 1 FROM device_block_state s WHERE s.org_id = t.org_id AND s.device_id = t.device_id AND s.address_space_id = t.address_space_id AND `+onlySlept+`
				AND (s.off_at IS NULL OR s.off_at > $2::timestamptz - $3::interval))`, org, now, restFor+5*24*time.Hour); err != nil {
		return err
	}
	// heard: people know that the worker is shut out, and this device is one of those.
	rows, _ := tx.Query(ctx, `SELECT coalesce(a.new_device_id, t.device_id), t.device_id, t.address_space_id, t.blocked_reason, t.harm_count, t.off_seen_at,
			coalesce((SELECT b.ip FROM bindings b WHERE b.org_id = t.org_id AND b.address_space_id = t.address_space_id AND b.device_id = coalesce(a.new_device_id, t.device_id)
				ORDER BY b.closed_at IS NOT NULL, b.closed_at DESC, family(b.ip), b.ip LIMIT 1), '0.0.0.0'),
			EXISTS (SELECT 1 FROM doubted_closings c JOIN workers w USING (org_id, worker_id) WHERE c.org_id = t.org_id AND c.address_space_id = t.address_space_id AND c.held AND w.shut_out_told
				AND c.device_id IN (t.device_id, a.new_device_id))
		FROM device_block_state t LEFT JOIN device_aliases a ON a.org_id = t.org_id AND a.old_device_id = t.device_id
		WHERE t.org_id = $1 AND t.blocked_off AND NOT t.told_off AND t.off_seen_at IS NOT NULL ORDER BY t.off_seen_at, t.device_id, t.address_space_id LIMIT 200
		FOR UPDATE OF t -- so that nobody lets one in again while this is being told, and whoever just has counts`, org)
	type off struct {
		Device, Row, Space, Reason string
		Times                      uint32
		Since                      time.Time
		IP                         netip.Addr
		Heard                      bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[off])
	if err != nil {
		return err
	}
	var devices []string
	for _, o := range list {
		devices = append(devices, o.Device)
	}
	gone, err := deletion.Held(ctx, tx, string(org), devices)
	if err != nil {
		return err
	}
	told := func(o off, network *netip.Prefix) error {
		_, err := tx.Exec(ctx, `UPDATE device_block_state SET told_off = true, told_network = $4 WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, o.Row, o.Space, network)
		return err
	}
	type place struct {
		space   string
		network netip.Prefix
	}
	there := map[place][]off{}
	var places []place
	for _, o := range list {
		if gone[o.Device] || o.Heard {
			if err := told(o, nil); err != nil {
				return err
			}
			continue
		}
		network, err := networkOf(ctx, tx, string(org), o.Space, o.IP)
		if err != nil {
			return err
		}
		p := place{o.Space, network}
		if there[p] == nil {
			places = append(places, p)
		}
		there[p] = append(there[p], o)
	}
	for _, p := range places {
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_block_state WHERE org_id = $1 AND address_space_id = $2 AND told_network = $3 AND off_seen_at > $4)`, org, p.space, p.network, now.Add(-offKnown)).Scan(&known); err != nil {
			return err
		}
		each := map[string]bool{} // what became one has several lines
		for _, o := range there[p] {
			each[o.Device] = true
		}
		if together := len(each) >= offTogether; known || together {
			for _, o := range there[p] {
				if err := told(o, &p.network); err != nil {
					return err
				}
			}
			if !known {
				if err := tellOfNetwork(ctx, tx, org, p.space, p.network, len(each), now); err != nil {
					return err
				}
			}
			continue
		}
		done := map[string]bool{}
		for _, o := range there[p] {
			if now.Sub(o.Since) < offWaits {
				continue
			}
			if err := told(o, nil); err != nil {
				return err
			}
			if done[o.Device] {
				continue
			}
			done[o.Device] = true
			about := &eventsv1.DeviceRoundsOff{AddressSpaceId: o.Space, Reason: eventsv1.DeviceRoundsOff_REASON_ROUNDS, Times: max(o.Times, 1)}
			if o.Reason == string(BlockWhyStoppedAnswering) {
				about.Reason, about.Times = eventsv1.DeviceRoundsOff_REASON_SCANS, 0
			}
			tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), DeviceId: &o.Device, Detail: &eventsv1.Event_DeviceRoundsOff{DeviceRoundsOff: about}})
		}
	}
	return nil
}

// tellOfNetwork has people told once that so many devices of a network are left alone.
func tellOfNetwork(ctx context.Context, tx *inventory.Tx, org identity.OrgID, space string, network netip.Prefix, devices int, now time.Time) error {
	about := &eventsv1.RangeRoundsStopped{AddressSpaceId: space, Cidr: network.String(), Devices: uint32(devices), ForGood: true} //nolint:gosec // 200 at most
	// The worker that had the trouble last, and the eye whose range that is.
	if err := tx.QueryRow(ctx, `SELECT coalesce(w.worker_id, ''), coalesce(w.name, ''), coalesce(r.eye_id, ''), coalesce(r.site_id, '') FROM (SELECT 1) one
		LEFT JOIN LATERAL (SELECT w.worker_id, w.name FROM block_harm_events h JOIN workers w USING (org_id, worker_id) WHERE h.org_id = $1 AND h.address_space_id = $2 AND h.range_cidr = $3 ORDER BY h.occurred_at DESC LIMIT 1) w ON true
		LEFT JOIN LATERAL (SELECT r.eye_id, r.site_id FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = $2 AND r.cidr = $3 ORDER BY r.range_id LIMIT 1) r ON true`, org, space, network).
		Scan(&about.WorkerId, &about.WorkerName, &about.EyeId, &about.SiteId); err != nil {
		return err
	}
	tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_RangeRoundsStopped{RangeRoundsStopped: about}})
	return nil
}
