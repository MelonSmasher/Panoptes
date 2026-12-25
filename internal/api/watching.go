package api

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// notLooking is how long an eye has to be silent or unable to collect before a page says that nobody is
	// looking. Restarting one takes less.
	notLooking = 5 * time.Minute
	// maxOffline is how many eyes a page can name that are offline.
	maxOffline = 100
)

// lookout is an eye or a switch whose silence is no news about a device while it isn't looking.
type lookout struct {
	watcher *apiv1.NotWatched_Watcher
	looks   bool
	last    *time.Time // when it was looking for the last time. nil: never, as far as anybody remembers
}

// notWatched sums up those who should be looking at something. It's nil if there are none, or if anybody
// is looking. A switch or a router is only read now and then, so it takes longer with those: 15 minutes, or two
// and a half times the last pause, as ingest has it.
func notWatched(all []lookout) *apiv1.NotWatched {
	out := &apiv1.NotWatched{}
	var last *time.Time
	for _, l := range all {
		if l.looks {
			return nil
		}
		if last == nil || l.last != nil && l.last.After(*last) {
			last = l.last
		}
		out.Watchers = append(out.Watchers, l.watcher)
	}
	if len(all) == 0 {
		return nil
	}
	out.Since = timestamp(last)
	return out
}

func scanLookout(l *lookout) []any {
	l.watcher = &apiv1.NotWatched_Watcher{Who: &apiv1.Named{}}
	return []any{&l.watcher.Who.Id, &l.watcher.Who.Name, &l.watcher.Offline, &l.looks, &l.last}
}

// unwatchedRanges says of each range whether nobody is looking at it. A range that's behind a router is only
// looked at by a sweep. On one that the eye is a part of, listening is enough.
func (s *Server) unwatchedRanges(ctx context.Context, tx pgx.Tx, orgID string, all []occupied) error {
	type place struct{ space, cidr string }
	by := map[place][]lookout{}
	now := s.now()
	rows, err := tx.Query(ctx, `
		SELECT r.address_space_id, r.cidr::text, e.eye_id, e.name, NOT x.heard, x.heard AND coalesce(x.last > $3, false),
			coalesce(x.last, CASE WHEN NOT x.heard THEN x.received_at END)
		FROM ranges r JOIN eyes e USING (org_id, eye_id)
		CROSS JOIN LATERAL (SELECT coalesce(max(h.received_at) > $2, false) AS heard, max(h.received_at) AS received_at,
			(SELECT max(w.watched_until) FROM eye_watches w WHERE w.org_id = r.org_id AND w.eye_id = r.eye_id AND w.range_id IN ('', r.range_id)
				AND (r.kind = 'attached' OR w.method = 'ip_sweep')) AS last
			FROM eye_heartbeats h WHERE h.org_id = r.org_id AND h.eye_id = r.eye_id) x
		WHERE r.org_id = $1 ORDER BY lower(e.name), e.eye_id`, orgID, now.Add(-eyeSilent), now.Add(-notLooking))
	if err != nil {
		return fmt.Errorf("asking who looks at ranges: %w", err)
	}
	var p place
	var l lookout
	for rows.Next() {
		if err := rows.Scan(append([]any{&p.space, &p.cidr}, scanLookout(&l)...)...); err != nil {
			return fmt.Errorf("asking who looks at ranges: %w", err)
		}
		by[p] = append(by[p], l)
		l = lookout{}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("asking who looks at ranges: %w", err)
	}
	for _, r := range all {
		r.NotWatched = notWatched(by[place{r.AddressSpace.Id, r.Cidr}])
	}
	return nil
}

// offlineEyes lists the eyes that should be running and haven't been heard from, the longest first.
func (s *Server) offlineEyes(ctx context.Context, q db.Querier, orgID string) ([]*apiv1.OfflineEye, error) {
	rows, err := q.Query(ctx, `
		SELECT e.eye_id, e.name, s.site_id, s.name, h.received_at FROM eyes e JOIN sites s USING (org_id, site_id)
		JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id AND h.received_at <= $2
		JOIN eye_keys k ON k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.enrolled_at <= h.received_at
		WHERE e.org_id = $1 ORDER BY h.received_at, lower(e.name), e.eye_id LIMIT $3`, orgID, s.now().Add(-eyeSilent), maxOffline)
	if err != nil {
		return nil, fmt.Errorf("listing eyes that are offline: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.OfflineEye, error) {
		e := &apiv1.OfflineEye{Eye: &apiv1.Named{}, Site: &apiv1.Named{}}
		var heard time.Time
		err := row.Scan(&e.Eye.Id, &e.Eye.Name, &e.Site.Id, &e.Site.Name, &heard)
		e.LastHeardAt = timestamp(&heard)
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing eyes that are offline: %w", err)
	}
	return list, nil
}

// onlooker is somebody who saw a device at an address, and how.
type onlooker struct {
	device, reporter, method, space, ip string
	last                                time.Time
}

// unwatchedDevice says whether anybody could tell if a device left. It goes by those who saw it last, in
// the way in which they did: nobody else ever notices that it's gone.
func (s *Server) unwatchedDevice(ctx context.Context, orgID string, d *apiv1.Device) error {
	if !countsAsHere(d.GetStatus()) {
		return nil
	}
	var all []onlooker
	for _, b := range d.GetBindings() {
		for _, r := range b.GetReports() {
			if b.GetTo() == nil {
				all = append(all, onlooker{d.GetDeviceId(), r.GetReporter().GetId(), r.GetMethod(), b.GetAddressSpace().GetId(), b.GetIp(), r.GetLastSeenAt().AsTime()})
			}
		}
	}
	looks, err := s.whoLooks(ctx, orgID, all)
	d.NotWatched = unwatchedSince(looks[d.GetDeviceId()], d.GetLastSeenAt())
	return err
}

// unwatchedHits says the same of what a search found.
func (s *Server) unwatchedHits(ctx context.Context, orgID string, hits []*apiv1.Hit) error {
	var ids []string
	for _, h := range hits {
		if countsAsHere(h.GetStatus()) {
			ids = append(ids, h.GetDeviceId())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, _ := s.pool.Query(ctx, `
		WITH ids AS (SELECT d AS id, d AS under FROM unnest($2::text[]) d
			UNION ALL SELECT new_device_id, old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = ANY ($2))
		SELECT i.id, b.address_space_id, host(b.ip), b.sources FROM ids i CROSS JOIN LATERAL (
			SELECT * FROM bindings b WHERE b.org_id = $1 AND b.device_id = i.under AND b.closed_at IS NULL ORDER BY b.last_observed DESC LIMIT $3) b`, orgID, ids, maxBindings)
	var all []onlooker
	var id, space, ip string
	var sources []source
	if _, err := pgx.ForEachRow(rows, []any{&id, &space, &ip, &sources}, func() error {
		for _, r := range sources {
			all = append(all, onlooker{id, r.Reporter, r.Method, space, ip, r.Last})
		}
		sources = nil // the next row gets a list of its own
		return nil
	}); err != nil {
		return fmt.Errorf("reading who saw what was found: %w", err)
	}
	looks, err := s.whoLooks(ctx, orgID, all)
	for _, h := range hits {
		h.NotWatched = unwatchedSince(looks[h.GetDeviceId()], h.GetLastSeenAt())
	}
	return err
}

// rememberedHits says of what a search found whether only a router still has it, as a device's page does.
func (s *Server) rememberedHits(ctx context.Context, orgID string, hits []*apiv1.Hit) error {
	by := map[string]*apiv1.Hit{}
	for _, h := range hits {
		if h.GetStatus() == apiv1.Status_STATUS_ACTIVE {
			by[h.GetDeviceId()] = h
		}
	}
	if len(by) == 0 {
		return nil
	}
	rows, _ := s.pool.Query(ctx, `SELECT d.device_id, max(`+inventory.Remembered+`) FROM devices d JOIN bindings b USING (org_id, device_id)
		WHERE d.org_id = $1 AND d.device_id = ANY ($2) AND b.closed_at IS NULL GROUP BY d.device_id`, orgID, slices.Collect(maps.Keys(by)))
	var id string
	var since *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &since}, func() error {
		by[id].RememberedSince = timestamp(since)
		return nil
	}); err != nil {
		return fmt.Errorf("asking whether only a router remembers what was found: %w", err)
	}
	return nil
}

// countsAsHere is false if somebody has looked and it wasn't there, or if nobody ever will look again.
func countsAsHere(st apiv1.Status) bool {
	return st == apiv1.Status_STATUS_ACTIVE || st == apiv1.Status_STATUS_PROVISIONAL
}

func unwatchedSince(all []lookout, lastSeen *timestamppb.Timestamp) *apiv1.NotWatched {
	n := notWatched(all)
	if n != nil && n.GetSince() == nil {
		n.Since = lastSeen // at least until then
	}
	return n
}

// lastOnes picks those who saw a device last. Whoever saw it an hour before the others is no longer the one to ask.
func lastOnes(all []onlooker) (last []onlooker) {
	newest := map[string]time.Time{}
	for _, v := range all {
		if v.last.After(newest[v.device]) {
			newest[v.device] = v.last
		}
	}
	known := map[onlooker]bool{}
	for _, v := range all {
		old := newest[v.device].Sub(v.last) > time.Hour
		v.last = time.Time{}
		if !old && !known[v] {
			known[v] = true
			last = append(last, v)
		}
	}
	return last
}

// whoLooks says of each device whether those who saw it last still look at its addresses.
func (s *Server) whoLooks(ctx context.Context, orgID string, all []onlooker) (map[string][]lookout, error) {
	views := lastOnes(all)
	if len(views) == 0 {
		return nil, nil
	}
	cols := [5][]string{}
	for _, v := range views {
		for i, x := range []string{v.reporter, v.method, v.space, v.ip, v.device} {
			cols[i] = append(cols[i], x)
		}
	}
	now := s.now()
	rows, err := s.pool.Query(ctx, `
		WITH seen AS (SELECT * FROM unnest($2::text[], $3::text[], $4::text[], $5::inet[], $9::text[]) v (who, method, space, ip, device)),
		looked AS (
			SELECT v.device, v.who, max(w.watched_until) AS last, interval '0' AS pause FROM seen v JOIN eye_watches w ON w.org_id = $1 AND w.eye_id = v.who AND w.method = v.method
				AND (w.range_id = '' OR w.address_space_id = v.space AND w.cidr >>= v.ip) GROUP BY 1, 2
			UNION ALL
			SELECT v.device, v.who, max(w.watched_until), coalesce(max(w.pause), interval '0') FROM seen v JOIN infrastructure_watches w ON w.org_id = $1 AND w.infrastructure_device_id = v.who AND w.method = v.method
				GROUP BY 1, 2)
		SELECT x.device, x.who, coalesce(e.name, i.name, x.who), NOT coalesce(h.received_at > $6, false),
			coalesce(h.received_at > $6, false) AND coalesce(l.last > CASE WHEN i.name IS NULL THEN $7::timestamptz ELSE $8::timestamptz - greatest(interval '15 minutes', 2.5 * l.pause) END, false), l.last
		FROM (SELECT DISTINCT device, who FROM seen) x
		LEFT JOIN eyes e ON e.org_id = $1 AND e.eye_id = x.who
		LEFT JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = x.who
		LEFT JOIN eye_heartbeats h ON h.org_id = $1 AND h.eye_id = coalesce(e.eye_id, i.poller_eye_id)
		LEFT JOIN looked l USING (device, who)
		ORDER BY lower(coalesce(e.name, i.name, x.who)), x.who`, orgID, cols[0], cols[1], cols[2], cols[3], now.Add(-eyeSilent), now.Add(-notLooking), now, cols[4])
	if err != nil {
		return nil, fmt.Errorf("asking who looks for a device: %w", err)
	}
	looks := map[string][]lookout{}
	for rows.Next() {
		var device string
		var l lookout
		if err := rows.Scan(append([]any{&device}, scanLookout(&l)...)...); err != nil {
			return nil, fmt.Errorf("asking who looks for a device: %w", err)
		}
		looks[device] = append(looks[device], l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("asking who looks for a device: %w", err)
	}
	return looks, nil
}
