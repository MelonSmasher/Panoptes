package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// What Panoptes took out of service itself always has a way back, or it's back in service: somebody can shut out its eye meanwhile, or take
// its network away. In service, the rules for all other gear find it another eye, or say what's wrong. The same goes for gear that somebody has
// set up if anything at its address shows a sign of life. Nobody is told that it's back without having answered.

// wayBackFor is how long the way back has to be gone without a break before that counts, and how long it has to be there again before such a
// switch can go out once more. Two that claim one address or a pause of its eye are over sooner than that.
const wayBackFor = 24 * time.Hour

// netEvery is how often the net is asked. That goes through everything that's out of service, and nothing in there is about minutes.
const netEvery = time.Hour

// wayBack is what's known about the way back of a switch that's out of service, or that's back without having been read.
type wayBack struct {
	ID    string
	Out   bool
	Stays bool // it's out, and it's no matter whether there's a way back: see mayuse.StaysOut
	Was   *bool
	Since *time.Time
	// Sign is what has been noticed at the address of gear that somebody has set up, or "".
	Sign string
	is   bool // there's one now
}

// due says that it's back in service from now on.
func (w wayBack) due(now time.Time) bool {
	return w.Out && !w.Stays && (w.Sign != "" || !w.is && w.Was != nil && !*w.Was && w.Since != nil && now.Sub(*w.Since) >= wayBackFor)
}

// waysBack asks the net about what Panoptes has taken out of service, all of it or only these, and returns that of which something has changed.
func (s infrastructureService) waysBack(ctx context.Context, q db.Querier, org string, now time.Time, only []string) ([]wayBack, error) {
	rows, _ := q.Query(ctx, `SELECT d.infrastructure_device_id, d.out_of_service_at IS NOT NULL, d.out_of_service_at IS NOT NULL AND `+mayuse.StaysOut("d")+`, d.way_back, d.way_back_since,
			CASE WHEN d.out_of_service_at IS NOT NULL AND `+wasSetUp+` THEN `+mayuse.SignAt("d", "s")+` ELSE '' END
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.same_as IS NULL AND (d.retired_after IS NOT NULL OR `+mayuse.Unheard("d")+`)
			-- While something is being tried at its address, it's about to be clear who that is.
			AND (d.out_of_service_at IS NULL OR NOT EXISTS (SELECT 1 FROM gear_tries t WHERE t.org_id = d.org_id AND t.address_space_id = d.address_space_id AND t.ip = d.address AND t.state = 'trying')) AND `+mayuse.NobodyDeleted("d")+`
			AND ($2::text[] IS NULL OR d.infrastructure_device_id = ANY ($2)) ORDER BY d.infrastructure_device_id COLLATE "C"`, org, only)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (w wayBack, err error) {
		err = row.Scan(&w.ID, &w.Out, &w.Stays, &w.Was, &w.Since, &w.Sign)
		return w, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading what's out of service: %w", err)
	}
	if len(all) == 0 {
		return nil, nil
	}
	var ids []string
	for _, w := range all {
		ids = append(ids, w.ID)
	}
	lost, alone, err := s.lostWayBack(ctx, q, org, ids)
	if err != nil {
		return nil, err
	}
	var changed []wayBack
	for _, w := range all {
		// If it's read as another entry by now, there's nothing to bring back either.
		w.Stays = w.Stays || w.Out && !alone[w.ID]
		w.is = w.Stays || !lost[w.ID]
		if w.Was == nil || *w.Was != w.is || w.due(now) {
			changed = append(changed, w)
		}
	}
	return changed, nil
}

// changedWaysBack asks the net once in netEvery, and returns by organization what has changed. It takes no lock for that: mostly, nothing has.
func (s *Server) changedWaysBack(ctx context.Context) (map[string][]string, error) {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT d.org_id FROM infrastructure_devices d WHERE d.retired_after IS NOT NULL OR `+mayuse.Unheard("d")+` ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("finding what's out of service: %w", err)
	}
	clock, err := inventory.ReadClock(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	if clock.Doubt || !clock.Now.Equal(clock.Cutoff) || s.now().Sub(clock.Now).Abs() > clockTolerance {
		return nil, nil
	}
	all := map[string][]string{}
	var problems []error
	for _, org := range orgs {
		if last, ok := s.netAsked.Load(org); ok && clock.Now.Sub(last.(time.Time)).Abs() < netEvery { //nolint:forcetypeassert // nothing else is in there
			continue
		}
		changed, err := infrastructureService{s}.waysBack(ctx, s.pool, org, clock.Now, nil)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		s.netAsked.Store(org, clock.Now)
		for _, w := range changed {
			all[org] = append(all[org], w.ID)
		}
	}
	return all, errors.Join(problems...)
}

// askTheNet writes down what has changed about the ways back of these devices, and puts back in service what has lost its own.
func (t *tender) askTheNet(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	changed, err := t.waysBack(ctx, t.tx, t.org, t.at, ids)
	if err != nil {
		return err
	}
	for _, w := range changed {
		if w.due(t.at) {
			if _, err := t.backInService(ctx, w.ID, w.Sign); err != nil {
				return err
			}
			continue
		}
		if err := t.exec(ctx, "noting whether there's a way back", `UPDATE infrastructure_devices SET way_back = $3, way_back_since = $4 WHERE org_id = $1 AND infrastructure_device_id = $2`, w.ID, w.is, t.at); err != nil {
			return err
		}
	}
	return nil
}

const (
	// signOther is what mayuse.SignAt and ingest say of another SNMPv3 engine at the address of gear that somebody has set up.
	signOther = "other"
	// signPart is for one that has signed and isn't all of it, or isn't surely it.
	signPart = "part"
)

// backInService puts something back in service that Panoptes took out, without having read it. sign is what was noticed at its address, or "" if it
// has only lost its way back. It returns false if it stays out because its address is somebody else's by now.
func (t *tender) backInService(ctx context.Context, id, sign string) (bool, error) {
	var stays, displaced, approved bool
	var ip netip.Addr
	var space, eye string
	var days, replies []byte
	if err := t.tx.QueryRow(ctx, `SELECT `+mayuse.StaysOut("d")+`, d.displaced_at IS NOT NULL, d.address, d.address_space_id, coalesce(d.last_poller_eye_id, ''),
			(SELECT coalesce(jsonb_agg(to_jsonb(u)), '[]') FROM infrastructure_silent_days u WHERE u.org_id = $1 AND u.infrastructure_device_id = $2),
			(SELECT coalesce(jsonb_agg(to_jsonb(r)), '[]') FROM infrastructure_sweep_replies r WHERE r.org_id = $1 AND r.infrastructure_device_id = $2),
			EXISTS (SELECT 1 FROM infrastructure_snmp s WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND cardinality(s.approved_macs) > 0)
		FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = $2`, t.org, id).Scan(&stays, &displaced, &ip, &space, &eye, &days, &replies, &approved); err != nil {
		return false, fmt.Errorf("looking up what's out of service: %w", err)
	}
	if stays {
		return false, nil
	}
	// Somebody can have changed where its eye is since. The same private address is another device's there, so that eye mustn't read it, and an
	// administrator chooses another one, or its network does.
	plan, err := t.round.planOf(ctx, t.tx, t.org)
	if err != nil {
		return false, err
	}
	if eye != "" && plan.unreadable(eye, ip.Unmap(), space, "its address space") != "" {
		eye = ""
	}
	told := len(t.back)
	if err := t.returning(ctx, id, ip.Unmap().String(), ""); err != nil {
		return false, err
	}
	if sign == "" {
		t.back = t.back[:told] // nothing has answered, so there's nothing to tell
	}
	// What has lost its address to another device is looked for, and nobody reads it there.
	if err := t.exec(ctx, "putting a switch back in service", `UPDATE infrastructure_devices SET out_of_service_at = NULL, unheard_since = CASE WHEN NOT $4 THEN $3::timestamptz END, way_back = $4, way_back_since = $3,
			displaced_at = CASE WHEN $5 THEN $3::timestamptz END, other_at = CASE WHEN $5 THEN $3::timestamptz END, poller_eye_id = CASE WHEN NOT $5 THEN nullif($6, '') END
		WHERE org_id = $1 AND infrastructure_device_id = $2`, id, t.at, sign != "", displaced, eye); err != nil {
		return false, err
	}
	// Another engine only gets the login if the device's own MAC address answers with it. Otherwise, somebody has to say that it's the same
	// device: nobody forgets here which engine it had. An older eye doesn't look, and with approved MAC addresses it keeps to that engine as well.
	if sign == signOther && !approved {
		if err := forgetEngine(ctx, t.tx, t.org, false, true, id); err != nil {
			return false, err
		}
	}
	// A return begins the silence anew, and forgets when a sweep heard it. Without a sign of life, neither is so.
	if sign == "" {
		if err := t.exec(ctx, "keeping how long it was silent", `INSERT INTO infrastructure_silent_days SELECT * FROM jsonb_populate_recordset(NULL::infrastructure_silent_days, $3) x WHERE x.org_id = $1 AND x.infrastructure_device_id = $2 ON CONFLICT DO NOTHING`, id, days); err != nil {
			return false, err
		}
	}
	if err := t.exec(ctx, "keeping when a sweep has heard it", `INSERT INTO infrastructure_sweep_replies SELECT * FROM jsonb_populate_recordset(NULL::infrastructure_sweep_replies, $3) x WHERE x.org_id = $1 AND x.infrastructure_device_id = $2 ON CONFLICT DO NOTHING`, id, replies); err != nil {
		return false, err
	}
	if err := t.exec(ctx, "ending the checks for a switch", `UPDATE gear_daily SET closed = true WHERE org_id = $1 AND infrastructure_device_id = $2 AND NOT closed`, id); err != nil {
		return false, err
	}
	if eye != "" && !displaced {
		t.eyes[eye] = true
	}
	t.log.InfoContext(ctx, "a switch that went out of service by itself is back, and hasn't been read yet", "infrastructure_device", id, "sign", cmp.Or(sign, "it lost its way back"))
	return true, nil
}
