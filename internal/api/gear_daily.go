package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// checkReturns runs even when nobody is discovering new switches. Only
// the eye chosen by the administrator can check the old address.
func (s *Server) checkReturns(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT org_id FROM gear_daily WHERE NOT closed ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("finding daily checks: %w", err)
	}
	due, err := s.dueForDaily(ctx)
	if err != nil {
		return err
	}
	for org, list := range due {
		if list.now && !slices.Contains(orgs, org) {
			orgs = append(orgs, org)
		}
	}
	changed, err := s.changedWaysBack(ctx)
	problems := []error{err}
	for org := range changed {
		if !slices.Contains(orgs, org) {
			orgs = append(orgs, org)
		}
	}
	for _, org := range orgs {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout='3s'"); err != nil {
				return err
			}
			t, err := infrastructureService{s}.newTender(ctx, tx, org)
			if err != nil {
				return err
			}
			clock, err := inventory.ReadClock(ctx, tx)
			if err != nil {
				return err
			}
			trusted := !clock.Doubt && clock.Cutoff.Equal(clock.Now) && t.at.Sub(clock.Now).Abs() <= clockTolerance
			t.at = clock.Now
			return t.daily(ctx, trusted, changed[org], due[org].ids)
		})
		if err != nil {
			s.netAsked.Delete(org) // the next round asks again
		}
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

// dueDaily is what has to be asked at its old address, because no network looks for it. It wasn't asked for half a day, and now says that one of them
// wasn't for a whole one.
type dueDaily struct {
	ids []string
	now bool
}

// dueForDaily returns that by organization, without a lock.
func (s *Server) dueForDaily(ctx context.Context) (map[string]dueDaily, error) {
	rows, _ := s.pool.Query(ctx, `SELECT d.org_id,d.infrastructure_device_id,greatest(d.out_of_service_at,g.asked_at)<=now()-interval '24 hours'
        FROM infrastructure_devices d LEFT JOIN gear_daily g USING(org_id,infrastructure_device_id)
        WHERE d.retired_after IS NOT NULL AND d.last_poller_eye_id IS NOT NULL AND greatest(d.out_of_service_at,g.asked_at)<=now()-interval '12 hours' ORDER BY 1,2`)
	all, whole := map[string]dueDaily{}, map[string]bool{}
	var org, id string
	var day bool
	if _, err := pgx.ForEachRow(rows, []any{&org, &id, &day}, func() error {
		whole[id] = day
		all[org] = dueDaily{ids: append(all[org].ids, id)}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("finding what's to be asked at its old address: %w", err)
	}
	for org, list := range all {
		looks, err := infrastructureService{s}.lookedForByNetworks(ctx, s.pool, org, list.ids)
		if err != nil {
			return nil, err
		}
		list.ids = slices.DeleteFunc(list.ids, func(id string) bool { _, is := slices.BinarySearch(looks, id); return is })
		list.now = slices.ContainsFunc(list.ids, func(id string) bool { return whole[id] })
		all[org] = list
	}
	return all, nil
}

type dailyCheck struct {
	ID, Eye            string
	Asked              time.Time
	Conflict, Late     bool
	Before             bool   // it's from before the switch went out of service
	Said               string // what answers there instead
	ByHand             bool   // an administrator has set it up
	System, Interfaces *time.Time
	Serials            []string
	Ports              []net.HardwareAddr
}

// alive says that something has answered at the address of gear that an administrator has set up, whatever it has said.
func (p *dailyCheck) alive() bool {
	return p.ByHand && !p.Late && (p.Said != "" || p.Conflict || p.System != nil || p.Interfaces != nil)
}

// answered says that everything has arrived that tells which device it is. Many have no serial numbers to say.
func (p *dailyCheck) answered(now time.Time) bool {
	return p.ByHand && (p.Said != "" || p.Conflict) || p.Interfaces != nil && p.System != nil && (len(p.Serials) > 0 || now.Sub(*p.Interfaces) >= unitsWithin)
}

// daily ends the checks that are over, and starts those that are due. An eye gets a new config when a check starts and when it ends, and
// nothing goes out of service until it has swept under its newest one. So the checks of one eye start and end together. Something has changed
// about the ways back of the devices changed, and no network looks for those that are due.
func (t *tender) daily(ctx context.Context, trusted bool, changed, due []string) error {
	allowed, err := mayuse.Daily(ctx, t.tx, t.org, "")
	if err != nil {
		return err
	}
	plan, err := t.round.planOf(ctx, t.tx, t.org)
	if err != nil {
		return err
	}
	if err := reachable(ctx, t.tx, t.org, plan, allowed); err != nil {
		return err
	}
	rows, _ := t.tx.Query(ctx, `SELECT g.infrastructure_device_id,g.eye_id,g.asked_at,g.conflict,g.last_version IS NOT NULL,g.last_version IS NULL AND g.asked_at<=coalesce(d.out_of_service_at,'infinity'),g.said,`+wasSetUp+`,g.system_at,g.interfaces_at,g.serial_numbers,g.port_macs
 FROM gear_daily g JOIN infrastructure_devices d USING(org_id,infrastructure_device_id)
 WHERE g.org_id=$1 AND NOT g.closed ORDER BY g.try_id`, t.org)
	pending, err := pgx.CollectRows(rows, pgx.RowToStructByPos[dailyCheck])
	if err != nil {
		return fmt.Errorf("reading the daily checks: %w", err)
	}
	end := func(p dailyCheck) error {
		if !p.Late {
			t.eyes[p.Eye] = true
		}
		return t.exec(ctx, "ending a daily check", `UPDATE gear_daily SET closed=true WHERE org_id=$1 AND infrastructure_device_id=$2`, p.ID)
	}
	asking := map[string][]dailyCheck{} // by eye
	for _, p := range pending {
		f, ok := allowed[p.ID]
		if !trusted || !ok || f.Eye != p.Eye || p.Before || p.Conflict && (p.Late || !p.ByHand) || p.Asked.After(t.at) || t.at.Sub(p.Asked) >= lookWithin+tendEvery*20 {
			if err := end(p); err != nil {
				return err
			}
			continue
		}
		if !p.Late {
			asking[p.Eye] = append(asking[p.Eye], p)
			continue
		}
		// Nobody was asked for this one. It can still be on its way, or half of it.
		back := false
		if p.Interfaces != nil || len(p.Serials) > 0 {
			if back, err = t.dailyAnswer(ctx, p); err != nil {
				return err
			}
		}
		if back || t.at.Sub(p.Asked) >= lookWithin {
			if err := end(p); err != nil {
				return err
			}
		}
	}
	free := triesAtOnce
	for _, eye := range slices.Sorted(maps.Keys(asking)) {
		list := asking[eye]
		if slices.ContainsFunc(list, func(p dailyCheck) bool { return !p.answered(t.at) && t.at.Sub(p.Asked) < lookWithin }) {
			free -= len(list)
			continue
		}
		delete(asking, eye)
		for _, p := range list {
			if p.answered(t.at) || p.alive() {
				if _, err := t.dailyAnswer(ctx, p); err != nil {
					return err
				}
			}
			if err := end(p); err != nil {
				return err
			}
		}
	}
	if trusted {
		if err := t.askTheNet(ctx, changed); err != nil {
			return err
		}
	}
	if trusted && free > 0 && len(allowed) > 0 {
		if err := t.startDaily(ctx, allowed, asking, due, free); err != nil {
			return err
		}
	}
	if err := t.tellBack(ctx); err != nil {
		return err
	}
	if len(t.eyes) == 0 {
		return nil
	}
	return t.tellThem(ctx)
}

// startDaily starts the checks of those eyes that have none running, and one that's due. The others of the same eye come along if they
// were last asked half a day ago.
func (t *tender) startDaily(ctx context.Context, allowed map[string]mayuse.Device, asking map[string][]dailyCheck, among []string, free int) error {
	var ids []string
	for _, id := range among {
		if d, ok := allowed[id]; ok && asking[d.Eye] == nil {
			ids = append(ids, id)
		}
	}
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id,greatest(d.out_of_service_at,g.asked_at) AS last FROM infrastructure_devices d JOIN infrastructure_snmp n USING(org_id,infrastructure_device_id)
        LEFT JOIN gear_daily g USING(org_id,infrastructure_device_id)
        WHERE d.org_id=$1 AND d.infrastructure_device_id=ANY($2::text[]) AND d.retired_after IS NOT NULL AND (g.closed OR g.asked_at IS NULL)
        AND greatest(d.out_of_service_at,g.asked_at)<=$3::timestamptz-interval '12 hours'
        ORDER BY last,d.infrastructure_device_id`, t.org, ids, t.at)
	type due struct {
		ID   string
		Last time.Time
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return fmt.Errorf("checking when retired switches were last asked: %w", err)
	}
	begins := map[string]bool{}
	for _, d := range list {
		eye := allowed[d.ID].Eye
		// The oldest one of each eye comes first.
		if begins[eye] = begins[eye] || t.at.Sub(d.Last) >= 24*time.Hour; !begins[eye] || free <= 0 {
			continue
		}
		if err := t.exec(ctx, "starting a daily check", `INSERT INTO gear_daily(org_id,infrastructure_device_id,eye_id,try_id,asked_at)
            VALUES ($1,$2,$3,$4,$5) ON CONFLICT(org_id,infrastructure_device_id) DO UPDATE SET eye_id=$3,try_id=$4,asked_at=$5,closed=false,conflict=false,said='',last_version=NULL,last_report=NULL,
            new_login=gear_daily.last_version IS NULL AND NOT gear_daily.new_login,system_at=NULL,interfaces_at=NULL,serial_numbers='{}',port_macs='{}',boots=NULL,started_at=NULL`, d.ID, eye, db.NewID(), t.at); err != nil {
			return err
		}
		t.eyes[eye] = true
		free--
	}
	return nil
}

func (t *tender) dailyAnswer(ctx context.Context, p dailyCheck) (back bool, err error) {
	devices, err := t.known(ctx)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(devices, func(k knownGear) bool { return k.ID == p.ID })
	if i < 0 {
		return false, nil
	}
	k := devices[i]
	facts := hardware.Facts{Serials: p.Serials, Ports: macsOf(p.Ports)}
	if k.retired == nil {
		return false, nil
	}
	its := p.Said == "" && !p.Conflict && (p.Late || p.Interfaces != nil) && wholeAgain(k.Facts, facts) && hardware.CompareHere(k.Facts, facts) == hardware.Same
	for _, other := range devices {
		// What a person has said is the same device isn't another owner.
		its = its && (other.ID == p.ID || other.partOf != "" || hardware.Compare(other.Facts, facts) != hardware.Same)
	}
	if !its {
		if !p.alive() {
			return false, nil
		}
		// Somebody has set up just this address, so whoever answers there is read again as in service: refused, incomplete, or as another one.
		return t.backInService(ctx, p.ID, cmp.Or(p.Said, signPart))
	}
	if err := t.returning(ctx, k.ID, k.At.String(), ""); err != nil {
		return false, err
	}
	t.eyes[p.Eye] = true
	return true, t.exec(ctx, "restoring the switch to its eye", `UPDATE infrastructure_devices SET poller_eye_id=last_poller_eye_id WHERE org_id=$1 AND infrastructure_device_id=$2`, p.ID)
}

// keepLastReport protects the short interval after the last empty outbox
// report. Keep the last applied version only for a signed reading already
// at the broker. This never puts a retired device back in a config.
func (t *tender) keepLastReport(ctx context.Context, ids []string) error {
	return t.exec(ctx, "remembering which readings may already be waiting", `INSERT INTO gear_daily(org_id,infrastructure_device_id,eye_id,try_id,asked_at,last_version,last_report)
 SELECT d.org_id,d.infrastructure_device_id,d.poller_eye_id,d.infrastructure_device_id,greatest(c.swept_at,h.received_at-interval '2 minutes'),h.applied_config_version,h.received_at
 FROM infrastructure_devices d JOIN infrastructure_contact c USING(org_id,infrastructure_device_id)
 JOIN infrastructure_snmp s USING(org_id,infrastructure_device_id)
 JOIN eye_heartbeats h ON h.org_id=d.org_id AND h.eye_id=d.poller_eye_id
 WHERE d.org_id=$1 AND d.infrastructure_device_id=ANY($2) AND ((`+mayuse.VersionInUse("s")+`)='v3' AND `+mayuse.LastEngine+` IS NOT NULL OR (`+mayuse.VersionInUse("s")+`)='v2c' AND cardinality(s.approved_macs)>0)
 ON CONFLICT(org_id,infrastructure_device_id) DO UPDATE SET eye_id=excluded.eye_id,try_id=excluded.try_id,asked_at=excluded.asked_at,last_version=excluded.last_version,
 last_report=excluded.last_report,closed=false,conflict=false,said='',system_at=NULL,interfaces_at=NULL,serial_numbers='{}',port_macs='{}',boots=NULL,started_at=NULL`, ids)
}
