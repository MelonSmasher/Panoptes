package rules

import (
	"context"
	"net/netip"
	"time"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/query"
)

// Deliver from durable state, even if the index hasn't caught up or the
// power is already back. Pending and the event outbox commit together.
func (r *Runner) deliver(ctx context.Context, tx pgx.Tx, one rule, now time.Time, ignored []Ignored, field string) error {
	if _, err := tx.Exec(ctx, `SELECT generation FROM single_alerts WHERE org_id=$1 AND rule_id=$2 AND states @? '$.* ? (@.Pending == true)' ORDER BY generation FOR UPDATE`, one.OrgID, one.ID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT a.device_id,a.generation,a.ip,a.address_space_id,e.site_id,s.states,a.kind,a.stamps
 FROM single_alerts s JOIN single_approvals a USING(org_id,generation)
 JOIN eyes e USING(org_id,eye_id)
 WHERE s.org_id=$1 AND s.rule_id=$2 ORDER BY a.device_id`, one.OrgID, one.ID)
	if err != nil {
		return err
	}
	type item struct {
		Device, Generation string
		IP                 netip.Addr
		Space, Site        string
		States             map[string]single.State
		Kind               cfg.SingleDevice_Kind
		Stamps             map[string]single.Stamp
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[item])
	if err != nil {
		return err
	}
	var tell []Match
	var changed []item
	count := 0
	for _, it := range all {
		m := Match{DeviceID: it.Device, Site: &indexer.Ref{ID: it.Site}, IP: it.IP, Space: indexer.Ref{ID: it.Space}}
		skip := ignores(ignored, m)
		dirty := false
		for k, v := range it.States {
			if v.Active && single.Fresh(it.Kind, it.Stamps, field, now) && !skip {
				count++
			}
			if !v.Pending {
				continue
			}
			if !skip {
				m.Place = k
				if len(v.Events) == 0 {
					tell = append(tell, m)
				}
				for _, event := range v.Events {
					m.label, m.value, m.readAt, m.restored = event.Label, event.Value, event.At, event.Restored
					tell = append(tell, m)
				}
			}
			v.Pending = false
			v.Events = nil
			v.Told = now
			it.States[k] = v
			dirty = true
		}
		if dirty {
			changed = append(changed, it)
		}
	}
	if len(changed) > 0 {
		_, err = tx.Exec(ctx, `UPDATE single_alerts s SET states=x->'States' FROM jsonb_array_elements($3::jsonb) x
 WHERE s.org_id=$1 AND s.rule_id=$2 AND s.generation=x->>'Generation'`, one.OrgID, one.ID, changed)
		if err != nil {
			return err
		}
	}
	return r.finishReadings(ctx, tx, one, tell, count, now)
}

func (r *Runner) finishReadings(ctx context.Context, tx pgx.Tx, one rule, tell []Match, count int, now time.Time) error {
	if err := r.tell(ctx, tx, one, tell, now); err != nil {
		return err
	}
	var matched *time.Time
	if len(tell) > 0 {
		matched = &now
	}
	_, err := tx.Exec(ctx, `UPDATE alert_rules SET checked_query=$3,checked_at=$4,tried_at=$4,matches=$5,last_matched_at=coalesce($6,last_matched_at),problem='',incomplete=0,checked_meaning=$7 WHERE org_id=$1 AND rule_id=$2`, one.OrgID, one.ID, one.Query, now, count, matched, query.Meaning)
	return err
}

// The clock starts again after a central outage. Require an observation-stream
// checkpoint from this run and a full quiet period with ingest caught up.
func (r *Runner) silence(ctx context.Context, tx pgx.Tx, one rule, now time.Time, ignored []Ignored) error {
	var since *time.Time
	if err := tx.QueryRow(ctx, `SELECT (SELECT since FROM single_caught_up WHERE seen>=$1 AND seen BETWEEN $2::timestamptz-interval '1 minute' AND $2)`, r.started, now).Scan(&since); err != nil {
		return err
	}
	waiting := func() error {
		_, err := tx.Exec(ctx, `UPDATE alert_rules SET tried_at=$3,problem='Waiting for readings to catch up' WHERE org_id=$1 AND rule_id=$2`, one.OrgID, one.ID, now)
		return err
	}
	if since == nil {
		return waiting()
	}
	rows, err := tx.Query(ctx, `SELECT a.device_id,a.generation,a.ip,a.address_space_id,e.site_id,a.kind,a.last_read_at,s.states
 FROM single_approvals a JOIN eyes e USING(org_id,eye_id)
 LEFT JOIN single_alerts s ON s.org_id=a.org_id AND s.generation=a.generation AND s.rule_id=$2
 WHERE a.org_id=$1
 AND (a.last_read_at IS NOT NULL OR s.states IS NOT NULL) ORDER BY a.device_id`, one.OrgID, one.ID)
	if err != nil {
		return err
	}
	type item struct {
		Device, Generation string
		IP                 netip.Addr
		Space, Site        string
		Kind               cfg.SingleDevice_Kind
		Last               *time.Time
		States             map[string]single.State
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[item])
	if err != nil {
		return err
	}
	var tell []Match
	delayed := false
	count := 0
	for _, it := range all {
		limit := single.Silence(it.Kind)
		if now.Sub(*since) < limit {
			delayed = true
			continue
		}
		was := it.States["stale"]
		printer := it.Kind == cfg.SingleDevice_KIND_PRINTER
		save := func(st single.State) error {
			_, err := tx.Exec(ctx, `INSERT INTO single_alerts(org_id,device_id,generation,rule_id,states) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(org_id,generation,rule_id) DO UPDATE SET states=excluded.states`, one.OrgID, it.Device, it.Generation, one.ID, map[string]single.State{"stale": st})
			return err
		}
		if it.Last == nil || now.Sub(*it.Last) < limit || now.Sub(*it.Last) >= 30*24*time.Hour {
			if !was.Active {
				continue
			}
			// Start recovery with a real reading. Time while the consumer was
			// catching up does not establish that the printer was read continuously.
			if printer && it.Last != nil && now.Sub(*it.Last) < limit {
				if was.HealthySince.IsZero() || was.HealthySince.Before(*since) {
					was.HealthySince = *it.Last
					if was.HealthySince.Before(*since) {
						was.HealthySince = *since
					}
					if err := save(was); err != nil {
						return err
					}
					continue
				}
				if it.Last.Sub(was.HealthySince) < 24*time.Hour {
					continue
				}
			}
			if _, err = tx.Exec(ctx, `DELETE FROM single_alerts WHERE org_id=$1 AND rule_id=$2 AND generation=$3`, one.OrgID, one.ID, it.Generation); err != nil {
				return err
			}
			continue
		}
		m := Match{DeviceID: it.Device, Site: &indexer.Ref{ID: it.Site}, IP: it.IP, Space: indexer.Ref{ID: it.Space}, label: "Last reading", value: "Received", readAt: *it.Last}
		skip := ignores(ignored, m)
		if !skip {
			count++
		}
		if printer && !was.HealthySince.IsZero() {
			was.HealthySince = time.Time{}
			if err := save(was); err != nil {
				return err
			}
		}
		if was.Active && (printer || !it.Last.After(was.Told)) && (one.Mode != EveryTime || now.Sub(was.Told) < one.Repeat || printer && now.Sub(was.Told) < 24*time.Hour) {
			continue
		}
		if !skip {
			tell = append(tell, m)
		}
		err = save(single.State{Active: true, Told: now})
		if err != nil {
			return err
		}
	}
	if err := r.finishReadings(ctx, tx, one, tell, count, now); err != nil {
		return err
	}
	if delayed {
		return waiting()
	}
	return nil
}
