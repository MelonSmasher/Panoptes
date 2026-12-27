package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// checkSilentGear runs independently of reading new gear.
func (s *Server) checkSilentGear(ctx context.Context) {
	if s.cfg.Configs == nil {
		return
	}
	for ctx.Err() == nil {
		if err := errors.Join(s.giveSuccessors(ctx), s.retireGear(ctx), s.checkReturns(ctx)); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't check which network gear is gone", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Minute):
		}
	}
}

func (s *Server) retireGear(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT org_id FROM organizations WHERE gear_silent_weeks>0
		UNION SELECT org_id FROM infrastructure_devices WHERE retirement_question IS NOT NULL ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for organizations that retire gear: %w", err)
	}
	var problems []error
	for _, org := range orgs {
		preview, err := inventory.ReadClock(ctx, s.pool)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if preview.Doubt || !preview.Now.Equal(preview.Cutoff) || s.now().Sub(preview.Now).Abs() > clockTolerance {
			continue
		}
		ids, err := silence.Changes(ctx, s.pool, org, preview.Now, infrastructureService{s}.stuck(org, preview.Now))
		if err != nil {
			problems = append(problems, err)
			continue
		}
		// On a slow pass, release the locks and check a smaller group.
		// The rest will be considered again on the next pass.
		for len(ids) > 0 {
			err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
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
				if clock.Doubt || !clock.Now.Equal(clock.Cutoff) || t.at.Sub(clock.Now).Abs() > clockTolerance {
					return nil
				}
				t.at = clock.Cutoff
				return t.retire(ctx, ids)
			})
			if errors.Is(err, errCheckStale) && len(ids) > 1 {
				ids = ids[:len(ids)/2]
				continue
			}
			break
		}
		if err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// toldFor is for how long people know that a switch went out of service. If it does so once more until then, there's no second message.
const toldFor = 30 * 24 * time.Hour

var errCheckStale = errors.New("checking silent switches took too long")

// retire holds both advisory locks. Make the decision once before changing
// any assignment, including those of other members of the same outage.
func (t *tender) retire(ctx context.Context, only []string) error {
	gone, questions, err := silence.FinalChecks(ctx, t.tx, t.org, t.at, only, t.stuck(t.org, t.at))
	if err != nil {
		return err
	}
	// now() is fixed at BEGIN. If several waits added up, start with
	// fresh evidence on the next pass.
	var stale bool
	if err := t.tx.QueryRow(ctx, "SELECT clock_timestamp()-now()>interval '5 seconds'").Scan(&stale); err != nil {
		return err
	}
	if stale {
		return errCheckStale
	}
	ids := slices.Sorted(maps.Keys(questions))
	var reasons []string
	for _, id := range ids {
		reasons = append(reasons, questions[id])
	}
	if err := silence.SaveWarnings(ctx, t.tx, t.org, t.at, ids, reasons, only); err != nil {
		return err
	}
	if len(gone) == 0 {
		return nil
	}
	var eyes, devices, entries, names []string
	var days []int32
	bySite := map[string][]silence.Gone{}
	for _, d := range gone {
		devices = append(devices, d.ID)
		names = append(names, cutTo(d.Name, maxLogged))
		entries = append(entries, db.NewID())
		days = append(days, int32(d.Days)) //nolint:gosec // counts are SQL integers
		eyes = append(eyes, d.Eye)
		bySite[d.Site] = append(bySite[d.Site], d)
	}
	if err := t.keepLastReport(ctx, devices); err != nil {
		return err
	}
	rows, _ := t.tx.Query(ctx, `SELECT DISTINCT object_id FROM audit_log WHERE org_id=$1 AND at>$2 AND actor_kind='nobody' AND action='switch.out_of_service' AND object_kind='switch' AND object_id=ANY($3)`, t.org, t.at.Add(-toldFor), devices)
	lately, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking what went out of service lately: %w", err)
	}
	// displaced_at stays, as with a stop by a person: the address of that one is somebody else's by now, and what's known about it says
	// nothing about this one, also if somebody deletes it.
	tag, err := t.tx.Exec(ctx, `UPDATE infrastructure_devices d SET out_of_service_at=$2,retired_after=v.days,other_at=NULL,way_back=true,way_back_since=$2,unheard_since=NULL
		FROM unnest($3::text[],$4::int[]) v(id,days)
		WHERE d.org_id=$1 AND d.infrastructure_device_id=v.id AND d.out_of_service_at IS NULL`, t.org, t.at, devices, days)
	if err != nil {
		return fmt.Errorf("taking silent gear out of service: %w", err)
	}
	if tag.RowsAffected() != int64(len(gone)) {
		return errors.New("the assignment changed during the check")
	}
	if _, err := t.tx.Exec(ctx, `INSERT INTO audit_log (org_id,entry_id,at,actor_kind,actor_id,client,action,object_kind,object_id,object_name,details)
		SELECT $1,entry,$2,'nobody','','','switch.out_of_service','switch',id,name,jsonb_build_object('silent_days',days)
		FROM unnest($3::text[],$4::int[],$5::text[],$6::text[]) v(id,days,entry,name)`, t.org, t.at, devices, days, entries, names); err != nil {
		return fmt.Errorf("%w: %w", errNoLog, err)
	}
	if err := t.tellPollers(ctx, t.tx, t.org, eyes...); err != nil {
		return err
	}
	var events []*eventsv1.Event
	for _, site := range slices.Sorted(maps.Keys(bySite)) {
		// Whoever has heard of one lately knows it. It can have been back only because it had no way back.
		list := slices.DeleteFunc(bySite[site], func(d silence.Gone) bool { return slices.Contains(lately, d.ID) })
		if len(list) == 0 {
			continue
		}
		fewest := list[0].Days
		for _, d := range list[1:] {
			fewest = min(fewest, d.Days)
		}
		ev := &eventsv1.GearQuestion{Cause: "retired", SiteId: site, Network: list[0].SiteName,
			Total: uint32(len(list)), //nolint:gosec // bounded by the inventory
			Why:   fmt.Sprintf("after at least %d days without a sign", fewest),
		}
		for _, d := range list[:min(len(list), maxNamed)] {
			ev.Gear = append(ev.Gear, &eventsv1.GearQuestion_Gear{Address: d.Address, Name: d.Name})
		}
		events = append(events, &eventsv1.Event{OrgId: t.org, OccurredAt: timestamppb.New(t.at), Detail: &eventsv1.Event_GearQuestion{GearQuestion: ev}})
	}
	return server.Tell(ctx, t.tx, events)
}

func retirementWarning(why string) string {
	var reason string
	switch why {
	case silence.NoWayBack:
		return "It shows no sign any more, and stays in the list because Panoptes couldn't bring it back by itself."
	case silence.FellSilentTogether:
		reason = "several devices stopped answering together"
	case silence.NobodyNearby:
		reason = "nothing nearby confirms that the network is reachable"
	case silence.LoginWithheld:
		reason = "the eye can’t safely send the login"
	case silence.AddressAnswers:
		reason = "something else may be answering at this address"
	case silence.DiscardedAnswers:
		reason = "the eye had to discard some replies in its last sweep"
	case silence.NoSweep:
		reason = "nothing sweeps this address"
	case silence.NeverAnswered:
		reason = "there’s no earlier reply to this check"
	default:
		return ""
	}
	return "Panoptes can't tell whether it's gone, because " + reason + "."
}
