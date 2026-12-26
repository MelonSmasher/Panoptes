package results

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Cancel ends the look at a device that's going on or about to, and takes it out of the queue if it's due, in every
// address space. It reports whether there was anything. The worker hears of it when it asks what to leave alone, which
// is within about a minute. If it can't ask, it leaves everything alone after 75 seconds. The next look
// is a whole interval from now.
//
// Whatever ends a look for good, such as an exclusion, or a switch for a device or a range, needs none of this: a worker
// leaves those addresses alone as soon as it hears of that.
func Cancel(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, now time.Time) (bool, error) {
	fail := func(err error) (bool, error) {
		return false, fmt.Errorf("results: cancelling the look at device %s: %w", device, err)
	}
	jobs, err := tx.Exec(ctx, `UPDATE enrichment_jobs SET cancelled_at = $3 WHERE org_id = $1 AND device_id = $2 AND finished_at IS NULL AND cancelled_at IS NULL AND coalesce(lost_at, start_before) > $3`, org, device, now)
	if err != nil {
		return fail(err)
	}
	// Before the schedule, as everywhere. See blockState.
	rounds, err := tx.Exec(ctx, `UPDATE device_block_state SET manual_next_block = NULL WHERE org_id = $1 AND device_id = $2 AND manual_next_block IS NOT NULL`, org, device)
	if err != nil {
		return fail(err)
	}
	// What was asked for while a job was out would come right after it.
	next := `greatest($3::timestamptz, s.finished_at) + coalesce((SELECT e.every FROM enrichment_choices e WHERE e.org_id = $1 AND e.device_id = $2), $4::interval)`
	// A job that's lost is over with that, or else it would seem to be running again until then.
	asked, err := tx.Exec(ctx, `UPDATE enrichment_schedule s SET asked_at = NULL, reason = 'scheduled', due_at = CASE WHEN `+running+` THEN s.due_at ELSE `+next+` END,
			issued_at = CASE WHEN `+running+` THEN s.issued_at END, job_id = CASE WHEN `+running+` THEN s.job_id END
		WHERE s.org_id = $1 AND s.device_id = $2 AND (NOT `+running+` AND s.due_at <= $3 OR `+running+` AND s.asked_at > s.issued_at)`, org, device, now, usualEvery)
	if err != nil {
		return fail(err)
	}
	return jobs.RowsAffected()+asked.RowsAffected()+rounds.RowsAffected() > 0, nil
}

// running is an SQL condition: that the schedule's row s has a job that can still be done. One that's lost can't, and its
// device is due. $3 is now.
const running = `(` + issued + ` AND s.due_at > $3)`

// usualEvery is how often a device is looked at if nobody has said anything else. See Config.Every.
const usualEvery = 24 * time.Hour

// finishedCancelled notes the end of a job that somebody has cancelled before everything was tried. It counts neither as a
// look that was cut short nor as one that was refused, so there's no other one soon. See settle.
func (r *Results) finishedCancelled(ctx context.Context, tx pgx.Tx, org string, j *enrichv1.Job, end *runEnd) error {
	fail := func(err error) error { return fmt.Errorf("results: noting that a job was cancelled: %w", err) }
	if first, err := endJob(ctx, tx, org, j, outcomeCancelled, end.worker, end.at); err != nil {
		return fail(err)
	} else if !first {
		return nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE enrichment_schedule s SET finished_at = greatest($5::timestamptz, s.issued_at), refusals = '[]', silent = false, cancelled = NOT recalled.is,
			outcome = CASE WHEN recalled.is THEN 'cut_short' ELSE $6 END, -- nobody has cancelled that one: see recall
			reason = CASE WHEN s.asked_at > s.issued_at THEN s.reason ELSE 'scheduled' END,
			due_at = CASE WHEN s.asked_at > s.issued_at THEN $5::timestamptz
				ELSE $5::timestamptz + coalesce((SELECT e.every FROM enrichment_choices e WHERE e.org_id = $1 AND e.device_id = $2), $7::interval) END
		FROM (SELECT coalesce((SELECT recalled FROM enrichment_jobs WHERE org_id = $1 AND job_id = $4), false) AS is) recalled
		WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $4`,
		org, j.GetDeviceId(), j.GetAddressSpaceId(), j.GetJobId(), end.at, outcomeCancelled, r.cfg.Every); err != nil {
		return fail(err)
	}
	return nil
}

// outcomeCancelled is what's stored in place of a worker's outcome. The page says so, and not that it was too late or
// didn't get to every port.
const outcomeCancelled = "cancelled"
