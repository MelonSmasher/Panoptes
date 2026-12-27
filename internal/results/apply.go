package results

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/results/arrivals"
	"github.com/melonsmasher/panoptes/internal/results/commonports"
	"github.com/melonsmasher/panoptes/internal/vulns/learned"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// refusal is why a result can't be used, now or ever.
type refusal struct{ reason, detail string }

func (r *refusal) Error() string { return r.reason + ": " + r.detail }

// notAskedFor is why a result can't be used that says something its job didn't ask for.
const notAskedFor = "not_asked_for"

func refuse(reason, format string, args ...any) error {
	return &refusal{reason, fmt.Sprintf(format, args...)}
}

// sameDevice is an SQL condition: that the binding b belongs to the device that a service was
// found on, or to the one that this has been merged into.
func sameDevice(service string) string {
	return `(b.device_id = ` + service + `.device_id OR b.device_id = (SELECT a.new_device_id FROM device_aliases a
		WHERE a.org_id = ` + service + `.org_id AND a.old_device_id = ` + service + `.device_id))`
}

// holder is an SQL expression: the device that the service s belongs to.
const holder = `coalesce((SELECT b.device_id FROM bindings b
	WHERE b.org_id = s.org_id AND b.address_space_id = s.address_space_id AND b.ip = s.ip AND b.generation = s.generation AND b.device_id IS NOT NULL
	ORDER BY b.closed_at DESC NULLS FIRST LIMIT 1), s.device_id)`

// endedColumns is what a statement for end returns first.
const endedColumns = holder + ` AS holder, s.org_id, s.address_space_id, s.ip, s.transport, s.port, s.device_id, s.protocol, s.product, s.version,
	s.cpes, s.os, s.data, s.service, s.worker_id, s.first_seen, s.since, s.last_seen, s.own_looks`

// ended is a service that has ended: the endedColumns, when that was, and the reason.
type ended struct {
	Holder                     identity.DeviceID
	Org, Space                 string
	IP                         netip.Addr
	Transport                  string
	Port                       int32
	Device                     string
	Protocol, Product, Version string
	CPEs                       []string
	OS, Data                   string
	Service                    []byte
	Worker                     string
	FirstSeen, Since, LastSeen time.Time
	Own                        int
	At                         time.Time
	Reason                     string
}

// end moves services to the history. The statement deletes them, and returns their endedColumns,
// when they ended, and the reason.
func end(ctx context.Context, tx *inventory.Tx, sql string, args ...any) error {
	rows, _ := tx.Query(ctx, sql, args...)
	gone, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ended])
	if err != nil {
		return fmt.Errorf("results: ending services: %w", err)
	}
	batch := &pgx.Batch{}
	for _, e := range gone {
		s := &enrichv1.Service{}
		if err := proto.Unmarshal(e.Service, s); err != nil {
			return fmt.Errorf("results: reading a service that has ended: %w", err)
		}
		b, err := withoutWords(s)
		if err != nil {
			return err
		}
		batch.Queue(keep+` VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::timestamptz, greatest($15::timestamptz, $14), $16, $17) ON CONFLICT DO NOTHING`,
			e.Org, e.Space, e.IP, e.Transport, e.Port, e.Device, e.Protocol, e.Product, e.Version, e.Data, b, e.Worker, e.Since, e.LastSeen, e.At, e.Reason, e.Own)
		tx.Touch(e.Holder)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("results: keeping services that have ended: %w", err)
	}
	return snapshotMoved(ctx, tx, gone)
}

func needsPicturePermission(s *enrichv1.Service) bool {
	return s.GetProtocol() == "vnc" || s.GetProtocol() == "rtsp"
}

// withoutWords returns a service as the history keeps it. The words in its picture stay behind: they
// can be anything that was on a page, the picture itself goes, and nobody sees them there.
func withoutWords(s *enrichv1.Service) ([]byte, error) {
	if s.GetScreenshot() != nil && needsPicturePermission(s) {
		// Permission can be withdrawn even after the port has closed.
		s = proto.CloneOf(s)
		s.Screenshot = nil
	} else if s.GetScreenshot().GetOcrText() != "" {
		s = proto.CloneOf(s)
		s.Screenshot.OcrText = ""
	}
	b, err := proto.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("results: %w", err)
	}
	return b, nil
}

const keep = `INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version,
	data, service, worker_id, since, last_seen, ended_at, end_reason, own_looks)`

// carryOver gives services the generation that their address has now, if it's still, or again,
// the same device's. A space and address limit it to one address.
func carryOver(ctx context.Context, tx *inventory.Tx, org identity.OrgID, space string, ip *netip.Addr) error {
	rows, _ := tx.Query(ctx, `
		UPDATE active_services s SET generation = b.generation FROM bindings b
		WHERE s.org_id = $1 AND ($3::inet IS NULL OR s.address_space_id = $2 AND s.ip = $3)
			AND b.org_id = s.org_id AND b.address_space_id = s.address_space_id AND b.ip = s.ip AND b.closed_at IS NULL AND NOT b.contested
			AND b.generation <> s.generation AND `+sameDevice("s")+`
		RETURNING b.device_id`, org, space, ip)
	devices, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return fmt.Errorf("results: carrying services over: %w", err)
	}
	for _, d := range devices {
		tx.Touch(d)
	}
	return nil
}

// apply puts a result into the database. received is when the bus took it. The error is a
// refusal if the result can't be used.
func (r *Results) apply(ctx context.Context, res *contract.Result, received time.Time) error {
	org := identity.OrgID(res.OrgID)
	if res.GetRunId() == "" {
		return refuse("malformed", "it doesn't say which run of the job it's from")
	}
	return r.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
		a, completed, err := r.newApplier(ctx, tx, res, received)
		if err != nil {
			return err
		}
		if err := contract.CheckAnswers(a.job, res.Result); err != nil {
			return refuse(notAskedFor, "%v", err)
		}
		have, err := loadRun(ctx, tx, org, res.GetJobId(), res.GetRunId())
		if err != nil {
			return err
		}
		have.delivery = int32(res.GetDelivery()) //nolint:gosec // CheckResult has a limit
		if a.block {
			have.isBlock = true
			have.takesBlock(res.Result)
			if res.GetBlockCoveredTo() > have.blockCoveredTo {
				have.blockCoveredTo = res.GetBlockCoveredTo()
			}
			have.blockTakesEverything = have.blockTakesEverything || res.GetBlockTakesEverything()
			have.blockUnchecked = have.blockUnchecked || res.GetBlockUnchecked()
			have.blockStopped = have.blockStopped || res.GetBlockStopped()
		}
		if slices.Contains(have.parts, int64(res.GetPart())) {
			return nil // it came a second time
		}
		if !have.fits(res) {
			return refuse("malformed", "part %d doesn't fit to the others of its run", res.GetPart())
		}
		// Lock all the job's addresses in order before lockBlockStateIf locks the
		// device (via deletion.Held) and before any target, page or silence check.
		var ips []netip.Addr
		for _, target := range contract.Targets(a.job) {
			if ip, ok := contract.Addr(target.GetIp()); ok {
				ips = append(ips, ip)
			}
		}
		if len(ips) > 0 {
			if _, err := a.Exec(ctx, `SELECT FROM addresses WHERE org_id=$1 AND address_space_id=$2 AND ip=ANY($3) ORDER BY ip FOR UPDATE`, a.org, a.space, ips); err != nil {
				return err
			}
		}
		// Whoever writes the sites of web servers locks their devices first, all at once.
		sites := slices.ContainsFunc(res.GetTargets(), func(t *enrichv1.TargetResult) bool { return len(t.GetSites()) > 0 })
		if !sites && slices.ContainsFunc(ips, a.tooFewNames) {
			if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM web_sites WHERE org_id = $1 AND address_space_id = $2 AND ip = ANY ($3) AND (like_address OR like_unknown) AND gone_at IS NULL)`, a.org, a.space, ips).Scan(&sites); err != nil {
				return fmt.Errorf("results: looking for names without a site: %w", err)
			}
		}
		if a.names = sites; len(ips) > 0 && sites {
			if _, err := a.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id IN (SELECT device_id FROM bindings WHERE org_id = $1 AND address_space_id = $2 AND ip = ANY ($3) AND closed_at IS NULL)
				ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, a.org, a.space, ips); err != nil {
				return fmt.Errorf("results: locking the devices with sites: %w", err)
			}
		}
		if err := lockBlockStateIf(ctx, a); err != nil {
			return err
		}
		targets := slices.SortedFunc(slices.Values(res.GetTargets()), func(x, y *enrichv1.TargetResult) int { return bytes.Compare(x.GetIp(), y.GetIp()) })
		for _, t := range targets {
			if err := a.target(ctx, t, have); err != nil {
				return err
			}
			have.hears(t)
		}
		have.blockLost = have.blockLost || a.block && len(targets) > 0 && !a.used && have.looked
		have.used, have.looks = have.used || a.used, res.GetLooks()
		if err := r.noteAtOnce(ctx, a, have, res); err != nil {
			return err
		}
		have.parts = append(have.parts, int64(res.GetPart()))
		if res.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			have.end = &runEnd{int64(res.GetPart()) + 1, res.GetOutcome(), res.WorkerID, a.when(res.SentAt), res.GetGivenBack()}
		}
		if err := have.save(ctx, tx); err != nil {
			return err
		}
		if err := r.settle(ctx, a, have, completed, res.Result); err != nil {
			return err
		}
		// A change of reachability writes the schedule. Wait until all
		// targets and pages have locked their addresses and devices, as
		// Configure holds the device before it changes the schedule.
		for _, t := range targets {
			if err := a.noteReachability(ctx, t); err != nil {
				return err
			}
		}
		return nil
	})
}

// settle ends a job if everything that one of its runs has to say is there. completed says whether
// another run has ended it already.
func (r *Results) settle(ctx context.Context, a *applier, have *run, completed bool, res *enrichv1.Result) error {
	if have.end == nil || int64(len(have.parts)) < have.end.parts {
		return nil // there's more to come, and it may be about what the end depends on
	}
	if have.end.back && (!have.isBlock || !have.stopped && have.blockEndedBy == 0) {
		// The worker was stopped, and somebody does the job again in a moment. So it hasn't ended, and as a look it
		// counts for nothing: a first look goes on being the first one.
		if have.isBlock && a.job.GetBlock() != nil {
			// But nobody does its block again. So what the worker has finished of that counts now, and the next one goes on after it.
			_, _, err := r.takeBlockIn(ctx, a, have)
			return err
		}
		return nil
	}
	if have.isBlock {
		return r.settleBlock(ctx, a, have)
	}
	if a.job.GetBlock() != nil && have.end.outcome == enrichv1.JobOutcome_JOB_OUTCOME_REFUSED && !have.looked {
		// If only the block was missing when the job was given out again, and the worker refused all of it, because it was too late, say, then
		// nobody says anything about the block any more.
		if done, kept, err := a.blockDone(ctx); err != nil {
			return err
		} else if kept && !done {
			return r.settleBlock(ctx, a, have)
		}
	}
	outcome := have.end.outcome
	switch {
	case have.spoiled:
		if outcome == enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
			outcome = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
		}
	case have.looked && !have.used && outcome == enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE:
		// None of the addresses was the device's any more when the results came. So nothing is known of it, and
		// that mustn't look like a device with nothing open.
		outcome = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
	case !have.looked && len(have.refusals) > 0:
		// Older workers call that complete. But nobody has looked at anything.
		outcome = enrichv1.JobOutcome_JOB_OUTCOME_REFUSED
	}
	complete := outcome == enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE
	// This is the one place where it's decided what a cancelled job comes to. Unless everything had been tried by then, it
	// was cancelled, and counts for nothing else. If it had, what it says is true, and it's a look like any other, except
	// that nobody is held to it: no port counts as silent because of it.
	answered := have.used && have.answered && !a.deleted
	var gone map[string]bool
	if answered {
		var err error
		if gone, err = a.holdAnswering(ctx); err != nil {
			return err
		}
	}
	if a.cancelled && !complete {
		if err := r.finishedCancelled(ctx, a.Tx, string(a.org), a.job, have.end); err != nil || !answered {
			return err
		}
		return a.refreshLast(ctx, gone)
	}
	if a.cancelled {
		// It had tried everything before it heard that it was taken back. Then nobody has cancelled anything, and nobody needs another look.
		var recalled bool
		err := a.QueryRow(ctx, `WITH j AS (SELECT job_id, cancelled_at FROM enrichment_jobs WHERE org_id = $1 AND job_id = $2 AND recalled),
				calm AS (UPDATE enrichment_schedule s SET asked_at = NULL FROM j WHERE s.org_id = $1 AND s.device_id = $3 AND s.address_space_id = $4 AND s.job_id = j.job_id AND s.asked_at = j.cancelled_at)
			SELECT EXISTS (SELECT 1 FROM j)`, a.org, a.job.GetJobId(), a.job.GetDeviceId(), a.space).Scan(&recalled)
		if err != nil {
			return fmt.Errorf("results: finding out whether a job was taken back: %w", err)
		}
		a.cancelled = !recalled
	}
	if complete {
		if err := a.lockPages(ctx, have.pages); err != nil {
			return err
		}
	}
	short, err := r.finished(ctx, a.Tx, string(a.org), a.job, outcome, have, a.cancelled)
	if err != nil {
		return fmt.Errorf("results: finishing the job: %w", err)
	}
	// Three ordinary scans in a row where the device stopped answering pause whole blocks until a person decides.
	if on, err := have.stopped, error(nil); on {
		if on, err = WholeBlocksEnabled(ctx, a.Tx, a.org); err == nil && on {
			on, err = inTrial(ctx, a.Tx, string(a.org), a.job.GetDeviceId())
		}
		if err != nil {
			return err
		}
		var stoppedLooks int
		if err := a.QueryRow(ctx, `SELECT coalesce(stopped_looks, 0) FROM enrichment_schedule WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`,
			a.org, a.job.GetDeviceId(), a.space).Scan(&stoppedLooks); on && !a.deleted && err == nil && stoppedLooks >= stoppedLooksLimit {
			if _, err := a.Exec(ctx, `INSERT INTO device_block_state AS s (org_id, device_id, address_space_id, blocked_off, blocked_reason, off_at)
				VALUES ($1, $2, $3, true, 'stopped_answering', $4)
				ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET blocked_off = true, blocked_reason = 'stopped_answering', manual_next_block = NULL,
					off_at = CASE WHEN s.blocked_off AND s.blocked_reason = 'stopped_answering' THEN coalesce(s.off_at, $4) ELSE $4 END`,
				a.org, a.job.GetDeviceId(), a.space, have.end.at); err != nil {
				return fmt.Errorf("results: pausing whole blocks after stopped scans: %w", err)
			}
		}
	}
	if tracks, err := a.tracksBlocks(ctx); err != nil {
		return err
	} else if tracks && !a.deleted && outcome != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		if err := a.scannedForBlocks(ctx, have, complete); err != nil {
			return err
		}
	}
	if !a.cancelled {
		if err := a.lookSoon(ctx, have.end.at); err != nil {
			return err
		}
	}
	if complete || short >= enoughShort {
		if err := a.lookedAt(ctx, have.end.at, complete); err != nil {
			return err
		}
	}
	if complete && !completed && !a.cancelled { // or else it has been counted
		if err := a.countSilence(ctx, have.end.at); err != nil {
			return err
		}
	}
	if answered {
		keep := a.refreshLast
		if complete && !a.cancelled {
			keep = func(ctx context.Context, gone map[string]bool) error { return a.keepLast(ctx, have.end.at, gone) }
		}
		if err := keep(ctx, gone); err != nil {
			return err
		}
	}
	if complete {
		if err := a.finishPages(ctx, have.pages); err != nil {
			return err
		}
	}
	// The block comes only after a first phase that went well, and then it's all still one job. By now it's known when the
	// next ordinary scan is due.
	if b := a.job.GetBlock(); b != nil && !b.GetOnly() && complete && !have.stopped && !a.cancelled {
		// Whether there is one, the worker decides, since it may find another address. If there's none, it says so, and that ends the job.
		return a.keepForBlock(ctx)
	}
	return nil
}

// enoughShort is how many looks in a row that were cut short are as good as a complete one. With some
// devices, there's never any other, and they'd stay new for ever.
const enoughShort = 2

// noteAtOnce takes in what mustn't wait for the rest of the job, because that may never come.
func (r *Results) noteAtOnce(ctx context.Context, a *applier, have *run, res *contract.Result) error {
	if a.block {
		return r.noteTrouble(ctx, a, have, res.Result, a.when(res.SentAt))
	}
	if !have.stopped || a.deleted {
		return nil
	}
	if tracks, err := a.tracksBlocks(ctx); err != nil || !tracks {
		return err
	}
	// The scan before this one doesn't say any more that the device is well.
	if _, err := a.Exec(ctx, `UPDATE device_block_state SET scanned_at = NULL WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, a.org, a.job.GetDeviceId(), a.space); err != nil {
		return fmt.Errorf("results: noting that a device has stopped answering: %w", err)
	}
	return nil
}

// skip counts a part that can't be used as arrived, so that its job can end.
func (r *Results) skip(ctx context.Context, res *contract.Result, received time.Time) error {
	org := identity.OrgID(res.OrgID)
	return r.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
		a, completed, err := r.newApplier(ctx, tx, res, received)
		if err != nil {
			return err
		}
		have, err := loadRun(ctx, tx, org, res.GetJobId(), res.GetRunId())
		if err != nil {
			return err
		}
		have.delivery = int32(res.GetDelivery()) //nolint:gosec // CheckResult has a limit
		if slices.Contains(have.parts, int64(res.GetPart())) || !have.fits(res) {
			return nil
		}
		have.isBlock = have.isBlock || a.block
		if a.block {
			have.takesBlock(res.Result)
		}
		if err := lockBlockStateIf(ctx, a); err != nil {
			return err
		}
		// The part is no good, but nobody makes up that a device has stopped answering.
		have.stopped = have.stopped || have.isBlock && slices.ContainsFunc(res.GetTargets(), (*enrichv1.TargetResult).GetStoppedAnswering)
		if err := r.noteAtOnce(ctx, a, have, res); err != nil {
			return err
		}
		have.parts, have.spoiled = append(have.parts, int64(res.GetPart())), true
		if res.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			have.end = &runEnd{int64(res.GetPart()) + 1, res.GetOutcome(), res.WorkerID, a.when(res.SentAt), res.GetGivenBack()}
		}
		if err := have.save(ctx, tx); err != nil {
			return err
		}
		return r.settle(ctx, a, have, completed, res.Result)
	})
}

// newApplier returns what applies a result, and whether its job is complete already. It locks the job,
// so that the results of one take turns. The error is a refusal if the worker has no business here.
func (r *Results) newApplier(ctx context.Context, tx *inventory.Tx, res *contract.Result, received time.Time) (a *applier, completed bool, err error) {
	job, completed, cancelled, err := findJob(ctx, tx, res, " FOR UPDATE")
	if err != nil {
		return nil, false, err
	}
	// The bus counts how often it gives out a job, so that's the order of its runs. Without that, it's the order of
	// their IDs, in which one worker starts them. Times aren't good for it: when brings them all into the same few
	// seconds. A run that hasn't looked at anything, such as one that was refused, says nothing that's newer.
	var overtaken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM enrichment_runs WHERE org_id = $1 AND job_id = $2 AND run_id <> $3 AND looked AND is_block = $5
			AND CASE WHEN delivery > 0 AND $4 > 0 AND delivery <> $4 THEN delivery > $4 ELSE run_id > $3 COLLATE "C" END)`,
		res.OrgID, res.GetJobId(), res.GetRunId(), int32(res.GetDelivery()), res.GetBlock() || job.GetBlock().GetOnly()).Scan(&overtaken); err != nil { //nolint:gosec // CheckResult has a limit
		return nil, false, fmt.Errorf("results: looking for later runs of a job: %w", err)
	}
	return &applier{
		screensOn: r.cfg.Screens, camerasOn: r.cfg.Cameras,
		overtaken: overtaken, cancelled: cancelled, block: res.GetBlock() || job.GetBlock().GetOnly(), // older workers don't say so if they refuse one
		Tx: tx, org: identity.OrgID(res.OrgID), space: res.AddressSpaceID, worker: res.WorkerID, job: job, received: received,
		issued: job.GetIssuedAt().AsTime(), warning: r.cfg.CertWarning, never: r.cfg.Never,
	}, completed, nil
}

// check returns a refusal if a result can't be used, before anything of it is. It takes no locks, so
// apply has to look again.
func (r *Results) check(ctx context.Context, res *contract.Result) error {
	if res.GetRunId() == "" {
		return refuse("malformed", "it doesn't say which run of the job it's from")
	}
	job, _, _, err := findJob(ctx, r.pool, res, "")
	if err != nil {
		return err
	}
	if err := contract.CheckAnswers(job, res.Result); err != nil {
		return refuse(notAskedFor, "%v", err)
	}
	return nil
}

// findJob returns the job that a result is about, and whether it's complete already. The error is a
// refusal if the worker has no business here. lock is what the statement ends with.
func findJob(ctx context.Context, q db.Querier, res *contract.Result, lock string) (job *enrichv1.Job, completed, cancelled bool, err error) {
	var assigned bool
	if err := q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM worker_address_spaces WHERE org_id = $1 AND worker_id = $2 AND address_space_id = $3)
			AND EXISTS (SELECT 1 FROM worker_keys WHERE org_id = $1 AND worker_id = $2 AND revoked_at IS NULL)`,
		res.OrgID, res.WorkerID, res.AddressSpaceID).Scan(&assigned); err != nil {
		return nil, false, false, fmt.Errorf("results: checking the worker: %w", err)
	}
	if !assigned {
		return nil, false, false, refuse("unassigned", "worker %s isn't for the address space %s", res.WorkerID, res.AddressSpaceID)
	}
	var stored []byte
	err = q.QueryRow(ctx, `SELECT job, coalesce(outcome = 'complete', false) OR phase1_done, cancelled_at IS NOT NULL FROM enrichment_jobs
		WHERE org_id = $1 AND job_id = $2 AND address_space_id = $3`+lock, res.OrgID, res.GetJobId(), res.AddressSpaceID).Scan(&stored, &completed, &cancelled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, false, refuse("unknown_job", "there's no job %s in the address space %s", res.GetJobId(), res.AddressSpaceID)
	}
	if err != nil {
		return nil, false, false, fmt.Errorf("results: finding the job: %w", err)
	}
	job = &enrichv1.Job{}
	if err := proto.Unmarshal(stored, job); err != nil {
		return nil, false, false, fmt.Errorf("results: reading the job: %w", err)
	}
	return job, completed, cancelled, nil
}

// run is what has arrived of one run of a job. The lock on the job is for this too.
type run struct {
	pages   []pageLook
	org     identity.OrgID
	job, id string
	parts   []int64 // the ones that have been applied
	spoiled bool    // one of them couldn't be used
	// looked says that the worker got to try an address, and answered that one of them did. refusals are those that
	// it left alone.
	looked, answered bool
	refusals         []Refusal
	// used says that one of the addresses still was the device's when what was found there arrived.
	used bool
	// stopped says that the host stopped answering at one of them.
	stopped bool
	// delivery is how often the bus had given out the job by then, or 0 if the worker doesn't say.
	delivery int32
	// looks are the ones that the worker has begun. It's only set with the last part, and nil if the worker doesn't say.
	looks *enrichv1.Looks
	// Whole-block run state.
	isBlock              bool
	blockCoveredTo       uint32
	blockTakesEverything bool
	blockUnchecked       bool
	blockStopped         bool
	// The address that it was for, the port of a machine or a printer that ended it, and how far it got if nothing answered.
	blockIP      *netip.Addr
	blockEndedBy uint32
	blockTriedTo uint32
	// blockLost says that the address wasn't the device's any more when one of the parts came.
	blockLost bool
	// troubleNoted says that it's written down that the device stopped answering. See noteTrouble.
	troubleNoted bool
	end          *runEnd // nil: it isn't there yet
}

// runEnd is what the last part of a run says.
type runEnd struct {
	parts   int64 // how many there are, with the last one
	outcome enrichv1.JobOutcome
	worker  string
	at      time.Time
	// back says that the worker gave the job back, because it was stopped.
	back bool
}

// fits reports whether a part can be one of this run: there's one end, and nothing comes after it.
func (r *run) fits(res *contract.Result) bool {
	part := int64(res.GetPart())
	if r.end != nil {
		return res.GetOutcome() == enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED && part < r.end.parts
	}
	return res.GetOutcome() == enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED || !slices.ContainsFunc(r.parts, func(p int64) bool { return p > part })
}

// takesBlock takes in what a part says about its block as a whole.
func (r *run) takesBlock(res *enrichv1.Result) {
	r.blockEndedBy = max(r.blockEndedBy, res.GetBlockEndedByPort())
	r.blockTriedTo = max(r.blockTriedTo, res.GetBlockTriedTo())
	at := res.GetBlockIp()
	if len(at) == 0 && len(res.GetTargets()) > 0 {
		at = res.GetTargets()[0].GetIp()
	}
	if ip, ok := contract.Addr(at); ok && r.blockIP == nil {
		ip = ip.Unmap()
		r.blockIP = &ip
	}
}

// hears takes in what a part says about one address.
func (r *run) hears(t *enrichv1.TargetResult) {
	why, refused := refusals[t.GetRefusal()]
	if t.GetRefusal() == enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED {
		r.looked, r.answered, r.stopped = true, r.answered || t.GetResponded(), r.stopped || t.GetStoppedAnswering()
		return
	}
	if !refused {
		why = RefusedOther // a newer worker knows more reasons
	}
	ip, _ := contract.Addr(t.GetIp())
	r.refusals = append(r.refusals, Refusal{ip, why})
}

func loadRun(ctx context.Context, tx pgx.Tx, org identity.OrgID, job, id string) (*run, error) {
	r := &run{org: org, job: job, id: id}
	var back bool
	var parts *int64
	var outcome *int32
	var worker *string
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT parts, spoiled, looked, answered, refusals, used, given_back, stopped, expected, outcome, worker_id, ended_at, pages, is_block, block_covered_to, block_takes_everything, block_unchecked, block_stopped, block_ip, block_ended_by, block_tried_to, block_lost, trouble_noted FROM enrichment_runs WHERE org_id = $1 AND job_id = $2 AND run_id = $3`,
		org, job, id).Scan(&r.parts, &r.spoiled, &r.looked, &r.answered, &r.refusals, &r.used, &back, &r.stopped, &parts, &outcome, &worker, &at, &r.pages, &r.isBlock, &r.blockCoveredTo, &r.blockTakesEverything, &r.blockUnchecked, &r.blockStopped, &r.blockIP, &r.blockEndedBy, &r.blockTriedTo, &r.blockLost, &r.troubleNoted)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("results: reading what has arrived of a job: %w", err)
	}
	if parts != nil && outcome != nil && worker != nil && at != nil {
		r.end = &runEnd{*parts, enrichv1.JobOutcome(*outcome), *worker, *at, back}
	}
	return r, nil
}

func (r *run) save(ctx context.Context, tx pgx.Tx) error {
	pending := r.pages
	if r.end != nil && int64(len(r.parts)) == r.end.parts {
		pending = nil
	}
	var parts *int64
	var outcome *int32
	var worker *string
	var at *time.Time
	if r.end != nil {
		n := int32(r.end.outcome)
		parts, outcome, worker, at = &r.end.parts, &n, &r.end.worker, &r.end.at
	}
	var screens, cameras []uint32 // NULL is that nobody knows
	if r.looks != nil {
		screens, cameras = append([]uint32{}, r.looks.GetScreens()...), append([]uint32{}, r.looks.GetCameras()...)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO enrichment_runs (org_id, job_id, run_id, parts, spoiled, expected, outcome, worker_id, ended_at, looked, answered, refusals, used, given_back, stopped, delivery, pages, is_block, block_covered_to, block_takes_everything, block_unchecked, block_stopped, block_ip, block_ended_by, block_tried_to, block_lost, trouble_noted, begun_screens, begun_cameras)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29)
		ON CONFLICT (org_id, job_id, run_id) DO UPDATE SET parts = EXCLUDED.parts, spoiled = EXCLUDED.spoiled, expected = EXCLUDED.expected, outcome = EXCLUDED.outcome,
			worker_id = EXCLUDED.worker_id, ended_at = EXCLUDED.ended_at, looked = EXCLUDED.looked, answered = EXCLUDED.answered, refusals = EXCLUDED.refusals, used = EXCLUDED.used, given_back = EXCLUDED.given_back, stopped = EXCLUDED.stopped, pages = EXCLUDED.pages,
			is_block = EXCLUDED.is_block, block_covered_to = greatest(enrichment_runs.block_covered_to, EXCLUDED.block_covered_to),
			block_takes_everything = enrichment_runs.block_takes_everything OR EXCLUDED.block_takes_everything,
			block_unchecked = enrichment_runs.block_unchecked OR EXCLUDED.block_unchecked,
			block_stopped = enrichment_runs.block_stopped OR EXCLUDED.block_stopped,
			block_ip = EXCLUDED.block_ip, block_ended_by = EXCLUDED.block_ended_by, block_tried_to = EXCLUDED.block_tried_to, block_lost = EXCLUDED.block_lost, trouble_noted = EXCLUDED.trouble_noted,
			begun_screens = coalesce(EXCLUDED.begun_screens, enrichment_runs.begun_screens), begun_cameras = coalesce(EXCLUDED.begun_cameras, enrichment_runs.begun_cameras)`,
		r.org, r.job, r.id, r.parts, r.spoiled, parts, outcome, worker, at, r.looked, r.answered, append([]Refusal{}, r.refusals...), r.used, r.end != nil && r.end.back, r.stopped, r.delivery, pending, r.isBlock, r.blockCoveredTo, r.blockTakesEverything, r.blockUnchecked, r.blockStopped, r.blockIP, r.blockEndedBy, r.blockTriedTo, r.blockLost, r.troubleNoted, screens, cameras); err != nil {
		return fmt.Errorf("results: noting what has arrived of a job: %w", err)
	}
	return nil
}

// applier applies one result.
type applier struct {
	*inventory.Tx
	org              identity.OrgID
	space, worker    string
	job              *enrichv1.Job
	issued, received time.Time
	warning          time.Duration  // how long before a certificate expires people hear of it
	never            []netip.Prefix // what this installation never scans
	// block says that this result is from the whole-block phase of a job.
	block bool
	// tracks says that this ordinary job says something about blocks. Nil until somebody asks. deleted says that somebody has deleted the device.
	tracks  *bool
	deleted bool
	// overtaken says that something of a later run of the job is there already. What this one says about what
	// answers in place of the device is out of date.
	screensOn, camerasOn bool
	overtaken            bool
	// cancelled says that somebody has cancelled the job.
	cancelled bool
	// vouched are the ports of the device in question that people have said are its own.
	vouched []OwnPort
	// names says that there are names of web servers to keep or to forget, and that their devices are locked.
	names bool
	// used says that one of the addresses so far still is whose it was when the job was issued.
	used bool
	// sent are the events about services so far.
	sent []*eventsv1.Event
	// common are the ports that are nothing special where the device is. Nil until somebody asks.
	common *commonports.Ports
	// nets are the known networks. Nil until somebody asks.
	nets *networks
}

// when brings a time that the worker gave into the time that it can only have been in: after the
// job was issued, and before its result arrived. The worker's clock may be wrong.
func (a *applier) when(t time.Time) time.Time {
	if t.After(a.received) {
		t = a.received
	}
	if t.Before(a.issued) {
		t = a.issued
	}
	return t
}

var eventTransports = map[string]eventsv1.Transport{"tcp": eventsv1.Transport_TRANSPORT_TCP, "udp": eventsv1.Transport_TRANSPORT_UDP}

// place is a port on an address.
type place struct {
	transport string
	port      uint32
}

func transportName(t enrichv1.Transport) string {
	if t == enrichv1.Transport_TRANSPORT_UDP {
		return "udp"
	}
	return "tcp"
}

// row is a service as it's stored.
type row struct {
	place
	service                *enrichv1.Service
	first, since, lastSeen time.Time
	kept                   int // how many looks in a row have found out less than this
	// worker is the one that saw it last. own is how many looks found that nothing else answers there.
	worker string
	own    int
}

func (a *applier) noteReachability(ctx context.Context, t *enrichv1.TargetResult) error {
	near := slices.ContainsFunc(a.job.GetNearTargets(), func(n *enrichv1.Target) bool { return bytes.Equal(n.GetIp(), t.GetIp()) })
	far := t.GetRefusal() == enrichv1.TargetRefusal_TARGET_REFUSAL_TOO_FAR
	if near && (far || t.GetResponded()) {
		if _, err := a.Exec(ctx, `UPDATE enrichment_schedule SET too_far_at = CASE WHEN $4 THEN $5::timestamptz END
			WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND (too_far_at IS NOT NULL) <> $4`, a.org, a.job.GetDeviceId(), a.space, far, a.issued); err != nil {
			return fmt.Errorf("results: noting whether a worker is on the same network: %w", err)
		}
	}
	return nil
}

// target applies what a result says about one address, if that still is what it was when the job
// was issued.
func (a *applier) target(ctx context.Context, t *enrichv1.TargetResult, run *run) error {
	if t.GetRefusal() != enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED {
		return nil
	}
	ip, _ := contract.Addr(t.GetIp())
	// The address first, as ingest does it. While this has the lock, nobody changes who has it.
	if _, err := a.Exec(ctx, `SELECT FROM addresses WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 FOR UPDATE`, a.org, a.space, ip); err != nil {
		return fmt.Errorf("results: locking an address: %w", err)
	}
	if err := a.noteAsked(ctx, ip, t); err != nil {
		return err
	}
	var device identity.DeviceID
	err := a.QueryRow(ctx, `
		SELECT device_id FROM bindings WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND closed_at IS NULL
			AND generation = $4 AND NOT contested AND device_id IS NOT NULL`, a.org, a.space, ip, t.GetGeneration()).Scan(&device)
	if errors.Is(err, pgx.ErrNoRows) {
		return a.looksAnyway(ctx, ip, t) // it's someone else's now, or nobody's, or that of several at once
	}
	if err != nil {
		return fmt.Errorf("results: finding out whose an address is: %w", err)
	}
	if err := a.checkPictures(ctx, device, t); err != nil {
		return err
	}
	a.used = true
	if err := carryOver(ctx, a.Tx, a.org, a.space, &ip); err != nil {
		return err
	}
	// Clear denied pictures before loading services, including newer observations and other IPs.
	if err := a.screens(ctx, ip, device, t); err != nil {
		return err
	}
	if err := a.cameras(ctx, device, t); err != nil {
		return err
	}
	finished := a.when(t.GetFinishedAt().AsTime())
	var seen earlier
	if a.block {
		// Whole-block results must never fall to the job_issued_at check or mutate enriched_addresses.
		seen = earlier{newest: true}
		var first *time.Time
		if err := a.QueryRow(ctx, `SELECT first_looked_at FROM enriched_addresses WHERE org_id = $1 AND address_space_id = $2 AND ip = $3`,
			a.org, a.space, ip).Scan(&first); err == nil && first != nil {
			seen.first = *first
		}
	} else {
		seen, err = a.note(ctx, ip, device, t, finished)
		if err != nil || !seen.newest {
			return err
		}
	}
	if len(t.GetStandIns()) > 0 {
		// Somebody can have said that since the job was issued.
		if a.vouched, err = OwnPorts(ctx, a.Tx, a.org, device); err != nil {
			return err
		}
	}
	have, err := a.load(ctx, ip, t, device, &seen)
	if err != nil {
		return err
	}
	stood, elsewhere, err := a.stood(ctx, ip)
	if err != nil {
		return err
	}
	if err := a.standIns(ctx, ip, device, t, have); err != nil {
		return err
	}
	asked, err := a.triedBefore(ctx, ip, device, seen)
	if err != nil {
		return err
	}
	closedSince, err := a.closedSince(ctx, ip, a.when(t.GetStartedAt().AsTime()))
	if err != nil {
		return err
	}
	arrived, scanned, err := newcomer(ctx, a.Tx, a.org, device)
	if err != nil {
		return err
	}
	// had says of a database whether the device has one on that port already, at whatever address. hidden says that
	// something else has answered on the port until now, so that nobody knows how long the device has had it.
	event := func(at time.Time, had, hidden bool, detail func(*eventsv1.Event)) {
		id := string(device)
		ev := &eventsv1.Event{OccurredAt: timestamppb.New(at), DeviceId: &id, Baseline: hidden || seen.first.IsZero() || !at.After(seen.first)}
		detail(ev)
		if ev.GetBaseline() {
			// Somebody has put a new device on a network that's known, or a known one has another
			// address. All of its ports would be a lot of alerts, but a database that's open to anyone
			// can't wait for a digest.
			if _, urgent := ev.GetDetail().(*eventsv1.Event_ServiceDatabaseOpen); urgent && (arrived || scanned) && !had {
				ev.Baseline = false
			}
			ev.FirstScan = ev.GetBaseline() && arrived && !scanned
		}
		a.sent = append(a.sent, ev)
		a.Event(ev)
	}
	open := map[place]bool{}
	over := map[place]bool{} // where nothing else answers any more
	for _, s := range t.GetServices() {
		p, at := place{transportName(s.GetTransport()), s.GetPort()}, a.when(s.GetObservedAt().AsTime())
		open[p] = true
		everywhere := place{transport: p.transport} // what a port without words stands for
		hidden := stood[p] || stood[everywhere] && contract.Wordless(s)
		if !s.GetCompared() { // it may be what another worker knows better
			hidden = hidden || elsewhere[p] || elsewhere[everywhere] && contract.Wordless(s)
		}
		if contract.Wordless(s) && !takesEverything(t) {
			over[everywhere] = true
		}
		compared := s.GetCompared()
		if compared { // it's about this look, and not about the service
			s = proto.CloneOf(s)
			s.Compared = false
		}
		if len(s.GetAbout()) > 0 {
			s = proto.CloneOf(s)
			for _, told := range s.GetAbout() {
				told.ObservedAt = timestamppb.New(a.when(told.GetObservedAt().AsTime()))
			}
		}
		old, known := have[p]
		if !known && !closedSince[p].Before(at) {
			continue // it was closed after this, and the result is late
		}
		if !known && a.overtaken && hidden {
			continue // a later run knows better
		}
		if known && at.Before(old.lastSeen) {
			continue // there's something newer
		}
		var before *enrichv1.Service
		kept := 0
		if known {
			before = old.service
			// One look can come in two parts, and still is one. The database keeps microseconds.
			sameLook := at.Truncate(time.Microsecond).Equal(old.lastSeen)
			unasked := nobodyNamed(a.job, ip, before, s) && (old.kept < unaskedLooks || sameLook)
			if saysLess(before, s) && (old.kept == 0 || sameLook) || unasked {
				if kept = 1; unasked && !sameLook {
					kept = old.kept + 1
				} else if unasked {
					kept = max(old.kept, 1)
				}
				// It's open, and most likely the same.
				picture := s.GetScreenshot()
				sameProtocol := before.GetProtocol() == s.GetProtocol()
				s = proto.CloneOf(before)
				s.ObservedAt = timestamppb.New(at)
				if sameProtocol && picture != nil {
					s.Screenshot = picture
				}
			}
		}
		var was past
		if openDatabase(s) != "" && openDatabase(before) == "" || vague(before) && (s.GetSsl().GetCert() != nil || s.GetSsh() != nil) {
			if was, err = a.past(ctx, device, ip, p); err != nil {
				return err
			}
		}
		// If nobody could tell what's on the port last time, it's the same database if it has been
		// recognized since the port opened, or if the port has been there since the first look and the
		// device has that database at another address too.
		again := vague(before) && (was.here || was.had && !old.first.After(seen.first))
		if known {
			was.fill(before, old.lastSeen)
		}
		untold, err := a.settled(ctx, ip, p)
		if err != nil {
			return err
		}
		quiet := untold && !known                                             // it was closed for a moment, and nobody has heard of that
		if !quiet && !known && !seen.first.IsZero() && at.After(seen.first) { // or else it's part of the first look
			if quiet, err = a.nothingNew(ctx, device, p, s, at, asked); err != nil {
				return err
			}
		}
		more, err := notable(a.space, t.GetIp(), eventTransports[p.transport], was.service(before), s, again, func() (bool, error) {
			if quiet {
				return true, nil
			}
			return a.usual(ctx, device, p.transport, p.port)
		})
		if err != nil {
			return err
		}
		if err := a.write(ctx, ip, t.GetGeneration(), device, old, s, at, kept, compared); err != nil {
			return err
		}
		if kept == 0 && !hidden && p.transport == "tcp" {
			if page := pageOf(s); page != nil {
				look := pageLook{IP: ip, Generation: t.GetGeneration(), Port: p.port, At: at, Page: *page, PassedOn: proxies.Of(s).Behind()}
				if shot := s.GetScreenshot(); shot != nil {
					look.Shot = &shot.UploadId
				} else if known && kind(before) != kind(s) {
					look.DropShot = true // The old picture showed another service.
				}
				run.look(look)
			}
		}
		if quiet {
			// Nor is it that its certificate is about to expire.
			if err := a.warned(ctx, ip, p, at.Add(a.warning)); err != nil {
				return err
			}
		}
		a.Touch(device)
		if !known && !quiet {
			event(at, false, hidden, func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{
					AddressSpaceId: a.space, Ip: t.GetIp(), Transport: eventTransports[p.transport], Port: p.port,
				}}
			})
		}
		for _, detail := range more {
			told, err := a.told(ctx, device, p, detail, was)
			if err != nil {
				return err
			}
			if !told {
				event(at, was.had, hidden, detail)
			}
		}
	}

	if list := t.GetSites(); len(list) > 0 {
		if p := (place{"tcp", list[0].GetPort()}); !stood[p] && !elsewhere[p] { // or else they may be somebody else's
			if err := a.sites(ctx, ip, device, t); err != nil {
				return err
			}
		}
	} else if a.names && a.tooFewNames(ip) {
		if err := a.forgetNames(ctx, ip, device, a.at(ip).GetNames()); err != nil {
			return err
		}
	}

	// Only what the host itself has said is closed right away. If it doesn't answer on a port, that
	// says nothing yet. See countSilence.
	started := a.when(t.GetStartedAt().AsTime())
	alive := slices.ContainsFunc(t.GetServices(), func(s *enrichv1.Service) bool { return s.GetTransport() == enrichv1.Transport_TRANSPORT_TCP })
	// Step 3 rule (active when whole_blocks is enabled for the organization): even on one device alone,
	// if every previously open TCP port was refused and zero TCP ports answered open, hold its closings immediately.
	tcpClosedSet, _ := contract.PortsIn(t.GetTcp().GetClosed())
	priorTCP, refusedPriorTCP := 0, 0
	for p, r := range have {
		if p.transport == "tcp" && !r.lastSeen.After(started) {
			priorTCP++
			if tcpClosedSet.Has(uint16(p.port)) { //nolint:gosec // valid port
				refusedPriorTCP++
			}
		}
	}
	allRefused := false
	if !alive && priorTCP > 0 && refusedPriorTCP == priorTCP {
		if wholeBlocksOn, err := WholeBlocksEnabled(ctx, a.Tx, a.org); err == nil && wholeBlocksOn {
			allRefused = true
		}
	}
	if !allRefused {
		if tracks, err := a.tracksBlocks(ctx); err != nil {
			return err
		} else if tracks { // it was silent, or one of them is open. Then it wasn't refused all the time.
			if _, err := a.Exec(ctx, `UPDATE doubted_closings SET refused_since = NULL WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND refused_since IS NOT NULL`, a.org, a.space, ip); err != nil {
				return fmt.Errorf("results: noting that not everything is refused: %w", err)
			}
		}
	}
	for transport, attempts := range map[string]*enrichv1.Attempts{"tcp": t.GetTcp(), "udp": t.GetUdp()} {
		closed, err := contract.PortsIn(attempts.GetClosed())
		if err != nil {
			return err // it has been checked
		}
		attempted, err := contract.PortsIn(attempts.GetAttempted())
		if err != nil {
			return err // likewise
		}
		for p := range stood {
			if port := uint16(p.port); p.transport == transport && t.GetResponded() && attempted.Has(port) { //nolint:gosec // likewise
				over[p] = true
			}
		}
		if len(closed.List()) > 0 && !takesEverything(t) {
			over[place{transport: transport}] = true // what takes every connection doesn't refuse any
		}
		for _, p := range sortedPlaces(have) {
			port := uint16(p.port) //nolint:gosec // the database has only ports
			if p.transport != transport || have[p].lastSeen.After(started) {
				continue
			}
			if !a.block && t.GetResponded() && attempted.Has(port) && !closed.Has(port) && !open[p] {
				if _, err := a.Exec(ctx, `UPDATE active_services SET silent_job = $6
					WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`, a.org, a.space, ip, p.transport, p.port, a.job.GetJobId()); err != nil {
					return fmt.Errorf("results: noting a silent port: %w", err)
				}
			}
			if !closed.Has(port) {
				if !a.block && attempted.Has(port) && !open[p] && mayBeBusy(p, have[p].service) {
					if err := a.notRefused(ctx, ip, p); err != nil {
						return err
					}
				}
				continue
			}
			// The first look at an address closes what was there before anybody looked, and that goes into a digest at most.
			first := seen.first.IsZero() || !finished.After(seen.first)
			decide := func() (verdict, error) { return a.doubts(ctx, ip, device, p, finished, alive, allRefused, first) }
			if mayBeBusy(p, have[p].service) {
				decide = func() (verdict, error) { return a.busy(ctx, ip, device, p, finished, first) }
			}
			verdict, err := decide()
			if err != nil {
				return err
			}
			if verdict == waits {
				continue
			}
			if err := end(ctx, a.Tx, `
				DELETE FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.transport = $4 AND s.port = $5
				RETURNING `+endedColumns+`, $6::timestamptz, 'closed'`, a.org, a.space, ip, p.transport, p.port, finished); err != nil {
				return err
			}
			if gone, err := moved(ctx, a.Tx, string(a.org), string(device), p, true); err != nil {
				return err
			} else if gone {
				if err := a.untold(ctx, ip, p); err != nil {
					return err
				}
				continue
			}
			if verdict == closesUntold {
				continue
			}
			event(finished, false, false, func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{
					AddressSpaceId: a.space, Ip: t.GetIp(), Transport: eventTransports[p.transport], Port: p.port,
				}}
			})
		}
	}
	if err := a.over(ctx, ip, over); err != nil {
		return err
	}
	if err := a.afterLooks(ctx, ip, device, t, open); err != nil {
		return err
	}
	return a.noteTried(ctx, ip, device, asked, t, finished)
}

// newcomer reports whether a device's arrival was news: it isn't just there because Panoptes, or an
// eye, is new. Without a record of its arrival, that was long ago. scanned says that the first scan of the
// device is over.
func newcomer(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID) (arrived, scanned bool, err error) {
	if err := tx.QueryRow(ctx, `
		SELECT `+arrivalWasNews("$2")+`, EXISTS (SELECT 1 FROM enrichment_schedule WHERE org_id = $1 AND device_id = $2 AND first_complete_at IS NOT NULL)`,
		org, device).Scan(&arrived, &scanned); err != nil {
		return false, false, fmt.Errorf("results: finding out whether a device is new: %w", err)
	}
	return arrived, scanned, nil
}

// isDevice is an SQL condition: that a device is this one, or has been merged into it. $1 is the
// organization.
func isDevice(column, device string) string {
	return `(` + column + ` = ` + device + ` OR ` + column + ` IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = ` + device + `))`
}

// partOf is the same condition in the form that Postgres finds by the device's index, instead of going through the rows of everybody. It takes
// the IDs first, and there are only a few.
func partOf(column, device string) string {
	return column + ` = ANY (ARRAY(SELECT ` + device + `::text UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = ` + device + `))`
}

// past is what was on a port before, for as long as it stayed open. One that was closed, or that a
// firewall dropped, and that opens again is as good as new. Moving to another address is no such break.
type past struct {
	// A database that's open to anyone was there: here says so for this address, and had for any
	// address of the device. Then it's nothing new that there's one now.
	here, had bool
	// The last certificate and host key at this address, and when they were last seen.
	cert              *enrichv1.Certificate
	as                string // the name that the certificate was for whoever asked by it
	key               *enrichv1.Ssh
	certSeen, keySeen time.Time
}

// fill notes what a service showed.
func (w *past) fill(s *enrichv1.Service, seen time.Time) {
	if c := s.GetSsl().GetCert(); len(c.GetSha256()) > 0 {
		w.cert, w.certSeen, w.as = c, seen, s.GetAskedAs()
	}
	if k := s.GetSsh(); k.GetFingerprint() != "" {
		w.key, w.keySeen = k, seen
	}
}

// service returns what the next look is compared with. If the last look at a service couldn't tell much,
// that's still its last certificate and host key.
func (w *past) service(before *enrichv1.Service) *enrichv1.Service {
	if before == nil || w.cert == nil && w.key == nil {
		return before
	}
	s := proto.CloneOf(before)
	if w.cert != nil {
		s.Ssl, s.AskedAs = &enrichv1.Ssl{Cert: w.cert}, w.as
	}
	if w.key != nil {
		s.Ssh = w.key
	}
	return s
}

// past finds out what was on a port of a device before.
func (a *applier) past(ctx context.Context, device identity.DeviceID, ip netip.Addr, p place) (was past, err error) {
	rows, _ := a.Query(ctx, `
		SELECT address_space_id, ip, service, last_seen, 'infinity'::timestamptz AS ended_at, '' FROM active_services
			WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = $3 AND port = $4
		UNION ALL
		SELECT address_space_id, ip, service, last_seen, ended_at, end_reason FROM active_service_history
			WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = $3 AND port = $4 AND end_reason <> 'stand_in' -- that was never on it
		ORDER BY ended_at`, a.org, device, p.transport, p.port)
	type at struct {
		space string
		ip    netip.Addr
	}
	type stretch struct { // for how long a port was open the last time
		database bool
		end      pgtype.Timestamptz
	}
	here, open := at{a.space, ip}, map[at]stretch{}
	var where at
	var b []byte
	var seen time.Time
	var end, closed pgtype.Timestamptz // closed is when the port was last closed anywhere
	var reason string
	if _, err := pgx.ForEachRow(rows, []any{&where.space, &where.ip, &b, &seen, &end, &reason}, func() error {
		if reason == "closed" || reason == "filtered" {
			delete(open, where)
			closed = end
			if where == here {
				was = past{}
			}
			return nil
		}
		s := &enrichv1.Service{}
		if err := proto.Unmarshal(b, s); err != nil {
			return err
		}
		open[where] = stretch{open[where].database || openDatabase(s) != "", end}
		if where == here {
			was.fill(s, seen)
		}
		return nil
	}); err != nil {
		return past{}, fmt.Errorf("results: looking for what was on a port before: %w", err)
	}
	for w, s := range open {
		if s.database {
			was.here = was.here || w == here
			was.had = was.had || !closed.Valid || s.end.InfinityModifier == pgtype.Infinity || s.end.Time.After(closed.Time)
		}
	}
	return was, nil
}

// told reports whether people have heard of a change already, because the device showed the same on that
// port at another address: a new certificate or host key is the same news at each address that a device
// goes back to, perhaps months later. It only counts if it was news there, and since the old one was last
// seen here. At an address that nobody had looked at before, there's nothing to compare it with.
func (a *applier) told(ctx context.Context, device identity.DeviceID, p place, detail func(*eventsv1.Event), was past) (bool, error) {
	// what returns what an event says has changed on this port, and into what.
	what := func(ev *eventsv1.Event) string {
		var at interface {
			GetPort() uint32
			GetTransport() eventsv1.Transport
		}
		var now string
		switch d := ev.GetDetail().(type) {
		case *eventsv1.Event_ServiceCertChanged:
			at, now = d.ServiceCertChanged, "certificate "+string(d.ServiceCertChanged.GetNew().GetSha256())
		case *eventsv1.Event_ServiceHostkeyChanged:
			at, now = d.ServiceHostkeyChanged, "key "+d.ServiceHostkeyChanged.GetNewFingerprint()
		case *eventsv1.Event_ServicePageChanged:
			at, now = d.ServicePageChanged, pageChange(d.ServicePageChanged)
		default:
			return ""
		}
		if at.GetPort() != p.port || at.GetTransport() != eventTransports[p.transport] {
			return ""
		}
		return now
	}
	ev := &eventsv1.Event{}
	detail(ev)
	change := what(ev)
	if change == "" {
		return false, nil
	}
	typ, since := "service.cert_changed", was.certSeen
	if _, ok := ev.GetDetail().(*eventsv1.Event_ServiceHostkeyChanged); ok {
		typ, since = "service.hostkey_changed", was.keySeen
	} else if _, ok := ev.GetDetail().(*eventsv1.Event_ServicePageChanged); ok {
		typ, since = "service.page_changed", a.received.Add(-samePageFor)
	}
	for _, sent := range a.sent { // these aren't in the database yet
		if !sent.GetBaseline() && what(sent) == change && sent.GetOccurredAt().AsTime().After(since) {
			return true, nil
		}
	}
	rows, _ := a.Query(ctx, `SELECT event FROM events e WHERE e.org_id = $1 AND `+isDevice("e.device_id", "$2")+` AND e.type = $3 AND e.occurred_at > $4 AND NOT e.baseline`,
		a.org, device, typ, since)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.Event, error) {
		var b []byte
		ev := &eventsv1.Event{}
		return ev, errors.Join(row.Scan(&b), proto.Unmarshal(b, ev))
	})
	if err != nil {
		return false, fmt.Errorf("results: looking for what people have heard: %w", err)
	}
	return slices.ContainsFunc(list, func(ev *eventsv1.Event) bool { return what(ev) == change }), nil
}

// arrivalWasNews is an SQL expression: whether the arrival of a device was news. $1 is the
// organization.
func arrivalWasNews(device string) string { return arrivals.WasNews("$1", device) }

func sortedPlaces(have map[place]*row) []place {
	list := make([]place, 0, len(have))
	for p := range have {
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b place) int {
		return cmp.Or(cmp.Compare(a.transport, b.transport), cmp.Compare(a.port, b.port))
	})
	return list
}

// earlier is what's known of the looks at an address when another one comes.
type earlier struct {
	first  time.Time // when the first complete look ended, or zero if there hasn't been one
	other  bool      // someone else had the address when it was last looked at
	newest bool      // no newer job has been heard of
	back   bool      // the device is here again, and first is from when it was here before
}

// note keeps that an address has been looked at. A device that was away and has the same address again
// has been looked at there before.
func (a *applier) note(ctx context.Context, ip netip.Addr, device identity.DeviceID, t *enrichv1.TargetResult, at time.Time) (seen earlier, err error) {
	fail := func(err error) (earlier, error) {
		return earlier{}, fmt.Errorf("results: noting a look at an address: %w", err)
	}
	// Nobody else changes this meanwhile: the address is locked.
	same := true
	err = a.QueryRow(ctx, `
		SELECT e.generation = $4 OR EXISTS (SELECT 1 FROM bindings b
			WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3 AND b.generation = e.generation AND `+isDevice("b.device_id", "$5")+`)
		FROM enriched_addresses e WHERE e.org_id = $1 AND e.address_space_id = $2 AND e.ip = $3`,
		a.org, a.space, ip, t.GetGeneration(), device).Scan(&same)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail(err)
	}
	var responded, first *time.Time
	if t.GetResponded() {
		responded = &at
	}
	err = a.QueryRow(ctx, `
		INSERT INTO enriched_addresses AS e (org_id, address_space_id, ip, generation, looked_at, responded_at, job_issued_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET generation = EXCLUDED.generation, job_issued_at = EXCLUDED.job_issued_at,
			first_looked_at = CASE WHEN $8 THEN e.first_looked_at END,
			looked_at = greatest(e.looked_at, EXCLUDED.looked_at),
			responded_at = greatest(CASE WHEN $8 THEN e.responded_at END, EXCLUDED.responded_at),
			silent_since = CASE WHEN $8 AND EXCLUDED.responded_at IS NULL THEN e.silent_since END
		WHERE e.job_issued_at <= EXCLUDED.job_issued_at
		RETURNING first_looked_at`, a.org, a.space, ip, t.GetGeneration(), at, responded, a.issued, same).Scan(&first)
	if errors.Is(err, pgx.ErrNoRows) {
		return earlier{}, nil
	}
	if err != nil {
		return fail(err)
	}
	seen = earlier{other: !same, newest: true}
	if first != nil {
		seen.first = *first
	}
	return seen, nil
}

const (
	// silenceIsNormal is how long looks at an address have to stay without any answer until that's how its
	// host is. Before that, it may be asleep, like a laptop or a printer.
	silenceIsNormal = 7 * 24 * time.Hour
	// booted is how long a host has had an address when all of its services should be there. The first
	// look comes seconds after somebody has plugged it in, and may find nothing but closed ports.
	booted = 15 * time.Minute
)

// lookedAt notes that the look at the job's targets is complete, for the ones that it really got to. If
// a newer job has been there since, that one says so itself.
//
// The first look at an address is the first one that its host has answered. Without any answer, there's
// nothing to compare the next one with: once the host wakes up, all of its ports would be news. If it
// still hasn't answered after silenceIsNormal, there's no point in waiting for that any longer.
//
// If a device has only just got the address, there's another look once it must have booted, and both
// count as the first. That isn't so on the first day of a network, when everything has just been found.
func (a *applier) lookedAt(ctx context.Context, at time.Time, complete bool) error {
	var ips []netip.Addr
	var generations []int64
	for _, t := range contract.Targets(a.job) {
		ip, _ := contract.Addr(t.GetIp())
		ips, generations = append(ips, ip), append(generations, t.GetGeneration())
	}
	// After a complete look, the usual ports count as tried, even if nothing answered. After ones that were cut short, only
	// those do that they got to, which noteTried has noted. What's found on the others later may have been there all along.
	var asked tried
	if asked = (tried{&contract.PortSet{}, &contract.PortSet{}}); complete {
		var err error
		if asked, err = usualIn(a.job); err != nil {
			return err
		}
	}
	// The first scan of the device is over once that's so for one of its addresses.
	if _, err := a.Exec(ctx, `
		WITH targets AS (
			SELECT t.ip, t.generation, b.device_id, b.opened_at + $8::interval AS booted, $6::timestamptz < b.opened_at + $8::interval AND (`+arrivalWasNews("b.device_id")+`
				OR EXISTS (SELECT 1 FROM enrichment_schedule o WHERE o.org_id = $1 AND o.device_id = b.device_id AND o.first_complete_at IS NOT NULL)) AS early
			FROM unnest($3::inet[], $4::bigint[]) AS t (ip, generation)
			CROSS JOIN LATERAL (SELECT device_id, opened_at FROM bindings
				WHERE org_id = $1 AND address_space_id = $2 AND ip = t.ip AND generation = t.generation AND device_id IS NOT NULL
				ORDER BY closed_at DESC NULLS FIRST LIMIT 1) b),
		looked AS (
			UPDATE enriched_addresses e SET
				first_looked_at = CASE WHEN e.first_looked_at IS NOT NULL THEN e.first_looked_at
					WHEN e.responded_at >= e.job_issued_at AND NOT t.early OR e.silent_since <= $5::timestamptz - $7::interval THEN $5::timestamptz END,
				silent_since = CASE WHEN e.responded_at >= e.job_issued_at THEN NULL ELSE coalesce(e.silent_since, $5::timestamptz) END
			FROM targets t
			WHERE e.org_id = $1 AND e.address_space_id = $2 AND e.ip = t.ip AND e.generation = t.generation AND e.job_issued_at = $6
			RETURNING e.ip, t.device_id, e.first_looked_at, CASE WHEN e.first_looked_at IS NULL AND t.early THEN t.booted END AS again_at),
		asked AS (
			INSERT INTO tried_ports AS p (org_id, address_space_id, ip, device_id, tcp, udp, tried_at)
			SELECT $1, $2, ip, device_id, $10, $11, $5::timestamptz FROM looked WHERE first_looked_at IS NOT NULL
			ON CONFLICT (org_id, address_space_id, ip, device_id) DO UPDATE SET tcp = p.tcp + EXCLUDED.tcp, udp = p.udp + EXCLUDED.udp),
		devices AS (SELECT device_id, bool_or(first_looked_at IS NOT NULL) AS over, max(again_at) AS again_at FROM looked GROUP BY device_id)
		UPDATE enrichment_schedule s SET
			first_complete_at = CASE WHEN d.over THEN coalesce(s.first_complete_at, $5::timestamptz) ELSE s.first_complete_at END,
			-- Or else a newer one is out, or somebody has cancelled this one and wants none soon.
			due_at = CASE WHEN s.job_id = $9 AND NOT s.cancelled THEN least(s.due_at, d.again_at) ELSE s.due_at END
		FROM devices d WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.device_id = d.device_id`,
		a.org, a.space, ips, generations, at, a.issued, silenceIsNormal, booted, a.job.GetJobId(), rangesOf(asked.tcp), rangesOf(asked.udp)); err != nil {
		return fmt.Errorf("results: noting a complete look: %w", err)
	}
	return nil
}

// silentLooks is how many complete looks in a row a port has to stay silent at to count as
// filtered.
const silentLooks = 3

// countSilence goes through the ports that are known at the job's targets, now that the look at
// them is complete. A port has stayed silent if the job tried it and got no answer, while the host
// answered something else. At the third time in a row, it's over: most likely, a firewall drops
// what's sent there. Any other complete look starts the count again, above all one where the host
// didn't answer at all. If something else answered in place of the host, the look says nothing about the port, and
// the count stays.
func (a *applier) countSilence(ctx context.Context, at time.Time) error {
	var ips []netip.Addr
	var generations []int64
	for _, t := range contract.Targets(a.job) {
		ip, _ := contract.Addr(t.GetIp())
		ips, generations = append(ips, ip), append(generations, t.GetGeneration())
	}
	if _, err := a.Exec(ctx, `SELECT FROM addresses WHERE org_id = $1 AND address_space_id = $2 AND ip = ANY($3) ORDER BY ip FOR UPDATE`,
		a.org, a.space, ips); err != nil {
		return fmt.Errorf("results: locking addresses: %w", err)
	}
	// Only if nothing has been heard of a newer job, and the address still is whose it was.
	rows, _ := a.Query(ctx, `
		UPDATE active_services s SET silent_looks = CASE WHEN s.silent_job = $5 THEN s.silent_looks + 1 WHEN s.silent_job = '`+untried+`' || $5 THEN s.silent_looks ELSE 0 END, silent_job = NULL
		FROM unnest($3::inet[], $4::bigint[]) AS t (ip, generation), enriched_addresses e, bindings b
		WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = t.ip AND s.generation = t.generation
			AND e.org_id = $1 AND e.address_space_id = $2 AND e.ip = t.ip AND e.generation = t.generation AND e.job_issued_at = $6
			AND b.org_id = $1 AND b.address_space_id = $2 AND b.ip = t.ip AND b.generation = t.generation
				AND b.closed_at IS NULL AND NOT b.contested AND b.device_id IS NOT NULL
		RETURNING s.ip, s.transport, s.port, s.silent_looks, b.device_id`, a.org, a.space, ips, generations, a.job.GetJobId(), a.issued)
	type silent struct {
		ip     netip.Addr
		p      place
		looks  int
		device string
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s silent, err error) {
		return s, row.Scan(&s.ip, &s.p.transport, &s.p.port, &s.looks, &s.device)
	})
	if err != nil {
		return fmt.Errorf("results: counting silent ports: %w", err)
	}
	slices.SortFunc(list, func(x, y silent) int {
		return cmp.Or(x.ip.Compare(y.ip), cmp.Compare(x.p.transport, y.p.transport), cmp.Compare(x.p.port, y.p.port))
	})
	for _, s := range list {
		if s.looks < silentLooks {
			continue
		}
		if err := end(ctx, a.Tx, `
			DELETE FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.transport = $4 AND s.port = $5
			RETURNING `+endedColumns+`, $6::timestamptz, 'filtered'`, a.org, a.space, s.ip, s.p.transport, s.p.port, at); err != nil {
			return err
		}
		if gone, err := moved(ctx, a.Tx, string(a.org), s.device, s.p, true); err != nil {
			return err
		} else if gone {
			continue
		}
		a.Event(&eventsv1.Event{
			OccurredAt: timestamppb.New(at), DeviceId: &s.device,
			Detail: &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{
				AddressSpaceId: a.space, Ip: s.ip.Unmap().AsSlice(), Transport: eventTransports[s.p.transport], Port: s.p.port, Silent: true,
			}},
		})
	}
	return nil
}

// load returns the services at an address. The ones of an earlier holder are ended, and the ones that
// the device had when it was here before are back.
func (a *applier) load(ctx context.Context, ip netip.Addr, t *enrichv1.TargetResult, device identity.DeviceID, seen *earlier) (map[place]*row, error) {
	generation := t.GetGeneration()
	if err := end(ctx, a.Tx, `
		DELETE FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.generation <> $4
		RETURNING `+endedColumns+`, $5::timestamptz, 'moved'`, a.org, a.space, ip, generation, a.received); err != nil {
		return nil, err
	}
	if err := a.restore(ctx, ip, t, device, seen); err != nil {
		return nil, err
	}
	rows, _ := a.Query(ctx, `
		SELECT transport, port, service, first_seen, since, last_seen, kept_looks, worker_id, own_looks FROM active_services
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3`, a.org, a.space, ip)
	list, err := pgx.CollectRows(rows, func(rows pgx.CollectableRow) (*row, error) {
		s, b := &row{service: &enrichv1.Service{}}, []byte{}
		if err := rows.Scan(&s.transport, &s.port, &b, &s.first, &s.since, &s.lastSeen, &s.kept, &s.worker, &s.own); err != nil {
			return nil, err
		}
		return s, proto.Unmarshal(b, s.service)
	})
	if err != nil {
		return nil, fmt.Errorf("results: loading services: %w", err)
	}
	have := map[place]*row{}
	for _, s := range list {
		have[s.place] = s
	}
	return have, nil
}

// restore brings back the services that moved away from an address together with a device that's there
// again, such as a laptop that has two networks to choose from. What the look finds is compared with
// them: only what's different is news, and what's gone since then gets closed.
func (a *applier) restore(ctx context.Context, ip netip.Addr, t *enrichv1.TargetResult, device identity.DeviceID, seen *earlier) error {
	generation := t.GetGeneration()
	rows, _ := a.Query(ctx, `
		SELECT h.transport, h.port, h.service, h.since, h.last_seen, h.ended_at, h.worker_id, h.own_looks FROM (
			SELECT DISTINCT ON (transport, port) transport, port, service, worker_id, own_looks, since, last_seen, ended_at, end_reason FROM active_service_history
			WHERE org_id = $1 AND address_space_id = $3 AND ip = $4 AND end_reason <> 'changed' AND `+isDevice("device_id", "$2")+`
			ORDER BY transport, port, last_seen DESC, end_reason = 'moved', ended_at DESC) h
		WHERE h.end_reason = 'moved' AND NOT EXISTS (SELECT 1 FROM active_services s
			WHERE s.org_id = $1 AND s.address_space_id = $3 AND s.ip = $4 AND s.transport = h.transport AND s.port = h.port)`,
		a.org, device, a.space, ip)
	type moved struct {
		row
		ended time.Time
	}
	list, err := pgx.CollectRows(rows, func(rows pgx.CollectableRow) (*moved, error) {
		s, b := &moved{row: row{service: &enrichv1.Service{}}}, []byte{}
		if err := rows.Scan(&s.transport, &s.port, &b, &s.since, &s.lastSeen, &s.ended, &s.worker, &s.own); err != nil {
			return nil, err
		}
		s.first = s.since
		return s, proto.Unmarshal(b, s.service)
	})
	if err != nil {
		return fmt.Errorf("results: reading what a device had at an address: %w", err)
	}
	early := onlyOpen(a.job, t)
	var last time.Time
	for _, s := range list {
		if s.lastSeen.After(last) {
			last = s.lastSeen
		}
		if early && !mentions(t, s.place) {
			continue // the last part says whether it's the device's at all, and brings it back then
		}
		s.service.Screenshot = nil // the picture may be gone
		back := func() error {
			if err := a.write(ctx, ip, generation, device, &s.row, s.service, s.lastSeen, 0, false); err != nil {
				return err
			}
			// Who saw it, and how sure it is, stays as well.
			if _, err := a.Exec(ctx, `UPDATE active_services SET worker_id = $6, own_looks = $7 WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
				a.org, a.space, ip, s.transport, s.port, s.worker, s.own); err != nil {
				return fmt.Errorf("results: restoring services: %w", err)
			}
			return nil
		}
		wrong, err := a.stoodIn(t, s.place, s.service)
		if err != nil {
			return err
		}
		if wrong && !a.overtaken {
			// It never was the device's, and goes again in a moment. Until then, it has to be there, or nobody would know
			// that it was wrong.
			if err := a.correct(ctx, back); err != nil {
				return err
			}
		} else if err := back(); err != nil {
			return err
		}
		// If its certificate was about to expire by then, people have heard of that.
		if err := a.warned(ctx, ip, s.place, s.ended.Add(a.warning)); err != nil {
			return err
		}
	}
	if len(list) == 0 {
		return nil
	}
	a.Touch(device) // even if the look finds nothing: they weren't in the index
	if !seen.first.IsZero() || !seen.other {
		return nil
	}
	// What was noted about the first look was about whoever had the address meanwhile. This device's own
	// was over, unless none of its looks has ever been complete.
	done, err := a.Exec(ctx, `UPDATE enriched_addresses SET first_looked_at = $4 WHERE org_id = $1 AND address_space_id = $2 AND ip = $3
		AND EXISTS (SELECT 1 FROM enrichment_schedule WHERE org_id = $1 AND device_id = $5 AND first_complete_at IS NOT NULL)`, a.org, a.space, ip, last, device)
	if err != nil {
		return fmt.Errorf("results: restoring services: %w", err)
	}
	if done.RowsAffected() > 0 {
		seen.first, seen.back = last, true
	}
	return nil
}

// onlyOpen reports whether a result is the first word on an address, from a job that has ports to try first: it has what's
// open among those, and there's more to come about all others.
func onlyOpen(job *enrichv1.Job, t *enrichv1.TargetResult) bool {
	if len(job.GetProfile().GetFirstTcpPorts()) == 0 || len(t.GetTcp().GetClosed())+len(t.GetUdp().GetAttempted())+len(t.GetStandIns()) > 0 {
		return false
	}
	tried, err := contract.PortsIn(t.GetTcp().GetAttempted())
	return err == nil && len(tried.List()) == len(t.GetServices())
}

func mentions(t *enrichv1.TargetResult, p place) bool {
	return slices.ContainsFunc(t.GetServices(), func(s *enrichv1.Service) bool {
		return transportName(s.GetTransport()) == p.transport && s.GetPort() == p.port
	})
}

// warned notes that nobody has to hear of a service's certificate any more if it expires by then.
func (a *applier) warned(ctx context.Context, ip netip.Addr, p place, by time.Time) error {
	if _, err := a.Exec(ctx, `UPDATE active_services SET cert_warned_for = cert_not_after
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5 AND cert_not_after <= $6`,
		a.org, a.space, ip, p.transport, p.port, by); err != nil {
		return fmt.Errorf("results: noting that a certificate is known to expire: %w", err)
	}
	return nil
}

// closedSince returns when services at an address last ended, from some time on.
func (a *applier) closedSince(ctx context.Context, ip netip.Addr, from time.Time) (map[place]time.Time, error) {
	rows, _ := a.Query(ctx, `
		SELECT transport, port, max(ended_at) FROM active_service_history
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND ended_at >= $4 AND end_reason IN ('closed', 'filtered') GROUP BY 1, 2`, a.org, a.space, ip, from)
	out := map[place]time.Time{}
	var p place
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&p.transport, &p.port, &at}, func() error { out[p] = at; return nil }); err != nil {
		return nil, fmt.Errorf("results: reading how services ended: %w", err)
	}
	return out, nil
}

// kind is what makes a service another one, rather than the same one with another banner.
func kind(s *enrichv1.Service) string {
	return fmt.Sprintf("%q %q %q %x %q", s.GetProtocol(), s.GetProduct(), s.GetVersion(), s.GetSsl().GetCert().GetSha256(), s.GetSsh().GetFingerprint())
}

// aboutFor is how long it's kept what a service told of the things behind it, while nobody could ask again.
const aboutFor = 7 * 24 * time.Hour

// stillAbout returns what a service told earlier that still counts. The application behind a web server is being updated, so
// that one has an error page of its own, a device didn't answer a question this time, or a worker looked that doesn't
// know it. Whoever searches for that shouldn't miss it because of that. But what's gone must go at some time.
func stillAbout(old, s *enrichv1.Service, at time.Time) []*enrichv1.About {
	same := kind(old) == kind(s)
	if s.GetHttp().GetStatus() >= http.StatusInternalServerError {
		// A proxy passes on what the application says of its server. Its own error page doesn't have that.
		same = old.GetProtocol() == s.GetProtocol() && bytes.Equal(old.GetSsl().GetCert().GetSha256(), s.GetSsl().GetCert().GetSha256())
	}
	if !same || old.GetAskedAs() != s.GetAskedAs() { // by another name, it's another site
		return nil
	}
	settled := map[string]bool{} // by the rule
	for _, a := range s.GetAbout() {
		settled[a.GetRule()] = true
	}
	for _, a := range s.GetAsked() {
		// Without an answer, or if it wants a login by now, nobody knows any better than before.
		if a.GetOutcome() == enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE {
			settled[a.GetRule()] = true
		}
	}
	// What a machine behind a proxy said of itself says nothing about the proxy, whose own error page this can be.
	others := proxies.Of(old).Behind() && !proxies.Of(s).Behind()
	var out []*enrichv1.About
	for _, a := range old.GetAbout() {
		if others && a.GetSubject() == enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE {
			continue
		}
		if settled[a.GetRule()] || s.GetAboutLooked() && !about.Default().Asks(a.GetRule()) {
			continue
		}
		// A server from before there was this has stored the time as it came. It could be from years ahead.
		if read := a.GetObservedAt().AsTime(); !read.After(at) && at.Sub(read) <= aboutFor {
			out = append(out, proto.CloneOf(a))
		}
	}
	return out
}

// vague reports whether a look at a service didn't get as far as finding out what it is.
func vague(s *enrichv1.Service) bool {
	return s != nil && (s.GetUnfinished() || s.GetProtocol() == "" || s.GetProtocol() == "ssl" && s.GetData() == "")
}

// saysLess reports whether a look at a service found out less than what's known already, and nothing
// that speaks against that. Either there was no time to finish it, or the service didn't say this time
// what it is.
func saysLess(old, s *enrichv1.Service) bool {
	switch {
	case old.GetProtocol() == "":
		return false
	case needsPicturePermission(s) && s.GetProtocol() != old.GetProtocol():
		return false
	case s.GetUnfinished() && !old.GetUnfinished(), s.GetProtocol() == "" && s.GetData() == "":
		return true
	}
	// Behind TLS, it's the same certificate, but what's inside took too long.
	return s.GetProtocol() == "ssl" && s.GetData() == "" && old.GetProtocol() != "ssl" &&
		bytes.Equal(s.GetSsl().GetCert().GetSha256(), old.GetSsl().GetCert().GetSha256()) && len(old.GetSsl().GetCert().GetSha256()) > 0
}

// write stores a service as it is now. old is what was there before, or nil. kept is how many looks in
// a row have found out less than this. own says that nothing else can have answered.
func (a *applier) write(ctx context.Context, ip netip.Addr, generation int64, device identity.DeviceID, old *row, s *enrichv1.Service, at time.Time, kept int, own bool) error {
	first, since := at, at
	if old != nil {
		first, since = old.first, old.since
		// What was known only in part hasn't changed when all of it is known.
		if old.service.GetProtocol() != "" && !old.service.GetUnfinished() && kind(old.service) != kind(s) && at.After(old.since) {
			b, err := withoutWords(old.service)
			if err != nil {
				return err
			}
			if _, err := a.Exec(ctx, keep+`
				SELECT org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, $7::bytea, worker_id, since, last_seen, $6::timestamptz, 'changed', own_looks
				FROM active_services WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5 ON CONFLICT DO NOTHING`,
				a.org, a.space, ip, old.transport, old.port, at, b); err != nil {
				return fmt.Errorf("results: keeping what a service was: %w", err)
			}
			since = at
		}
		if s.GetScreenshot() == nil && old.service.GetScreenshot() != nil &&
			old.service.GetProtocol() == s.GetProtocol() && kind(old.service) == kind(s) && old.service.GetAskedAs() == s.GetAskedAs() &&
			(!s.GetUnfinished() || !needsPicturePermission(s)) {
			// There's no picture this time, and the last one still shows the same service.
			s = proto.CloneOf(s)
			s.Screenshot = old.service.GetScreenshot()
		}
		if still := stillAbout(old.service, s, at); len(still) > 0 {
			s = proto.CloneOf(s)
			s.About = append(s.About, still...)
		}
	}
	// After what's still known from earlier looks, so that an error page doesn't take the name away.
	if names := slices.DeleteFunc(about.Default().Names(s.GetAbout()), func(name string) bool { return slices.Contains(s.GetCpes(), name) }); len(names) > 0 {
		s = proto.CloneOf(s)
		s.Cpes = append(s.Cpes, names...)
	}
	if len(s.GetAsked())+len(s.GetSettled()) > 0 { // it's about this look, and not about the service
		s = proto.CloneOf(s)
		s.Asked, s.Settled = nil, nil
	}
	var picture *string
	if p := s.GetScreenshot(); p != nil {
		picture = &p.UploadId
	}
	b, err := proto.Marshal(s)
	if err != nil {
		return fmt.Errorf("results: %w", err)
	}
	var hash *int32
	if s.GetData() != "" {
		h := probe.Hash([]byte(s.GetData()))
		hash = &h
	}
	var notAfter *time.Time
	if at := s.GetSsl().GetCert().GetNotAfter(); at != nil { // a certificate can have a date that isn't one
		t := at.AsTime()
		notAfter = &t
	}
	access := map[enrichv1.Access]string{enrichv1.Access_ACCESS_OPEN: "open", enrichv1.Access_ACCESS_LOGIN: "login"}[s.GetAccess()]
	cpes := append([]string{}, s.GetCpes()...) // never NULL
	put := func() error {
		_, err := a.Exec(ctx, `
		INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os,
			data, hash, access, service, cert_not_after, cert_expired, worker_id, first_seen, since, last_seen, screenshot_id, kept_looks, own_looks, own_at, own_worker)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17::timestamptz, coalesce($17::timestamptz <= $21::timestamptz, false), $18, $19, $20, $21::timestamptz, $22, $23, $24::boolean::integer, CASE WHEN $24 THEN $21::timestamptz END, CASE WHEN $24 THEN $18::text END)
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET own_looks = active_services.own_looks + EXCLUDED.own_looks, own_at = coalesce(EXCLUDED.own_at, active_services.own_at),
			own_worker = coalesce(EXCLUDED.own_worker, active_services.own_worker), generation = EXCLUDED.generation, device_id = EXCLUDED.device_id,
			protocol = EXCLUDED.protocol, product = EXCLUDED.product, version = EXCLUDED.version, cpes = EXCLUDED.cpes, os = EXCLUDED.os,
			data = EXCLUDED.data, hash = EXCLUDED.hash, access = EXCLUDED.access, service = EXCLUDED.service,
			cert_not_after = EXCLUDED.cert_not_after, cert_expired = EXCLUDED.cert_expired, worker_id = EXCLUDED.worker_id,
			first_seen = EXCLUDED.first_seen, since = EXCLUDED.since, last_seen = EXCLUDED.last_seen, screenshot_id = EXCLUDED.screenshot_id, kept_looks = EXCLUDED.kept_looks, silent_looks = 0, silent_job = NULL`,
			a.org, a.space, ip, transportName(s.GetTransport()), s.GetPort(), generation, device, s.GetProtocol(), s.GetProduct(), s.GetVersion(), cpes, s.GetOs(),
			s.GetData(), hash, access, b, notAfter, a.worker, first, since, at, picture, kept, own)
		return err
	}
	quietly := func(write func() error) error {
		place := fmt.Sprintf("%s %s %s %d", a.space, ip, transportName(s.GetTransport()), s.GetPort()) // as vuln_place has it
		return learned.Write(ctx, a, string(a.org), []string{place}, write)
	}
	store := put
	if old != nil && onlyLearned(old.service, s) {
		store = func() error { return quietly(put) }
	}
	again := func() error { return a.compareAgain(ctx, ip, s) }
	// A port that has only just turned up is news, whatever its first part said.
	if old != nil && (anotherSite(old.service, s) || foundByName(old.service, s) && at.Truncate(time.Microsecond).After(old.first)) {
		store = func() error {
			return quietly(func() error {
				if err := put(); err != nil {
					return err
				}
				return a.compareAgain(ctx, ip, s)
			})
		}
		again = func() error { return nil }
	}
	if err := store(); err != nil {
		return fmt.Errorf("results: writing a service: %w", err)
	}
	if old == nil || len(cpes) == 0 && s.GetOs() == "" || proxies.Of(old.service) == proxies.Of(s) && http2(old.service) == http2(s) && offers(old.service) == offers(s) {
		return nil
	}
	return again()
}

// compareAgain has a service compared with vulnerabilities again.
func (a *applier) compareAgain(ctx context.Context, ip netip.Addr, s *enrichv1.Service) error {
	// The software is the same, so the trigger hasn't noticed: a proxy is in front of it now, or no longer, or somebody has
	// turned HTTP/2 on or off, or changed what SSH offers.
	if _, err := a.Exec(ctx, `
		WITH changed AS (SELECT s.org_id, vuln_owner(s) AS device_id, vuln_place(s) AS what FROM active_services s
				WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.transport = $4 AND s.port = $5),
			news AS (INSERT INTO vuln_news (org_id, device_id, what) SELECT org_id, device_id, what FROM changed WHERE device_id IS NOT NULL
				ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp)
		INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) SELECT org_id, device_id, true, false FROM changed WHERE device_id IS NOT NULL
		ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp`,
		a.org, a.space, ip, transportName(s.GetTransport()), s.GetPort()); err != nil {
		return fmt.Errorf("results: having vulnerabilities compared again: %w", err)
	}
	return nil
}

// onlyLearned reports whether all that's new about a service's software are names of applications that it had told of before, in the
// same version. Then it's Panoptes that knows more, since an update, and nothing has happened to the service.
func onlyLearned(old, s *enrichv1.Service) bool {
	told := about.Default().Names(old.GetAbout())
	more := false
	for _, name := range s.GetCpes() {
		if slices.Contains(old.GetCpes(), name) {
			continue
		}
		if !slices.Contains(told, name) {
			return false
		}
		more = true
	}
	return more && old.GetOs() == s.GetOs() && !slices.ContainsFunc(old.GetCpes(), func(name string) bool { return !slices.Contains(s.GetCpes(), name) })
}

// http2 returns whether a service has shown that it speaks HTTP/2.
func http2(s *enrichv1.Service) match.HTTP2State {
	return match.StateOfHTTP2(s.GetHttp() != nil, s.GetSsl().GetAlpn(), s.GetData())
}

// offers returns what a service has offered in SSH, as far as a vulnerability depends on it.
func offers(s *enrichv1.Service) match.SSHState {
	return match.StateOfSSH(s.GetSsh().GetKexAlgorithms(), s.GetSsh().GetCiphers(), s.GetSsh().GetMacs())
}
