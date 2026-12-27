package results

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

const (
	// lostAfter is how long after the last moment that a job can still be running it counts as lost, if
	// nothing has been heard of it. Then the device is due again. Any earlier, and there could be two
	// at the same time.
	lostAfter = 30 * time.Minute
	// refusedWait is when to try again after a job that wasn't done, and cutShortWait after the first
	// one in a row that wasn't done completely.
	refusedWait  = 10 * time.Minute
	cutShortWait = 2 * time.Hour
	// keptOutWait is when to try again after the worker was kept from every address. That can be over in a moment, such
	// as when the worker just hasn't heard yet of a network that's new. It doubles each time in a row, up to how often
	// the device is looked at anyway.
	keptOutWait = 2 * time.Minute
	// jobsKept is how long jobs stay, for results that arrive late. While some wait on the bus, such as
	// after this role was down for a while, it's jobsKeptWaiting: a result is no use without its job.
	jobsKept        = 7 * 24 * time.Hour
	jobsKeptWaiting = 30 * 24 * time.Hour
	// tooLate is how long a usual scan may wait before blocks have to.
	tooLate = time.Hour
	// issueBatch is how many devices one transaction deals with.
	issueBatch = 20
	// cleanEvery is how often to look for what nobody needs any more.
	cleanEvery = time.Minute
)

// tick issues jobs, and does what else happens by itself, until ctx is cancelled.
func (r *Results) tick(ctx context.Context) {
	var cleaned, maintained, swept, shared time.Time
	last, takenBack := "", false
	for {
		var err error
		if !takenBack { // before anything else is sent
			err = r.takeBack(ctx)
			takenBack = err == nil
		}
		if err == nil {
			err = r.issue(ctx)
		}
		if err == nil && time.Since(cleaned) >= cleanEvery {
			cleaned = time.Now()
			err = r.clean(ctx)
		}
		if err == nil && time.Since(shared) >= shareEvery {
			shared = time.Now()
			err = r.noteSharedKeys(ctx)
		}
		if err == nil && time.Since(maintained) >= 12*time.Hour {
			maintained = time.Now()
			err = inventory.MaintainPartitionsOf(ctx, r.pool, "active_service_history", r.cfg.HistoryKept)
		}
		if err == nil && time.Since(swept) >= sweepEvery {
			swept = time.Now()
			err = r.sweep(ctx, r.cfg.Now())
		}
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && err.Error() != last:
			r.log.WarnContext(ctx, "scheduling enrichment failed; still trying", "error", err)
			last = err.Error()
		case err == nil:
			last = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-r.ended: // so there's a free place
		case <-time.After(r.cfg.Tick):
		}
	}
}

// issue makes jobs for the devices that are due.
func (r *Results) issue(ctx context.Context) error {
	// Only where there's someone to do them. Otherwise they'd pile up.
	rows, _ := r.pool.Query(ctx, `
		SELECT DISTINCT s.org_id FROM enrichment_schedule s WHERE s.due_at <= $1 AND EXISTS (SELECT 1 FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id)
			WHERE a.org_id = s.org_id AND a.address_space_id = s.address_space_id AND w.checked_at > $2)
		UNION SELECT b.org_id FROM device_block_state b WHERE b.manual_next_block IS NOT NULL AND b.round_at <= $1 AND EXISTS (SELECT 1 FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id)
			WHERE a.org_id = b.org_id AND a.address_space_id = b.address_space_id AND w.checked_at > $2) ORDER BY 1`, r.cfg.Now(), r.cfg.Now().Add(-live))
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("results: looking for devices that are due: %w", err)
	}
	for _, org := range orgs {
		for more := true; more; {
			// Learn the contended devices from the previous attempt. Wait for
			// them before sort takes any schedule rows, then choose afresh.
			var waitFor []string
			for attempt := 1; ; attempt++ {
				err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) (err error) {
					more, err = r.issueFor(ctx, tx, org, &waitFor)
					return err
				})
				if err == nil {
					break
				}
				if errors.Is(err, errDeviceBusy) {
					if attempt >= 5 {
						more = false // a changing set of devices, try next tick
						break
					}
					continue
				}
				var pe *pgconn.PgError
				if attempt >= 5 || (!r.cfg.Screens && !r.cfg.Cameras) || !errors.As(err, &pe) || pe.Code != "40P01" {
					return fmt.Errorf("results: issuing jobs: %w", err)
				}
			}
		}
	}
	return nil
}

// due is a device whose time has come.
type due struct {
	device, space, reason, profile string
	off, first                     bool
	// round says that it's for the next block of a manual round, and nothing else.
	round bool
	// byAge says that it's next because nobody has been due for longer.
	byAge bool
	// cancelled is when the next look is if somebody has cancelled the last one, and it's lost: nobody has said that it ended.
	// Nil: it wasn't cancelled, or somebody has asked for another one since.
	cancelled *time.Time
	// lane is where its job goes.
	lane lane
	// lost says that the last job is lost, and nobody has asked for another one since.
	lost bool
}

// schedKey names a line of the schedule within an organization.
type schedKey struct{ device, space string }

func (d *due) key() schedKey { return schedKey{d.device, d.space} }

var errDeviceBusy = errors.New("results: a device is busy")

const lockDueDevices = `SELECT FROM devices WHERE org_id = $1 AND device_id = ANY($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`

// issueFor deals with some devices of one organization that are due, and reports whether there may be more to do.
func (r *Results) issueFor(ctx context.Context, tx pgx.Tx, org string, waitFor *[]string) (more bool, err error) {
	if r.cfg.Screens || r.cfg.Cameras {
		if err := inventory.LockPictures(ctx, tx, identity.OrgID(org)); err != nil {
			return false, err
		}
	}
	// Two of these processes would each count the places, and fill all that are free.
	if err := lockIssuing(ctx, tx, org); err != nil {
		return false, err
	}
	if len(*waitFor) > 0 {
		if _, err := tx.Exec(ctx, lockDueDevices, org, *waitFor); err != nil {
			return false, err
		}
	}
	if more, err = r.sort(ctx, tx, org); err != nil {
		return false, err
	}
	workers, err := loadCrew(ctx, tx, org, r.cfg.Now())
	if err != nil {
		return false, err
	}
	d, unknown, err := workers.desk(ctx, tx, org, r.cfg.Now(), r.cfg.Never)
	if err != nil {
		return false, err
	}
	more = more || unknown
	for _, c := range workers.circles() {
		again, err := r.issueIn(ctx, tx, org, c, d, waitFor)
		if err != nil {
			return false, err
		}
		more = more || again
	}
	return more, nil
}

// issueIn fills the free places of some workers, and reports whether there may be more to do.
func (r *Results) issueIn(ctx context.Context, tx pgx.Tx, org string, c *circle, at *desk, waitFor *[]string) (more bool, err error) {
	now := r.cfg.Now()
	o, err := r.out(ctx, tx, org, c)
	if err != nil {
		return false, err
	}
	room := min(c.places-o.all, issueBatch)
	if room <= 0 {
		return false, nil
	}
	var free []lane
	for _, l := range c.lanes {
		if o.at[l] < c.at[l] {
			free = append(free, l)
		}
	}
	open, _ := split(free)
	inLine, lineArgs := at.inLine(free, 6)
	var lists [3][]due
	for i, sql := range []string{
		`s.goes_first ORDER BY s.reason = 'requested' DESC, s.due_at`,
		`s.goes_first IS NOT TRUE ORDER BY CASE s.reason WHEN 'requested' THEN 0 WHEN 'address_changed' THEN 1 ELSE 2 END, s.due_at`,
		`s.goes_first IS NOT TRUE ORDER BY s.due_at`,
	} {
		rows, _ := tx.Query(ctx, `
			SELECT s.device_id, s.address_space_id, s.at_site, s.reason, coalesce(e.profile, 'default'), coalesce(e.off, false), coalesce(s.goes_first, false),
				(SELECT j.cancelled_at + coalesce(e.every, $5) FROM enrichment_jobs j WHERE j.org_id = s.org_id AND j.job_id = s.job_id AND j.finished_at IS NULL AND NOT j.block_only AND (s.asked_at > s.issued_at) IS NOT TRUE),
				coalesce(`+issued+` AND (s.asked_at > s.issued_at) IS NOT TRUE, false)
			FROM enrichment_schedule s LEFT JOIN enrichment_choices e USING (org_id, device_id)
			WHERE s.org_id = $1 AND s.address_space_id = ANY($2) AND s.due_at <= $3 AND `+inLine+` AND `+sql+`, s.device_id, s.address_space_id LIMIT $4 FOR UPDATE OF s SKIP LOCKED`,
			append([]any{org, open, now, room, r.cfg.Every}, lineArgs...)...)
		if lists[i], err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (d due, err error) {
			var site *string
			err = row.Scan(&d.device, &d.space, &site, &d.reason, &d.profile, &d.off, &d.first, &d.cancelled, &d.lost)
			d.lane = at.laneOf(d.space, site)
			return d, err
		}); err != nil {
			return false, err
		}
	}
	blocksOn, err := WholeBlocksEnabled(ctx, tx, identity.OrgID(org))
	if err != nil {
		return false, err
	}
	otherDue := len(lists[0])+len(lists[1]) > 0 || o.all > 0
	// The usual scans come first. While one of them has been waiting for more than an hour, nobody gets a block, whoever asked for it.
	late := false
	if blocksOn {
		if late, err = c.late(ctx, tx, org, at, now); err != nil {
			return false, err
		}
	}
	places := room
	if late {
		places = 0
	}
	rounds, err := r.roundsDue(ctx, tx, org, free, at, places, now)
	if err != nil {
		return false, err
	}
	// They come first, but only on their own places. The rest is for everybody else.
	list := c.chooseRounds(&o, rounds, otherDue)
	list = append(list, c.choose(&o, lists[0], lists[1], lists[2])...)
	chosen := len(list)
	if list, err = at.sure(ctx, tx, org, list); err != nil {
		return false, err
	}
	moved := len(list) < chosen
	otherDue = len(lists[0])+len(lists[1]) > 1 || o.all > 1
	if len(list) == 0 {
		return moved, nil
	}
	if r.cfg.Screens || r.cfg.Cameras {
		ids := make([]string, len(list))
		for i, d := range list {
			ids[i] = d.device
		}
		// Configure and inventory writers hold the device before the
		// schedule. Never wait here, even in the second worker circle.
		if _, err := tx.Exec(ctx, lockDueDevices+" NOWAIT", org, ids); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "55P03" {
				*waitFor = append(*waitFor, ids...)
				return false, errDeviceBusy
			}
			return false, err
		}
	}
	exclusions := map[string][]netip.Prefix{}
	var out outbox.Batch
	comparers := map[string]*comparer{}
	skipped := moved
	var longer map[inSpace]bool
	if blocksOn {
		all := make([]inSpace, len(list))
		for i, d := range list {
			all[i] = inSpace{d.device, d.space}
		}
		if longer, err = scannedLonger(ctx, tx, org, all); err != nil {
			return false, err
		}
	}
	for _, d := range list {
		if d.cancelled != nil && d.cancelled.After(now) {
			// Its worker is gone for good, and it stays cancelled.
			if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET due_at = $4, reason = 'scheduled', issued_at = NULL, job_id = NULL WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`,
				org, d.device, d.space, *d.cancelled); err != nil {
				return false, err
			}
			skipped = true
			continue
		}
		if _, ok := exclusions[d.space]; !ok {
			if exclusions[d.space], err = r.exclusions(ctx, tx, org, d.space); err != nil {
				return false, err
			}
			comparers[d.space] = &comparer{tx: tx, org: org, space: d.space, exclusions: exclusions[d.space], now: now, known: map[netip.Prefix]*network{}}
		}
		// What somebody has chosen for a device before stays if only others may get blocks.
		inParts := blocksOn
		if blocksOn && d.profile == "full" {
			if inParts, err = inTrial(ctx, tx, org, d.device); err != nil {
				return false, err
			}
		}
		if d.lost && d.reason == "requested" {
			d.reason = "scheduled" // somebody wanted it then, and that was one scan
		}
		job := r.newJob(org, d.space, d, now, longer[inSpace{d.device, d.space}], inParts)
		if !d.off {
			here, err := at.here(ctx, tx, org, d.device, d.lane)
			if err != nil {
				return false, err
			}
			if job.Targets, job.NearTargets, err = targets(ctx, tx, org, d.space, d.device, exclusions[d.space], here); err != nil {
				return false, err
			}
		}
		if len(contract.Targets(job)) == 0 && !d.round {
			// There's nothing to look at. fillSchedule wakes it up once there is.
			if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET due_at = 'infinity' WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`,
				org, d.device, d.space); err != nil {
				return false, err
			}
			skipped = true
			continue
		}
		if err := comparers[d.space].compare(ctx, d.device, job.GetTargets()); err != nil {
			return false, err
		}
		if err := addPorts(ctx, tx, job, now); err != nil {
			return false, err
		}
		if err := addKnown(ctx, tx, job); err != nil {
			return false, err
		}
		var why withheld
		if d.round {
			if ok, err := r.nextOfRound(ctx, tx, org, d, job, now); err != nil {
				return false, err
			} else if !ok {
				skipped = true
				continue
			}
		} else {
			if why, err = addQuestions(ctx, tx, job, now); err != nil {
				return false, err
			}
			if why.why == "" {
				if err := addNames(ctx, tx, job, now); err != nil {
					return false, err
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET withheld = $4, withheld_ip = $5 WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND (withheld, withheld_ip) IS DISTINCT FROM ($4::text, $5::inet)`,
				org, d.device, d.space, orNull(why.why), orNull(why.ip)); err != nil {
				return false, fmt.Errorf("noting why a device isn't asked: %w", err)
			}
		}
		hasBlock, blockOnly := d.round, d.round
		if !d.round {
			profile.Allow(job.GetProfile(), len(contract.Targets(job)))
			for _, t := range job.GetTargets() {
				if len(t.GetSites()) > 0 {
					job.Profile.TimeLimit = durationpb.New(min(job.GetProfile().GetTimeLimit().AsDuration()+contract.SitesTime, contract.MaxTimeLimit))
				}
			}
			if blocksOn && !late {
				if hasBlock, err = r.attachBlock(ctx, tx, org, d, c, &o, otherDue, job, now); err != nil {
					return false, err
				}
			}
		}
		job.ForSiteId = d.lane.site
		kept := job
		// A job for a block alone takes no pictures. Nor does anybody of a machine or a medical device, whatever is allowed.
		if !blockOnly && why.why != WithheldMachine {
			if err := r.allowScreens(ctx, tx, job, now); err != nil {
				return false, err
			}
			if err := r.allowCameras(ctx, tx, job, now); err != nil {
				return false, err
			}
			if kept, err = r.allowUploads(ctx, tx, job, now); err != nil {
				return false, err
			}
		}
		stored, err := proto.Marshal(kept)
		if err != nil {
			return false, err
		}
		for _, p := range exclusions[d.space] {
			job.Exclusions = append(job.Exclusions, contract.Prefix(p))
		}
		if err := contract.CheckJob(job); err != nil {
			return false, err
		}
		var screens, cameras []uint32
		for _, screen := range job.GetScreens() {
			screens = append(screens, screen.GetPort())
		}
		for _, camera := range job.GetCameras() {
			cameras = append(cameras, camera.GetPort())
		}
		if len(screens)+len(cameras) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE active_services SET picture_issued_at = $4 WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`
				AND address_space_id = $3 AND transport = 'tcp' AND ((protocol = 'vnc' AND port = ANY($5::integer[])) OR (protocol = 'rtsp' AND port = ANY($6::integer[])))`,
				org, d.device, d.space, now, screens, cameras); err != nil {
				return false, err
			}
		}
		totalLimit := job.GetProfile().GetTimeLimit().AsDuration()
		if hasBlock {
			if bl := job.GetBlock().GetTimeLimit().AsDuration(); bl > 0 {
				if blockOnly {
					totalLimit = bl
				} else {
					totalLimit += bl
				}
			}
		}
		lost := job.GetStartBefore().AsTime().Add(totalLimit + lostAfter)
		if _, err := tx.Exec(ctx, `
			INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, goes_first, by_age, lost_at, screen_grant, camera_grant, screen_ports, camera_ports, has_block, block_only, web_pictures, for_site_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, `+grantSQL("$3", "vnc")+`, `+grantSQL("$3", "camera")+`, $11, $12, $13, $14, $15, $16)`,
			org, job.GetJobId(), d.device, d.space, now, job.GetStartBefore().AsTime(), stored, d.first, d.byAge, lost, screens, cameras, hasBlock, blockOnly, len(job.GetUploads()) > 0, orNull(d.lane.site)); err != nil {
			return false, err
		}
		// The next block of a round can come in the same moment in which the one before it ended.
		if _, err := tx.Exec(ctx, `
			UPDATE enrichment_schedule SET due_at = $4, job_id = $5, issued_at = CASE WHEN $7 THEN greatest($6::timestamptz, finished_at + interval '1 microsecond') ELSE $6 END, reason = $8,
				asked_at = CASE WHEN asked_at > $6 THEN $6 ELSE asked_at END WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`,
			org, d.device, d.space, lost, job.GetJobId(), now, blocksOn, d.reason); err != nil {
			return false, err
		}
		out.EnrichJobAt(org, d.space, d.lane.site, d.device, job)
	}
	return skipped || len(list) >= issueBatch, out.Write(ctx, tx)
}

func (r *Results) newJob(org, space string, d due, now time.Time, longer, inParts bool) *enrichv1.Job {
	p := profile.Default()
	if longer {
		// It has to be known of every device whether it's a machine before anything in its range gets a block.
		p = profile.DefaultWithReadOnly()
	}
	if d.profile == "full" && !inParts { // or else that comes a seventh at a time
		p = profile.Full()
	}
	reason := map[string]enrichv1.JobReason{
		"new_device": enrichv1.JobReason_JOB_REASON_NEW_DEVICE, "address_changed": enrichv1.JobReason_JOB_REASON_ADDRESS_CHANGED,
		"requested": enrichv1.JobReason_JOB_REASON_REQUESTED,
	}[d.reason]
	if reason == 0 {
		reason = enrichv1.JobReason_JOB_REASON_SCHEDULED
		if d.first { // it was found without anybody asking
			reason = enrichv1.JobReason_JOB_REASON_NEW_DEVICE
		}
	}
	return &enrichv1.Job{
		JobId: db.NewID(), OrgId: org, AddressSpaceId: space, DeviceId: d.device, Reason: reason,
		IssuedAt: timestamppb.New(now), StartBefore: timestamppb.New(now.Add(r.cfg.StartWithin)), Profile: p,
	}
}

// exclusions returns what a job in this address space has to leave alone.
func (r *Results) exclusions(ctx context.Context, tx pgx.Tx, org, space string) ([]netip.Prefix, error) {
	rows, _ := tx.Query(ctx, `SELECT cidr FROM exclusions WHERE org_id = $1 AND (address_space_id IS NULL OR address_space_id = $2)
		UNION SELECT cidr FROM ranges WHERE org_id = $1 AND address_space_id = $2 AND NOT port_scan ORDER BY cidr`, org, space)
	list, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	if err != nil {
		return nil, fmt.Errorf("reading the exclusions: %w", err)
	}
	list = append(list, r.cfg.Never...)
	if len(list) > contract.MaxExclusions {
		// Leaving some out would mean touching what somebody has excluded.
		return nil, fmt.Errorf("address space %s has more than %d exclusions, which is more than a job can carry", space, contract.MaxExclusions)
	}
	return list, nil
}

// targets returns the addresses that a device has in an address space, without the ones that
// several hosts are using right now or keep taking from each other, the ones that are excluded, and those
// that could be a stranger's. near are those that could be, but not if they turn out to be on the worker's
// own network. Unless here is nil, it's only those that it has: see desk.here.
func targets(ctx context.Context, tx pgx.Tx, org, space, device string, exclusions []netip.Prefix, here map[netip.Addr]bool) (all, near []*enrichv1.Target, err error) {
	rows, _ := tx.Query(ctx, `
		SELECT b.ip, b.generation, NOT `+inventory.Ours+` AS near FROM bindings b
		WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.device_id = $3 AND b.closed_at IS NULL AND NOT b.contested AND b.generation > 0 AND `+settled+` AND `+scannable+` AND `+invited+`
		ORDER BY near, b.last_held DESC, b.ip`, org, space, device)
	type address struct {
		IP         netip.Addr
		Generation int64
		Near       bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[address])
	if err != nil {
		return nil, nil, err
	}
	for _, a := range list {
		ip := a.IP.Unmap()
		if here != nil && !here[ip] || ip.IsLinkLocalUnicast() || slices.ContainsFunc(exclusions, func(p netip.Prefix) bool { return p.Contains(ip) }) || len(all)+len(near) == contract.MaxTargets {
			continue
		}
		t := &enrichv1.Target{Ip: ip.AsSlice(), Generation: a.Generation}
		if a.Near {
			near = append(near, t)
		} else {
			all = append(all, t)
		}
	}
	return all, near, nil
}

// scannable is an SQL condition: that a worker may connect to the address of the binding b, if only from the
// same network.
var scannable = `(` + inventory.Ours + ` OR ` + inventory.Near + `)`

func outcomeName(o enrichv1.JobOutcome) string {
	switch o {
	case enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE:
		return "complete"
	case enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT:
		return "cut_short"
	case enrichv1.JobOutcome_JOB_OUTCOME_REFUSED:
		return "refused"
	}
	return "unknown"
}

// endJob notes with a job that it has ended. It reports whether that's news: one that's complete stays that. A job that
// was cut short because its worker stopped can still be finished by another one.
func endJob(ctx context.Context, tx pgx.Tx, org string, j *enrichv1.Job, outcome, worker string, at time.Time) (bool, error) {
	done, err := tx.Exec(ctx, `
		UPDATE enrichment_jobs SET finished_at = $3, outcome = $4, worker_id = $5
		WHERE org_id = $1 AND job_id = $2 AND outcome IS DISTINCT FROM 'complete' AND NOT phase1_done`, org, j.GetJobId(), at, outcome, worker)
	return err == nil && done.RowsAffected() > 0, err
}

// finished notes that a job's last result is there, and when the device is due next. It returns how many
// looks in a row have been cut short by now, with this one.
func (r *Results) finished(ctx context.Context, tx pgx.Tx, org string, j *enrichv1.Job, outcome enrichv1.JobOutcome, have *run, cancelled bool) (short int, err error) {
	worker, at := have.end.worker, have.end.at
	keptOut := outcome == enrichv1.JobOutcome_JOB_OUTCOME_REFUSED && len(have.refusals) > 0
	// Where the worker is doesn't change that soon. The device's page says so.
	tooFar := keptOut && !slices.ContainsFunc(have.refusals, func(f Refusal) bool { return f.Why != RefusedTooFar })
	name := outcomeName(outcome)
	if first, err := endJob(ctx, tx, org, j, name, worker, at); err != nil || !first {
		return 0, err
	}
	if outcome != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED && have.used { // or else nothing is known of it yet
		if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET goes_first = false WHERE org_id = $1 AND device_id = $2 AND goes_first IS DISTINCT FROM false`, org, j.GetDeviceId()); err != nil {
			return 0, err
		}
	}
	// Some earlier, some later, so that what was found together isn't always looked at together.
	spread := 0.9 + 0.2*rand.Float64() //nolint:gosec // it only spreads them out
	err = tx.QueryRow(ctx, `
		WITH now AS (
			SELECT s.device_id, coalesce(e.every, $8::interval) AS every, CASE
				WHEN $6 = 'complete' THEN 0
				WHEN $6 <> 'cut_short' THEN s.short_looks
				-- A second worker can cut the same job short, and the same message can come twice.
				WHEN s.finished_at >= s.issued_at THEN greatest(s.short_looks, 1)
				ELSE s.short_looks + 1 END AS short_looks, CASE
				WHEN $6 <> 'refused' THEN 0
				WHEN NOT $11 THEN s.refused_looks
				WHEN s.finished_at >= s.issued_at THEN greatest(s.refused_looks, 1)
				ELSE s.refused_looks + 1 END AS refused_looks
			FROM enrichment_schedule s LEFT JOIN enrichment_choices e ON e.org_id = s.org_id AND e.device_id = s.device_id
			WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $4)
		UPDATE enrichment_schedule s SET finished_at = greatest($5::timestamptz, s.issued_at), outcome = $6, short_looks = now.short_looks, refused_looks = now.refused_looks, refusals = $14, silent = $15, cancelled = $17,
			stopped_at = CASE WHEN $16 THEN $5::timestamptz ELSE s.stopped_at END, stopped_looks = CASE WHEN $16 AND s.finished_at >= s.issued_at THEN greatest(s.stopped_looks, 1) WHEN $16 THEN s.stopped_looks + 1 WHEN $6 = 'complete' THEN 0 ELSE s.stopped_looks END,
			reason = CASE WHEN s.asked_at > s.issued_at THEN s.reason ELSE 'scheduled' END,
			due_at = CASE
				WHEN s.asked_at > s.issued_at THEN $5::timestamptz
				WHEN $11 AND NOT $12 THEN $5::timestamptz + least($13::interval * 2 ^ least(now.refused_looks - 1, 20), now.every)
				WHEN $6 = 'refused' AND NOT $12 THEN $5::timestamptz + $7::interval
				-- Not if the device has stopped answering: whatever that was, it would come again.
				WHEN $6 = 'cut_short' AND now.short_looks = 1 AND NOT $16 THEN $5::timestamptz + least($10::interval, now.every)
				ELSE $5::timestamptz + $9::float8 * now.every END
		FROM now WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $4
		RETURNING s.short_looks`,
		org, j.GetDeviceId(), j.GetAddressSpaceId(), j.GetJobId(), at, name, refusedWait, r.cfg.Every, spread, cutShortWait,
		keptOut, tooFar, keptOutWait, append([]Refusal{}, have.refusals...), have.looked && !have.answered, have.stopped, cancelled).Scan(&short)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil // there's a newer job
	}
	return short, err
}

// These short-lived scheduling records expire by the wall clock. The history needed to undo a merge uses trusted time.
func (r *Results) forgetScheduling(ctx context.Context, now time.Time) error {
	kept := jobsKept
	if waiting, err := r.waiting(ctx); err != nil || waiting { // if it can't be found out, there may be some
		kept = jobsKeptWaiting
	}
	if _, err := r.pool.Exec(ctx, `DELETE FROM enrichment_jobs WHERE issued_at < $1`, now.Add(-kept)); err != nil {
		return fmt.Errorf("results: forgetting old jobs: %w", err)
	}
	if _, err := r.pool.Exec(ctx, `DELETE FROM tried_ports WHERE tried_at < $1`, now.Add(-triedKept)); err != nil {
		return fmt.Errorf("results: forgetting which ports have been tried: %w", err)
	}
	// After a week, they're all full again, and people can hear of the next time.
	if _, err := r.pool.Exec(ctx, `DELETE FROM first_scan_allowances WHERE at < $1`, now.Add(-7*24*time.Hour)); err != nil {
		return fmt.Errorf("results: forgetting how many new devices went first: %w", err)
	}
	return nil
}

// clean ends what isn't true any more without anybody having said so.
func (r *Results) clean(ctx context.Context) error {
	if err := r.afterAWrongClock(ctx); ctx.Err() != nil {
		return err
	} else if err != nil { // the rest goes on beside wrong times, as it did until now
		r.log.ErrorContext(ctx, "couldn't put right what a wrong clock has written; trying again", "error", err)
	}
	now := r.cfg.Now()
	if err := r.forgetScheduling(ctx, now); err != nil {
		return err
	}
	if err := r.fillSchedule(ctx, now); err != nil {
		return err
	}
	if err := r.forgetLooks(ctx, now); err != nil {
		return err
	}
	if err := r.forgetPages(ctx, now); err != nil {
		return err
	}
	if err := r.forgetUploads(ctx, now); err != nil {
		return err
	}
	for _, do := range []func(context.Context, time.Time) error{r.eyesAnswered, r.restOver, r.forgetTrouble} {
		if err := do(ctx, now); err != nil {
			return err
		}
	}
	if err := r.forgetStandIns(ctx, now); err != nil {
		return err
	}
	rows, _ := r.pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY org_id`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[identity.OrgID])
	if err != nil {
		return fmt.Errorf("results: %w", err)
	}
	// What undoing a merge still needs mustn't seem to be old only because the clock has jumped ahead.
	trusted, err := r.cfg.trusted(ctx, r.pool, now)
	if err != nil {
		return fmt.Errorf("results: %w", err)
	}
	for _, org := range orgs {
		if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			return r.recall(ctx, tx, string(org))
		}); err != nil {
			return err
		}
		// By itself, so that it isn't in anybody's way with the locks that it takes back jobs with. The next round still comes after it.
		if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error { return r.lookAgain(ctx, tx, string(org)) }); err != nil {
			return err
		}
		if err := r.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error { return carrySites(ctx, tx, org, "", nil) }); err != nil {
			return err
		}
		if err := r.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
			if err := carryOver(ctx, tx, org, "", nil); err != nil {
				return err
			}
			if err := bringBack(ctx, tx, org, now, r.cfg.CertWarning); err != nil {
				return err
			}
			if err := tellClosings(ctx, tx, org, now.Add(-sameTime)); err != nil {
				return err
			}
			if err := endMoved(ctx, tx, org, now); err != nil {
				return err
			}
			if err := r.warnAboutCertificates(ctx, tx, org, now); err != nil {
				return err
			}
			return expireCertificates(ctx, tx, org, now)
		}); err != nil {
			return fmt.Errorf("results: cleaning up: %w", err)
		}
		if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error { return cutDownLast(ctx, tx, string(org)) }); err != nil {
			return err
		}
		if err := r.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
			return cleanLastScans(ctx, tx, org, trusted.Add(-inventory.EvidenceKept))
		}); err != nil {
			return err
		}
	}
	return nil
}

// fillSchedule makes sure that every device with an address is in the schedule. Ingest only asks
// for a look at what's new. That leaves out devices from before there was any of this, and ones
// that come back to the address that they had.
func (r *Results) fillSchedule(ctx context.Context, now time.Time) error {
	// What targets leaves out is left out here too, or else it would be due again every minute.
	reachable := `b.closed_at IS NULL AND NOT b.contested AND b.generation > 0 AND ` + settled + ` AND ` + scannable + `
		AND NOT b.ip <<= '169.254.0.0/16' AND NOT b.ip <<= 'fe80::/10' AND NOT b.ip <<= ANY($2::cidr[])
		AND NOT EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = b.org_id AND (x.address_space_id IS NULL OR x.address_space_id = b.address_space_id) AND x.cidr >>= b.ip)
		AND ` + wanted + ` AND ` + invited + `
		AND NOT EXISTS (SELECT 1 FROM enrichment_choices e WHERE e.org_id = b.org_id AND e.device_id = b.device_id AND e.off)`
	for _, sql := range []string{
		`UPDATE enrichment_schedule s SET due_at = $1 WHERE s.due_at = 'infinity' AND EXISTS (SELECT 1 FROM bindings b
			WHERE b.org_id = s.org_id AND b.device_id = s.device_id AND b.address_space_id = s.address_space_id AND ` + reachable + `)`,
		`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason)
			SELECT DISTINCT b.org_id, b.device_id, b.address_space_id, $1::timestamptz, 'scheduled' FROM bindings b
			WHERE b.device_id IS NOT NULL AND ` + reachable + ` AND NOT EXISTS (SELECT 1 FROM enrichment_schedule s
				WHERE s.org_id = b.org_id AND s.device_id = b.device_id AND s.address_space_id = b.address_space_id)
			ON CONFLICT DO NOTHING`,
	} {
		if _, err := r.pool.Exec(ctx, sql, now, append([]netip.Prefix{}, r.cfg.Never...)); err != nil {
			return fmt.Errorf("results: filling the schedule: %w", err)
		}
	}
	// Where the firewall guard on a worker's host has kept it out, it's different as soon as somebody has changed that, or once a worker is there again that
	// was away: it may be the one that gets in.
	// Until then, there's a try now and then. It starts to count anew, too: one more that's refused isn't the eighth in a row. Whatever can't be
	// scanned at all is due at no time, and the first of the statements above sees to that.
	// It can be hundreds of rows, so it takes them in the order in which everybody does.
	if _, err := r.pool.Exec(ctx, `WITH wake AS (SELECT s.org_id, s.device_id, s.address_space_id FROM enrichment_schedule s WHERE `+keptOut("$1")+`
		AND EXISTS (SELECT 1 FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id)
			WHERE a.org_id = s.org_id AND a.address_space_id = s.address_space_id 
				-- Or one has got its sites since. Before, whoever came first took the job, and could have been at the wrong site. Until all of
				-- them have heard of the sites, that goes on for a moment.
				AND (w.guard_reach_at > s.finished_at OR w.joined_at > s.finished_at OR EXISTS (SELECT 1 FROM worker_sites l WHERE l.org_id = w.org_id AND l.worker_id = w.worker_id AND l.added_at + interval '2 minutes' > s.finished_at)))
			ORDER BY s.org_id COLLATE "C", s.device_id COLLATE "C", s.address_space_id COLLATE "C" FOR UPDATE)
		UPDATE enrichment_schedule s SET due_at = $1, refused_looks = 0 FROM wake WHERE s.org_id = wake.org_id AND s.device_id = wake.device_id AND s.address_space_id = wake.address_space_id`, now); err != nil {
		return fmt.Errorf("results: looking where workers get to by now: %w", err)
	}
	// The ones that are part of another device now. A retired one can come back, and keeps when it was
	// first scanned. Without an address, it isn't due. But there'd be a row for every visitor that ever came.
	if _, err := r.pool.Exec(ctx, `DELETE FROM enrichment_schedule s USING devices d
		WHERE d.org_id = s.org_id AND d.device_id = s.device_id AND (d.status = 'merged' OR d.status = 'retired' AND d.visitor_since IS NOT NULL)`); err != nil {
		return fmt.Errorf("results: clearing the schedule: %w", err)
	}
	return nil
}

// endMoved ends the services at addresses that aren't their device's any more. A device that has
// only gone quiet keeps the ones at its last addresses, unless someone else has the address now, and
// so does one that has to share its address for a while. It's gone quiet as soon as it has no address
// left in the address space, which is well before it counts as stale.
func endMoved(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	// Process whole devices (up to 200 per tick) and lock devices before active_services so a device
	// is never sliced across batches and snapshotMoved follows deletion.Delete's devices -> active_services
	// lock order.
	movedCond := `o.org_id = $1 AND NOT EXISTS (
				SELECT 1 FROM bindings b LEFT JOIN devices d USING (org_id, device_id)
				WHERE b.org_id = o.org_id AND b.address_space_id = o.address_space_id AND b.ip = o.ip
					AND (b.closed_at IS NULL AND (b.generation = o.generation OR ` + sameDevice("o") + `)
						OR b.generation = o.generation AND d.status NOT IN ('merged', 'retired')
							AND NOT EXISTS (SELECT 1 FROM bindings n WHERE n.org_id = b.org_id AND n.address_space_id = b.address_space_id AND n.closed_at IS NULL
								AND (n.device_id = b.device_id OR n.ip = b.ip))))`
	rows, _ := tx.Query(ctx, `
		SELECT DISTINCT coalesce(al.new_device_id, o.device_id)
		FROM active_services o
		LEFT JOIN device_aliases al ON al.org_id = o.org_id AND al.old_device_id = o.device_id
		WHERE `+movedCond+`
		ORDER BY 1 LIMIT 200`, org)
	devs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("results: finding devices with moved services: %w", err)
	}
	if len(devs) == 0 {
		return nil
	}
	if _, err := deletion.Held(ctx, tx, string(org), devs); err != nil {
		return err
	}
	return end(ctx, tx, `
		DELETE FROM active_services s WHERE s.ctid = ANY(ARRAY(
			SELECT o.ctid FROM active_services o
			WHERE `+movedCond+`
				AND (o.device_id = ANY($3) OR o.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = ANY($3)))
			FOR UPDATE SKIP LOCKED))
		RETURNING `+endedColumns+`, $2::timestamptz, 'moved'`, org, now, devs)
}

// expireCertificates has the devices indexed again whose certificates have run out.
func expireCertificates(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time) error {
	rows, _ := tx.Query(ctx, `
		UPDATE active_services s SET cert_expired = true
		WHERE s.org_id = $1 AND NOT s.cert_expired AND s.cert_not_after <= $2 RETURNING `+holder, org, now)
	devices, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return err
	}
	for _, d := range devices {
		tx.Touch(d)
	}
	return nil
}

// Forget observations after 90 days. A login or a screen that disappeared after
// viewing is a standing block, not an observation that can expire.
const forgetScreens = `DELETE FROM screen_looks WHERE looked_at < $1 AND still_there IS DISTINCT FROM false AND outcome <> 'password'`
const forgetCameras = `DELETE FROM camera_looks WHERE looked_at < $1 AND outcome <> 'login'`

func (r *Results) forgetLooks(ctx context.Context, now time.Time) error {
	for _, q := range []string{forgetScreens, forgetCameras} {
		if _, err := r.pool.Exec(ctx, q, now.Add(-90*24*time.Hour)); err != nil {
			return fmt.Errorf("results: forgetting old picture observations: %w", err)
		}
	}
	return nil
}
