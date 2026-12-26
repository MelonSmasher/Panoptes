package results

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/called"
)

// This is what people see and decide about trying every TCP port, a seventh a day: what it takes, and who's left out. blocks.go
// does it.

// WholeBlocksAllowed reports whether any device here may have that done, be it that this version has it or that EnvOnly names some. Until then,
// nothing of it is to be seen anywhere.
func WholeBlocksAllowed() bool { return WholeBlocksAllowedIn(context.Background()) }

// WholeBlocksAllowedIn is the same for a context from AsResultsDo.
func WholeBlocksAllowedIn(ctx context.Context) bool { return blocksInThisVersion(ctx) }

// EveryPortAnswered reports whether somebody has decided about it, either way.
func EveryPortAnswered(ctx context.Context, q db.Querier, org identity.OrgID) (answered bool, err error) {
	err = q.QueryRow(ctx, `SELECT every_port_answered FROM organizations WHERE org_id = $1`, org).Scan(&answered)
	return answered, err
}

// AnswerEveryPort notes that somebody has decided. It reports whether nobody had before.
func AnswerEveryPort(ctx context.Context, tx pgx.Tx, org identity.OrgID) (first bool, err error) {
	tag, err := tx.Exec(ctx, `UPDATE organizations SET every_port_answered = true WHERE org_id = $1 AND NOT every_port_answered`, org)
	return tag.RowsAffected() > 0, err
}

// ForgetFullScans takes back that some devices are to be scanned on all ports at once, every day. It's for those that the stored yes is about,
// whatever the setting says by now, and does nothing without one. So call it after a yes is stored, and before a no is.
func ForgetFullScans(ctx context.Context, tx pgx.Tx, org identity.OrgID) error {
	var names []string
	if err := tx.QueryRow(ctx, `SELECT every_port_names FROM organizations WHERE org_id = $1 AND whole_blocks`, org).Scan(&names); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	t, err := trialNow(ctx, tx, string(org), names)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE enrichment_settings SET profile = 'default' WHERE org_id = $1 AND profile = 'full' AND ($3 OR device_id = ANY ($2::text[]))`, org, append([]string{}, t.devices...), len(names) == 0)
	return err
}

// ErrNoRange means that there's no such range.
var ErrNoRange = errors.New("there's no such range")

// LeaveRangeOut leaves a range out of it, or takes it in again, and reports whether that's a change. The database makes a
// stop of it, which ends what's running there.
func LeaveRangeOut(ctx context.Context, tx pgx.Tx, org identity.OrgID, id string, off bool) (changed bool, err error) {
	var before bool
	err = tx.QueryRow(ctx, `SELECT every_port_off FROM ranges WHERE org_id = $1 AND range_id = $2 FOR UPDATE`, org, id).Scan(&before)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNoRange
	}
	if err != nil || before == off {
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE ranges SET every_port_off = $3 WHERE org_id = $1 AND range_id = $2`, org, id, off)
	return true, err
}

// SwitchedOff reports whether somebody has left out a range that the device is in.
func SwitchedOff(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID, space string) (off bool, err error) {
	err = q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ranges r JOIN bindings b ON b.org_id = r.org_id AND b.address_space_id = r.address_space_id AND r.cidr >>= b.ip
		WHERE r.org_id = $1 AND r.address_space_id = $3 AND r.every_port_off AND b.device_id = $2 AND b.closed_at IS NULL)`, org, device, space).Scan(&off)
	return off, err
}

// RangeForPorts returns one range.
func RangeForPorts(ctx context.Context, q db.Querier, org identity.OrgID, id string) (RangeOfPorts, error) {
	machines, _, err := leftOut(ctx, q, string(org))
	if err != nil {
		return RangeOfPorts{}, err
	}
	list, err := rangesOfPorts(ctx, q, org, machines)
	if err != nil {
		return RangeOfPorts{}, err
	}
	if i := slices.IndexFunc(list, func(r RangeOfPorts) bool { return r.ID == id }); i >= 0 {
		return list[i], nil
	}
	return RangeOfPorts{}, ErrNoRange
}

// EveryPort is what trying every port takes, and who's left out.
type EveryPort struct {
	Estimates []Estimate
	Ranges    []RangeOfPorts
	// Machines and Printers are left out by themselves, and so are Neighbors, which share a range with a machine.
	Machines, Printers LeftOut
	Neighbors          int
	// Troubled are those that have stopped answering too often, or take every connection.
	Troubled LeftOut
	// Unscanned are those whose usual scans don't get to their end, for longer than others in their range wait for that. They could be machines.
	Unscanned LeftOut
	// Trial are the only devices that it's tried with for now, and TrialUnknown is how many of the IDs that EnvOnly names fit none. Then all of
	// the above is only about those, or their neighbors. Nil: it's for all of them.
	Trial        *LeftOut
	TrialUnknown int
	// TrialMissing are the IDs that have to be named, too, before some of them take part, with what the device is called.
	TrialMissing []NamedDevice
	// Standstill is why nobody gets a part. Nil: somebody does, or it's off, or everybody is left out.
	Standstill *Standstill
}

// Standstill says why no device has had a part for longer than quietFor.
type Standstill struct {
	// Last is when the last part ended. Zero: there hasn't been one.
	Last time.Time
	// Why keeps most of them from it, and Because is the device that it's about, if it's one. BlockWhyNone: nothing does.
	Why     BlockWhy
	Because NamedDevice
	// Next is when the next usual scan is due that can take a part along. Zero: each device has to have one without a part first.
	Next time.Time
}

// LeftOut is how many devices are left out for a reason, and the first few of them.
type LeftOut struct {
	Total int
	First []NamedDevice
}

// NamedDevice is a device, and what to call it.
type NamedDevice struct{ ID, Name string }

// RangeOfPorts is a range, and whether every port is tried there.
type RangeOfPorts struct {
	ID, SpaceID, SpaceName string
	Network                netip.Prefix
	Off                    bool
	// Because is the machine because of which it's left out by itself. Its ID is empty if there's none.
	Because NamedDevice
}

// Limit is what keeps a round from ending within a week.
type Limit string

// The limits, and what can be wrong.
const (
	LimitedByWorkers Limit = "workers"
	LimitedByRouters Limit = "routers"
)

// Estimate is what a round takes in one address space.
type Estimate struct {
	SpaceID, SpaceName string
	// Devices take part in it, and Routed is how many of them may be behind a router, as seen from a worker.
	Devices, Routed int
	// Silent answer nobody but their eye. They get a little of it each day, which takes months, and don't count in Devices.
	Silent int
	// Days is how long a round over all of them takes, or 0 if it doesn't fit in at all.
	Days  int
	Limit Limit
	// Workers are there, and WorkersNeeded is how many it takes for a week, or 0 if more don't help or aren't needed.
	Workers, WorkersNeeded int
	// PerHour is how many connections an hour that is, and MostPerHour how many go through routers at most, for all scans.
	PerHour, MostPerHour int
	// OldWorker says that one of the workers doesn't know how to do it.
	OldWorker bool
	// Measured says that it goes by scans here, and not by how long they usually take.
	Measured bool
}

const (
	// roundDays is how many days a round has.
	roundDays = profile.BlockCount
	// firstLeftOut is how many devices are named for each reason.
	firstLeftOut = 5
	// mostOnTrial is the same for those that it's only tried with.
	mostOnTrial = 50
	// measuredFor is how far back scans count.
	measuredFor = 7 * 24 * time.Hour
	// usualSeconds is how long the usual scan of a device takes that nobody has measured.
	usualSeconds = 140
	// busiest is which part of the workers' places the usual scans can take before there's no time for anything else.
	busiest = 0.7
	day24   = 24 * 60 * 60
	// mostWorkers is where looking for enough of them ends.
	mostWorkers = 1000
	// quietFor is how long there's no part before somebody should hear why. A device has one a day, and its scans are up to 27 hours apart.
	quietFor = 27 * time.Hour
	// askedWhy is how many devices are asked for it, those first that are due first.
	askedWhy = 20
)

// partPorts is how many ports a seventh has, and usualPorts how many a usual scan tries where every port is tried as well.
var (
	partPorts  = float64(65535) / roundDays
	usualPorts = func() float64 {
		ports, _ := contract.PortsIn(profile.DefaultWithReadOnly().GetTcpPorts())
		return float64(len(ports.List()))
	}()
)

// partSeconds is how long a seventh of a device takes, going by how long a usual scan takes there. One that refuses
// takes three minutes at 50 a second, and one that says nothing takes 15 at 20 at a time, two seconds each. Asking whether it's still
// there comes on top.
func partSeconds(usual float64) float64 {
	return min(max(usual*partPorts/usualPorts, partPorts/50+10), partPorts/10+30)
}

// team is some address spaces with the workers that they share.
type team struct {
	// workers there are, places they have, and forRounds how many of those a round may take.
	workers, places, forRounds int
	// busy is how many seconds a day the usual scans take in one place, and need how many a seventh of each device takes.
	busy, need float64
}

// days returns how long the workers take for a round, or 0 if they have no time for it, and how many of them it takes for a week.
func (t team) days() (days, workers int) {
	if t.places == 0 || t.workers == 0 {
		return 0, 0
	}
	if days = t.with(t.workers); days == roundDays {
		return days, 0
	}
	for n := t.workers + 1; n <= mostWorkers; n++ {
		if t.with(n) == roundDays {
			return days, n
		}
	}
	return days, 0
}

// with returns how long a round takes with so many workers like these. The usual scans come first. A device's part comes with its
// daily scan, and if all places for that are taken just then, it's left out that day. Scans are spread over the day by chance.
func (t team) with(workers int) int {
	more := float64(workers) / float64(t.workers)
	places, forRounds := float64(t.places)*more, math.Floor(float64(t.forRounds)*more)
	busy, need := t.busy/day24, t.need/day24 // in places
	free := min(forRounds, places-busy)
	if busy > busiest*places || free <= 0 {
		return 0
	}
	return int(math.Round(max(roundDays/(1-allTaken(need, int(forRounds))), roundDays*need/free, roundDays)))
}

// allTaken is how likely it is that all places are taken if so many are needed on average (Erlang's formula B).
func allTaken(needed float64, places int) float64 {
	taken := 1.0
	for n := 1; n <= places; n++ {
		taken = needed * taken / (float64(n) + needed*taken)
	}
	return taken
}

// throughRouters returns how long a round takes if everything goes through routers, with so many connections a minute
// for all scans, or 0 if the usual scans leave no room.
func throughRouters(perMinute, scanned, devices int) int {
	free := float64(perMinute)*24*60 - float64(scanned)*usualPorts
	need := float64(devices) * partPorts
	switch {
	case need == 0:
		return roundDays
	case free <= 0:
		return 0
	}
	return max(roundDays, int(math.Ceil(roundDays*need/free)))
}

// perHour is how many connections an hour a round makes.
func perHour(devices, days int) int {
	if days == 0 {
		return 0
	}
	return int(math.Round(float64(devices) * partPorts * roundDays / float64(days) / 24))
}

// EveryPortNow says what it takes and who's left out. The transaction is only for reading.
func EveryPortNow(ctx context.Context, tx pgx.Tx, org identity.OrgID, now time.Time) (*EveryPort, error) {
	fail := func(err error) (*EveryPort, error) {
		return nil, fmt.Errorf("results: working out what trying every port takes: %w", err)
	}
	out := &EveryPort{}
	machines, printers, err := leftOut(ctx, tx, string(org))
	if err != nil {
		return fail(err)
	}
	if out.Ranges, err = rangesOfPorts(ctx, tx, org, machines); err != nil {
		return fail(err)
	}
	trial, err := trialOf(ctx, tx, org, out)
	if err != nil {
		return fail(err)
	}
	var blocked []string
	for _, r := range out.Ranges {
		if r.Because.ID != "" {
			blocked = append(blocked, r.ID)
		}
	}
	workers, err := loadCrew(ctx, tx, string(org), now)
	if err != nil {
		return fail(err)
	}
	since := now.Add(-measuredFor)
	// A device isn't behind a router if all workers there are in its network, and if it has an open port: that's how a worker finds out. That
	// a host has an interface in a network, its firewall guard says, and an eye that's on the same one has the range.
	rows, _ := tx.Query(ctx, `
		WITH there AS (
			SELECT a.address_space_id, w.guard_reach, w.worker_id FROM workers w JOIN worker_address_spaces a USING (org_id, worker_id)
			WHERE w.org_id = $1 AND w.checked_at > $7 AND EXISTS (SELECT 1 FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL)),
		beside AS (
			SELECT r.address_space_id, r.cidr FROM ranges r WHERE r.org_id = $1 AND r.kind = 'attached'
				-- Only those that scan at the range's site.
				AND EXISTS (SELECT 1 FROM there t WHERE t.address_space_id = r.address_space_id AND t.worker_id IN (SELECT worker_id FROM scan_workers($1, r.address_space_id, r.site_id, $8)))
				AND NOT EXISTS (SELECT 1 FROM there t WHERE t.address_space_id = r.address_space_id AND t.worker_id IN (SELECT worker_id FROM scan_workers($1, r.address_space_id, r.site_id, $8))
					AND NOT coalesce(t.guard_reach -> 'open' @> jsonb_build_array(jsonb_build_object('network', r.cidr::text, 'interface', r.interface)), false))),
		took AS (
			SELECT j.device_id, j.address_space_id, least(extract(epoch FROM r.ended_at - j.issued_at), 3600)::float8 AS seconds
			FROM enrichment_jobs j CROSS JOIN LATERAL (SELECT max(r.ended_at) AS ended_at FROM enrichment_runs r WHERE r.org_id = $1 AND r.job_id = j.job_id AND NOT r.is_block AND r.looked) r
			WHERE j.org_id = $1 AND j.issued_at > $2 AND NOT j.block_only AND r.ended_at > j.issued_at),
		each AS (SELECT device_id, address_space_id, avg(seconds) AS seconds, sum(seconds) AS busy FROM took GROUP BY 1, 2)
		SELECT s.device_id, s.address_space_id, e.seconds, coalesce(e.busy, 0), s.silent AND NOT EXISTS (SELECT 1 FROM active_services p WHERE p.org_id = $1 AND p.device_id = s.device_id AND p.address_space_id = s.address_space_id AND p.transport = 'tcp'),
			EXISTS (SELECT 1 FROM active_services p JOIN beside n ON n.address_space_id = p.address_space_id AND n.cidr >>= p.ip
				WHERE p.org_id = $1 AND p.device_id = s.device_id AND p.address_space_id = s.address_space_id AND p.transport = 'tcp'),
			CASE WHEN EXISTS (SELECT 1 FROM bindings b JOIN ranges r ON r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.every_port_off AND r.cidr >>= b.ip
					WHERE b.org_id = $1 AND b.device_id = s.device_id AND b.address_space_id = s.address_space_id AND b.closed_at IS NULL) THEN 'off'
				WHEN s.device_id = ANY ($3) THEN 'machine' WHEN s.device_id = ANY ($4) THEN 'printer'
				WHEN EXISTS (SELECT 1 FROM bindings b JOIN ranges r ON r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.range_id = ANY ($5) AND r.cidr >>= b.ip
					WHERE b.org_id = $1 AND b.device_id = s.device_id AND b.address_space_id = s.address_space_id AND b.closed_at IS NULL) THEN 'neighbor'
				WHEN o.reason IN ('machine', 'printer') THEN o.reason
				WHEN s.stopped_looks >= $6 OR o.reason IS NOT NULL THEN 'troubled'
				ELSE '' END, CASE WHEN $9 THEN coalesce(`+atSite("$1", "s.device_id", "s.address_space_id", "$8")+`, '') ELSE '' END
		FROM enrichment_schedule s LEFT JOIN each e USING (device_id, address_space_id)
		LEFT JOIN LATERAL (SELECT CASE WHEN t.blocked_off THEN t.blocked_reason ELSE 'takes_everything' END AS reason FROM device_block_state t WHERE t.org_id = $1 AND (t.blocked_off OR t.takes_everything_at IS NOT NULL)
			AND (t.device_id = s.device_id OR t.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = s.device_id))
			ORDER BY t.blocked_reason IN ('machine', 'printer') DESC, t.blocked_reason LIMIT 1) o ON true
		WHERE s.org_id = $1 AND s.due_at <> 'infinity'
			AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = s.device_id AND b.address_space_id = s.address_space_id AND b.closed_at IS NULL)
		ORDER BY s.device_id, s.address_space_id`, org, since, machines, printers, blocked, stoppedLooksLimit, now.Add(-live), now, workers.bySite())
	type inSpace struct {
		devices, measured int
		silent            int
		scanned, routed   int // that may be behind a router: all of them, and those that take part
		need, busy        float64
	}
	spaces := map[string]*inSpace{}
	// at is the work of each lane: one site can be through long before the other.
	at := map[lane]*team{}
	reasons := map[string][]string{} // the devices, by why they're left out
	var takePart []schedKey
	var device, space, why, site string
	var seconds *float64
	var busy float64
	var near, silent bool
	if _, err := pgx.ForEachRow(rows, []any{&device, &space, &seconds, &busy, &silent, &near, &why, &site}, func() error {
		s := spaces[space]
		if s == nil {
			s = &inSpace{}
			spaces[space] = s
		}
		if !near {
			s.scanned++
		}
		s.busy += busy
		l, _ := workers.laneOf(space, site, now)
		if at[l] == nil {
			at[l] = &team{}
		}
		at[l].busy += busy
		if trial != nil && !trial[device] {
			return nil // its usual scans count all the same
		}
		if seconds != nil {
			s.measured++
		}
		if why != "" {
			if list := reasons[why]; len(list) == 0 || list[len(list)-1] != device { // it can be in several address spaces
				reasons[why] = append(list, device)
			}
			return nil
		}
		takePart = append(takePart, schedKey{device, space})
		if silent {
			s.silent++
			return nil
		}
		s.devices++
		if !near {
			s.routed++
		}
		usual := float64(usualSeconds)
		if seconds != nil {
			usual = *seconds
		}
		s.need += partSeconds(usual)
		at[l].need += partSeconds(usual)
		return nil
	}); err != nil {
		return fail(err)
	}
	out.Neighbors = len(reasons["neighbor"])
	for why, to := range map[string]*LeftOut{"machine": &out.Machines, "printer": &out.Printers, "troubled": &out.Troubled} {
		if *to, err = named(ctx, tx, org, reasons[why], firstLeftOut); err != nil {
			return fail(err)
		}
	}

	never, err := unscanned(ctx, tx, string(org), machines, trial, now)
	if err != nil {
		return fail(err)
	}
	if out.Unscanned, err = named(ctx, tx, org, never, firstLeftOut); err != nil {
		return fail(err)
	}

	if out.Standstill, err = standstill(ctx, tx, org, takePart, now); err != nil {
		return fail(err)
	}

	// The usual scans of the last days. In a new installation, all of them were on the first one.
	var first *time.Time
	if err := tx.QueryRow(ctx, `SELECT min(issued_at) FROM enrichment_jobs WHERE org_id = $1 AND issued_at > $2`, org, since).Scan(&first); err != nil {
		return fail(err)
	}
	observed := 1.0
	if first != nil {
		observed = max(1, now.Sub(*first).Hours()/24)
	}
	list, err := workingIn(ctx, tx, org, now)
	if err != nil {
		return fail(err)
	}
	for _, w := range list {
		s := spaces[w.id]
		if s == nil || s.devices+s.silent == 0 {
			continue // nothing to do there
		}
		e := Estimate{SpaceID: w.id, SpaceName: w.name, Devices: s.devices, Routed: s.routed, Silent: s.silent, Workers: w.workers, OldWorker: w.old, Measured: s.measured > 0, MostPerHour: w.perMinute * 60}
		if e.OldWorker {
			out.Estimates = append(out.Estimates, e)
			continue
		}
		byWorkers, enough := 1, 0
		var c *circle
		for _, one := range workers.circles() {
			if !slices.ContainsFunc(one.lanes, func(l lane) bool { return l.space == w.id && at[l] != nil }) {
				continue
			}
			c = one
			t := team{places: one.places, forRounds: one.blockPlaces(false), workers: one.workers}
			for _, l := range one.lanes {
				if o := at[l]; o != nil {
					t.busy, t.need = t.busy+o.busy/observed, t.need+o.need
				}
			}
			days, more := t.days()
			if days == 0 || byWorkers != 0 && days > byWorkers { // 0 is never
				byWorkers = days
			}
			enough = max(enough, more)
			e.Workers = max(e.Workers, t.workers)
		}
		if c == nil {
			out.Estimates = append(out.Estimates, e)
			continue
		}
		byRouters := throughRouters(w.perMinute, s.scanned, s.routed)
		switch {
		case byWorkers == 0:
			e.Limit, e.WorkersNeeded = LimitedByWorkers, enough
		case byRouters == 0:
			e.Limit = LimitedByRouters
		case byRouters > byWorkers:
			e.Days, e.Limit = byRouters, LimitedByRouters
		case byWorkers > roundDays:
			e.Days, e.Limit, e.WorkersNeeded = byWorkers, LimitedByWorkers, enough
		default:
			e.Days = roundDays
		}
		e.PerHour = perHour(e.Routed, e.Days)
		out.Estimates = append(out.Estimates, e)
	}
	return out, nil
}

// standstill finds out why none of the devices that take part has had a part for a while.
func standstill(ctx context.Context, tx pgx.Tx, org identity.OrgID, takePart []schedKey, now time.Time) (*Standstill, error) {
	if on, err := WholeBlocksEnabled(ctx, tx, org); err != nil || !on || len(takePart) == 0 {
		return nil, err
	}
	var last *time.Time
	var out bool
	if err := tx.QueryRow(ctx, `SELECT (SELECT max(last_block_at) FROM device_block_state WHERE org_id = $1),
			EXISTS (SELECT 1 FROM enrichment_jobs WHERE org_id = $1 AND has_block AND finished_at IS NULL AND coalesce(lost_at, start_before) > $2)`, org, now).Scan(&last, &out); err != nil {
		return nil, err
	}
	if out || last != nil && now.Sub(*last) < quietFor {
		return nil, nil //nolint:nilnil // there's nothing to say
	}
	is := &Standstill{}
	if last != nil {
		is.Last = *last
	}
	devices, spaces := make([]string, len(takePart)), make([]string, len(takePart))
	for i, k := range takePart {
		devices[i], spaces[i] = k.device, k.space
	}
	rows, _ := tx.Query(ctx, `SELECT s.device_id, s.address_space_id, s.due_at FROM enrichment_schedule s JOIN unnest($2::text[], $3::text[]) AS i (id, space) ON s.device_id = i.id AND s.address_space_id = i.space
		WHERE s.org_id = $1 AND s.due_at <> 'infinity' ORDER BY s.due_at, s.device_id LIMIT $4`, org, devices, spaces, askedWhy)
	type asked struct {
		Device, Space string
		Due           time.Time
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[asked])
	if err != nil {
		return nil, err
	}
	kept := map[BlockWhy]int{}
	for _, d := range list {
		elig, err := checkBlockEligibility(ctx, tx, string(org), d.Space, d.Device, now)
		switch {
		case err != nil:
			return nil, err
		case elig.ok && elig.scanned != nil: // the first one that's due
			return &Standstill{Last: is.Last, Next: d.Due}, nil
		case elig.ok:
			continue
		}
		if kept[elig.why]++; kept[elig.why] > kept[is.Why] {
			is.Why, is.Because = elig.why, NamedDevice{ID: elig.blockerID, Name: elig.blockerName}
		}
	}
	return is, nil
}

// trialOf returns the devices that it's only tried with for now, by the IDs that they have now, or nil if it's for all.
func trialOf(ctx context.Context, q db.Querier, org identity.OrgID, out *EveryPort) (map[string]bool, error) {
	_, names := liftedFor(ctx)
	if len(names) == 0 {
		return nil, nil
	}
	t, err := trialNow(ctx, q, string(org), names)
	if err != nil {
		return nil, err
	}
	out.TrialUnknown = t.unknown
	for _, m := range t.missing {
		device, err := named(ctx, q, org, []string{m.Device}, 1)
		if err != nil {
			return nil, err
		}
		for _, d := range device.First {
			out.TrialMissing = append(out.TrialMissing, NamedDevice{ID: m.Part, Name: d.Name})
		}
	}
	all, err := named(ctx, q, org, t.devices, mostOnTrial)
	out.Trial = &all
	in := map[string]bool{}
	for _, id := range t.devices {
		in[id] = true
	}
	return in, err
}

// leftOut returns the machines and the printers among the devices that have an address, by ID. What decides about them is what
// decides before a scan.
func leftOut(ctx context.Context, q db.Querier, org string) (machines, printers []string, err error) {
	rows, _ := q.Query(ctx, `SELECT DISTINCT device_id FROM bindings WHERE org_id = $1 AND closed_at IS NULL AND device_id IS NOT NULL ORDER BY 1`, org)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, err
	}
	is, err := areDangerous(ctx, q, org, list)
	if err != nil {
		return nil, nil, err
	}
	for _, id := range list {
		switch d := is[id]; {
		case d.machine:
			machines = append(machines, id)
		case d.printer:
			printers = append(printers, id)
		}
	}
	return machines, printers, nil
}

// unscanned returns the devices that others in their range have waited for in vain. See rangeUnknown. If trial is set, it's only about those others.
func unscanned(ctx context.Context, q db.Querier, org string, machines []string, trial map[string]bool, now time.Time) ([]string, error) {
	var only []string
	if trial != nil {
		only = append([]string{}, slices.Collect(maps.Keys(trial))...)
	}
	rows, _ := q.Query(ctx, `SELECT DISTINCT b.device_id FROM bindings b WHERE b.org_id = $1 AND b.closed_at IS NULL AND NOT b.contested AND b.generation > 0 AND NOT b.device_id = ANY ($3)
			AND EXISTS (SELECT 1 FROM devices d WHERE d.org_id = $1 AND d.device_id = b.device_id AND d.first_seen <= $2)
			AND NOT EXISTS (SELECT 1 FROM device_block_state l WHERE l.org_id = $1 AND l.device_id = b.device_id AND l.address_space_id = b.address_space_id AND l.looked_at IS NOT NULL)
			AND EXISTS (SELECT 1 FROM ranges r JOIN bindings o ON o.org_id = r.org_id AND o.address_space_id = r.address_space_id AND r.cidr >>= o.ip AND o.closed_at IS NULL AND o.device_id <> b.device_id
				JOIN device_block_state l ON l.org_id = o.org_id AND l.device_id = o.device_id AND l.address_space_id = o.address_space_id AND l.first_scan_at <= $2
				WHERE r.org_id = $1 AND r.address_space_id = b.address_space_id AND r.cidr >>= b.ip AND NOT r.whole_blocks_override AND NOT r.every_port_off AND ($4::text[] IS NULL OR o.device_id = ANY ($4)))
			AND `+neverScanned("b.address_space_id")+` ORDER BY 1`, org, now.Add(-unscannedFor), append([]string{}, machines...), only)
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func rangesOfPorts(ctx context.Context, q db.Querier, org identity.OrgID, machines []string) ([]RangeOfPorts, error) {
	rows, _ := q.Query(ctx, `
		SELECT r.range_id, r.address_space_id, s.name, r.cidr, r.every_port_off, coalesce(m.device_id, ''), coalesce(m.name, '')
		FROM ranges r JOIN address_spaces s USING (org_id, address_space_id)
		LEFT JOIN LATERAL (SELECT b.device_id, coalesce(`+called.Name+`, host(b.ip)) AS name FROM bindings b JOIN devices d USING (org_id, device_id)
			WHERE NOT r.whole_blocks_override AND b.org_id = r.org_id AND b.address_space_id = r.address_space_id AND b.closed_at IS NULL AND r.cidr >>= b.ip AND b.device_id = ANY ($2)
			ORDER BY b.device_id, b.ip LIMIT 1) m ON true
		WHERE r.org_id = $1 ORDER BY r.cidr, s.name, r.range_id`, org, machines)
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r RangeOfPorts, err error) {
		return r, row.Scan(&r.ID, &r.SpaceID, &r.SpaceName, &r.Network, &r.Off, &r.Because.ID, &r.Because.Name)
	})
}

// named counts devices, and says what to call the first few.
func named(ctx context.Context, q db.Querier, org identity.OrgID, ids []string, most int) (LeftOut, error) {
	out := LeftOut{Total: len(ids)}
	if len(ids) == 0 {
		return out, nil
	}
	rows, _ := q.Query(ctx, `SELECT device_id, name FROM (SELECT d.device_id, coalesce(`+called.Name+`, '') AS name FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2)) x
		ORDER BY name = '', lower(name), device_id LIMIT $3`, org, ids, most)
	var err error
	out.First, err = pgx.CollectRows(rows, pgx.RowToStructByPos[NamedDevice])
	return out, err
}

// working is an address space, and the workers that are there for it.
type working struct {
	id, name  string
	workers   int
	old       bool
	perMinute int
}

// workingIn returns all address spaces. Whether a worker is too old is only known once it's on: nobody asks them before.
func workingIn(ctx context.Context, q db.Querier, org identity.OrgID, now time.Time) ([]working, error) {
	rows, _ := q.Query(ctx, `
		SELECT s.address_space_id, s.name, count(w.worker_id), o.whole_blocks AND coalesce(bool_or(NOT w.supports_blocks), false), coalesce(sum(a.routed), 0), coalesce(bool_or(a.joining_since IS NOT NULL OR a.routed IS NULL), true)
		FROM address_spaces s JOIN organizations o USING (org_id)
		LEFT JOIN (worker_address_spaces a JOIN workers w ON w.org_id = a.org_id AND w.worker_id = a.worker_id AND w.checked_at > $2
			AND EXISTS (SELECT 1 FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL)) ON a.org_id = s.org_id AND a.address_space_id = s.address_space_id
		WHERE s.org_id = $1 GROUP BY s.address_space_id, s.name, o.whole_blocks ORDER BY lower(s.name), s.address_space_id`, org, now.Add(-live))
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (w working, err error) {
		var unsettled bool
		if err := row.Scan(&w.id, &w.name, &w.workers, &w.old, &w.perMinute, &unsettled); err != nil {
			return w, err
		}
		// While one of them waits for its share, the sum isn't what they'll have.
		if unsettled || w.perMinute == 0 {
			w.perMinute = max(w.perMinute, dial.DefaultRouted)
		}
		return w, nil
	})
}

// rangeStopReason is what the database gives as the reason for a range that somebody has left out.
const rangeStopReason = "switched_off"

// doneBy is about when all ports of a device have been tried, or zero if there's nothing to go by yet. It goes by how many ports a day it has
// been so far, since that can be far less than a seventh: some days are left out, and a device that answers nobody but its eye gets
// 250 a day.
func doneBy(have map[int]covered, now time.Time) time.Time {
	var first, last time.Time
	tried := 0
	for n, c := range have {
		from, to := profile.BlockBounds(n)
		if c.to < int(from) {
			continue
		}
		tried += min(c.to, int(to)) - int(from) + 1
		for _, at := range []*time.Time{c.began, c.at} {
			if at == nil {
				continue
			}
			if first.IsZero() || at.Before(first) {
				first = *at
			}
			if at.After(last) {
				last = *at
			}
		}
	}
	if tried == 0 || tried >= 65535 || last.IsZero() {
		return time.Time{}
	}
	const day = 24 * time.Hour
	perDay := min(float64(tried)/(last.Sub(first).Hours()/24+1), partPorts)
	done := last.Add(time.Duration(float64(65535-tried) / perDay * float64(day)))
	if soon := now.Add(day); done.Before(soon) { // it's behind, and the next part comes with the next daily scan
		done = soon
	}
	return done
}
