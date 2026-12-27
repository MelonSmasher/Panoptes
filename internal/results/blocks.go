package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/called"
)

const (
	// blockCooldown is how long a device is left alone after a block stops answering (and how long closings wait).
	blockCooldown = time.Hour
	// blockHarmFirst and blockHarmSecond are the pauses after the 1st and 2nd non-sleeper block failures.
	blockHarmFirst  = 24 * time.Hour
	blockHarmSecond = 7 * 24 * time.Hour
	// blockRangeStopWindow and blockRangeStopCount trigger a 24h range stop when 3 non-sleeper devices fail with one worker.
	// In a small network, there are only a few blocks a day, so that takes a whole one.
	blockRangeStopWindow = 24 * time.Hour
	blockRangeStopCount  = 3
	blockRangeStopFor    = 24 * time.Hour
	// blockRecentWindow is how long a completed block stays fresh for "Scan every port now" (7 days).
	blockRecentWindow = 7 * 24 * time.Hour
	// blockDailyGap keeps at most one scheduled block per day per device.
	blockDailyGap = 20 * time.Hour
	// blockSleeperLookback is how far before a block a device must have been silent to count as a sleeper.
	blockSleeperLookback = 7 * 24 * time.Hour
	// blockEyeSawWindow is how recently an eye must have seen a device to start a block without a phase-1 answer.
	blockEyeSawWindow = 30 * time.Minute
	// stoppedLooksLimit pauses whole blocks after 3 ordinary scans in a row where the device stopped answering.
	stoppedLooksLimit = 3
	// blockScanFresh is how old the last complete ordinary scan may be when a manual round starts a block.
	blockScanFresh = 48 * time.Hour
	// roundRetry is when a manual round tries again after a block that got nowhere, and roundTries how often in a row.
	// eyeWait and eyeTries are the same if it only takes an eye to see the device. In a big network, that takes up to blockEyeSawWindow.
	roundRetry = 10 * time.Minute
	eyeWait    = 10 * time.Minute
	roundTries = 3
	eyeTries   = 1 + int(blockEyeSawWindow/eyeWait)
)

// ErrBlocksOff means the installation-wide whole-block switch is off.
var ErrBlocksOff = errors.New("whole-block scanning is switched off for this installation")

// ErrBlocksNotEligible means this device cannot receive whole-block scans right now.
type ErrBlocksNotEligible struct {
	Why         BlockWhy
	BlockerName string
}

func (e *ErrBlocksNotEligible) Error() string {
	switch e.Why {
	case BlockWhyMachine:
		return "this device may be a controller or medical device, so it never gets whole-block scans"
	case BlockWhyPrinter:
		return "printers never get whole-block scans"
	case BlockWhyRangeController:
		if e.BlockerName != "" {
			return fmt.Sprintf("its range has the controller or medical device %s, so whole-block scans are off there", e.BlockerName)
		}
		return "its range has a controller or medical device, so whole-block scans are off there"
	case BlockWhyOldWorker:
		return "an older worker in this address space does not support whole-block scans yet"
	case BlockWhyStoppedAnswering:
		return "this device stopped answering during scans, so whole-block scans are paused until an administrator re-enables them"
	case BlockWhyHarmSuspected:
		return "whole-block scans are off for this device because it stopped answering three times"
	case BlockWhyPaused:
		return "whole-block scans are paused for this device right now"
	case BlockWhyRangeUnknown:
		return "another device in its range hasn't had its usual scan yet, and that comes first"
	case BlockWhyRefusing:
		return "whole-block scans are paused for this device while it refuses connections on every port that was open"
	case BlockWhyShutOut:
		return "whole-block scans are paused here because something seems to shut the worker out"
	case BlockWhyNotInTrial:
		return "every port is only tried on some devices here for now, and this isn't one of them"
	case BlockWhyRangeStopped:
		return "whole-block scans are temporarily stopped for this range"
	default:
		return "this device cannot be scanned across all ports right now"
	}
}

// BlockWhy explains why a device does not receive whole-block scans.
type BlockWhy string

const (
	BlockWhyNone             BlockWhy = ""
	BlockWhyOff              BlockWhy = "off"
	BlockWhyOldWorker        BlockWhy = "old_worker"
	BlockWhyMachine          BlockWhy = "machine"
	BlockWhyPrinter          BlockWhy = "printer"
	BlockWhyRangeController  BlockWhy = "range_controller"
	BlockWhyStoppedAnswering BlockWhy = "stopped_answering"
	BlockWhyHarmSuspected    BlockWhy = "harm_suspected"
	BlockWhyPaused           BlockWhy = "paused"
	BlockWhyRangeStopped     BlockWhy = "range_stopped"
	BlockWhyTakesEverything  BlockWhy = "takes_everything"
	BlockWhyNoAddress        BlockWhy = "no_address"
	// BlockWhyRefusing: all of its ports that were open are refused. BlockWhyShutOut: a worker there is refused by many devices, for a day by now.
	BlockWhyRefusing BlockWhy = "refusing"
	BlockWhyShutOut  BlockWhy = "shut_out"
	// BlockWhyNotInTrial: this installation only tries it with some devices. See EnvOnly.
	BlockWhyNotInTrial BlockWhy = "not_in_trial"
	// BlockWhyRangeUnknown: a device in its range hasn't been scanned yet, and it could be a controller.
	BlockWhyRangeUnknown BlockWhy = "range_not_scanned"
)

// BlockStatus summarizes whole-block coverage and eligibility for one device in one address space.
type BlockStatus struct {
	Enabled        bool
	TriedPorts     int
	TotalPorts     int
	Complete       bool
	Unchecked      bool
	LastRoundEnded time.Time
	EstimatedDone  time.Time
	TargetIP       *netip.Addr
	WhyNot         BlockWhy
	BlockerID      string
	BlockerName    string
	ManualRunning  bool
	// MayAllow says that a person can let the device have these scans again. See AllowAllPorts.
	MayAllow bool
	UDPAsked int
}

// notInThisVersion is for tests: a context with it is one of a version that has wholeBlocksAllowed off, and where nobody has called LiftForTests.
type notInThisVersion struct{}

// lifted is set by LiftForTests.
var lifted atomic.Bool

// LiftForTests has the tests of a package run as if wholeBlocksAllowed were on. Call it from an init in one of its test files. Outside of
// tests it panics.
func LiftForTests() {
	if !strings.HasSuffix(os.Args[0], ".test") {
		panic("results: only tests may lift that")
	}
	lifted.Store(true)
}

// EnvOnly names the devices that get blocks while they're only being tried out, by their IDs and with commas in between. As long as
// wholeBlocksAllowed is off, it's what lifts that, for exactly these. The roles results, api and notifier all read it.
const EnvOnly = "PANOPTES_EVERY_PORT_ONLY"

// onlyThese puts these devices in place of EnvOnly's in a context. See AsResultsDo. Tests use it, too.
type onlyThese struct{}

var fromEnv = sync.OnceValue(func() []string { return namesIn(os.Getenv(EnvOnly)) })

// namesIn returns the IDs in a setting like EnvOnly. In one with nothing but commas and spaces, there are none.
func namesIn(setting string) []string {
	return strings.FieldsFunc(setting, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// liftedFor says who may get blocks, once somebody has switched them on. If there are names, it's those devices and nobody else. If there are
// none, it's all of them or nobody, and all says which.
func liftedFor(ctx context.Context) (all bool, names []string) {
	names, set := ctx.Value(onlyThese{}).([]string)
	if !set {
		names = fromEnv()
	}
	return (wholeBlocksAllowed || lifted.Load()) && ctx.Value(notInThisVersion{}) == nil, names
}

// blocksInThisVersion reports whether anybody at all may get blocks here.
func blocksInThisVersion(ctx context.Context) bool {
	all, names := liftedFor(ctx)
	return all || len(names) > 0
}

// inTrial reports whether a device may get blocks as far as this version and EnvOnly say. All parts of it have to be named: if one that's named is
// merged with another one, nobody has agreed to that one's ports.
func inTrial(ctx context.Context, q db.Querier, org, device string) (bool, error) {
	all, names := liftedFor(ctx)
	if len(names) == 0 {
		return all, nil // without any names, that's nobody as long as wholeBlocksAllowed is off
	}
	var is bool
	if err := q.QueryRow(ctx, `
		SELECT NOT EXISTS (SELECT 1 FROM (SELECT o.id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = o.id) p WHERE p.id <> ALL ($3::text[]))
		FROM (SELECT coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2::text), $2::text) AS id) o`, org, device, names).Scan(&is); err != nil {
		return false, fmt.Errorf("results: looking whether device %s is one of those that try it out: %w", device, err)
	}
	return is, nil
}

// trial is what the names in EnvOnly come to.
type trial struct {
	devices []string // by the IDs that they have now
	// missing are the parts of devices that aren't named, though another part is. Such a device doesn't take part.
	missing []MissingPart
	unknown int // how many names fit no device
}

// MissingPart is an ID that has to be named, too, before a device takes part.
type MissingPart struct{ Part, Device string }

// trialNow looks up who the names are.
func trialNow(ctx context.Context, q db.Querier, org string, names []string) (t trial, err error) {
	rows, _ := q.Query(ctx, `
		WITH found AS (SELECT d.device_id AS id, count(*) AS names FROM unnest($2::text[]) AS i (id) LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = i.id
			LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, i.id) GROUP BY 1)
		SELECT coalesce(f.id, ''), f.names, ARRAY(SELECT p.id FROM (SELECT f.id UNION SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = f.id) p WHERE p.id <> ALL ($2) ORDER BY 1)
		FROM found f ORDER BY 1`, org, names)
	var id string
	var n int
	var missing []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &n, &missing}, func() error {
		switch {
		case id == "":
			t.unknown = n
		case len(missing) == 0:
			t.devices = append(t.devices, id)
		}
		for _, part := range missing {
			t.missing = append(t.missing, MissingPart{part, id})
		}
		return nil
	}); err != nil {
		return trial{}, fmt.Errorf("results: looking who tries it out: %w", err)
	}
	return t, nil
}

// inSpace is a device in one address space.
type inSpace struct{ device, space string }

// scannedLonger returns which of these have all ports tried in their usual scan that only machines and printers have. If it's for all,
// that's everybody. While only some try it out, it's those, and whoever shares a range with one of them, until one such scan has got to its end and
// something has answered: before a device gets a block, it has to be known of its whole range whether there's a machine, and once is enough
// for that. See rangeUnknown. Nothing changes for the others.
func scannedLonger(ctx context.Context, q db.Querier, org string, list []inSpace) (map[inSpace]bool, error) {
	_, names := liftedFor(ctx)
	longer := map[inSpace]bool{}
	if len(names) > 0 {
		t, err := trialNow(ctx, q, org, names)
		if err != nil {
			return nil, err
		}
		devices, spaces := make([]string, len(list)), make([]string, len(list))
		for i, d := range list {
			devices[i], spaces[i] = d.device, d.space
		}
		rows, _ := q.Query(ctx, `
			SELECT i.id, i.space FROM unnest($2::text[], $4::text[]) AS i (id, space) WHERE i.id = ANY ($3::text[]) OR NOT EXISTS (SELECT 1 FROM device_block_state l
				WHERE l.org_id = $1 AND l.address_space_id = i.space AND l.looked_at IS NOT NULL AND `+partOf("l.device_id", "i.id")+`) AND EXISTS (SELECT 1 FROM bindings o
				JOIN ranges r ON r.org_id = o.org_id AND r.address_space_id = o.address_space_id AND r.cidr >>= o.ip AND NOT r.whole_blocks_override AND NOT r.every_port_off
				JOIN bindings b ON b.org_id = r.org_id AND b.address_space_id = r.address_space_id AND r.cidr >>= b.ip AND b.device_id = i.id AND b.closed_at IS NULL
				WHERE o.org_id = $1 AND o.address_space_id = i.space AND o.device_id = ANY ($3) AND o.closed_at IS NULL)`, org, devices, append([]string{}, t.devices...), spaces)
		if list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (d inSpace, err error) { return d, row.Scan(&d.device, &d.space) }); err != nil {
			return nil, fmt.Errorf("results: looking who shares a range with those that try it out: %w", err)
		}
	}
	for _, d := range list {
		longer[d] = true
	}
	return longer, nil
}

// agreedFor is how the database keeps for whom somebody has switched it on: for these names, or for all of them if it's empty.
func agreedFor(names []string) []string {
	list := append([]string{}, names...)
	slices.Sort(list)
	return slices.Compact(list)
}

// WholeBlocksEnabled reports whether blocks are on for org: somebody may get them here, and somebody has switched them on for exactly those. The
// database can still say so from before the setting has changed.
func WholeBlocksEnabled(ctx context.Context, q db.Querier, org identity.OrgID) (bool, error) {
	if !blocksInThisVersion(ctx) {
		return false, nil
	}
	_, names := liftedFor(ctx)
	var on bool
	err := q.QueryRow(ctx, `SELECT whole_blocks AND every_port_names = $2::text[] FROM organizations WHERE org_id = $1`, org, agreedFor(names)).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// WholeBlocksStored reports whether the database says that blocks are on, whether that means anything here or not. The workers go by that.
func WholeBlocksStored(ctx context.Context, q db.Querier, org identity.OrgID) (on bool, err error) {
	err = q.QueryRow(ctx, `SELECT whole_blocks FROM organizations WHERE org_id = $1`, org).Scan(&on)
	return on, err
}

// takeBack takes back every yes that doesn't hold any more, because nobody may get blocks here now, or others than those it was about. It also
// stores the names that this role goes by, since it's the one that sends the blocks. See AsResultsDo.
func (r *Results) takeBack(ctx context.Context) error {
	_, names := liftedFor(ctx)
	rows, _ := r.pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("results: looking who may have every port scanned: %w", err)
	}
	for _, org := range orgs {
		var taken bool
		if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			if err := lockIssuing(ctx, tx, org); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE organizations SET whole_blocks = false, every_port_names = '{}' WHERE org_id = $1 AND whole_blocks AND (NOT $2 OR every_port_names <> $3::text[])`,
				org, blocksInThisVersion(ctx), agreedFor(names))
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE organizations SET every_port_results = $2 WHERE org_id = $1 AND every_port_results IS DISTINCT FROM $2::text[]`, org, agreedFor(names)); err != nil {
				return err
			}
			if taken = tag.RowsAffected() > 0; taken {
				return cancelBlocks(ctx, tx, org, r.cfg.Now())
			}
			return nil
		}); err != nil {
			return fmt.Errorf("results: taking back that every port may be scanned: %w", err)
		}
		if !taken {
			continue
		}
		r.log.WarnContext(ctx, "scanning every port is switched off again, because "+EnvOnly+" doesn't name the devices any more that somebody switched it on for", "org", org)
	}
	return nil
}

// wholeBlocksAllowed says that every device may get blocks once somebody switches them on. While it's off, only those may that EnvOnly names.
const wholeBlocksAllowed = false

// ErrWholeBlocksNotReady is returned by SetWholeBlocks(true) if nobody may get them here.
var ErrWholeBlocksNotReady = errors.New("whole-block scanning cannot be turned on yet")

// lockIssuing waits until nobody hands out jobs of an organization, and keeps it that way for this transaction. Take it before all other locks.
func lockIssuing(ctx context.Context, tx pgx.Tx, org string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('enrichment_jobs ' || $1, 0))`, org)
	return err
}

// cancelBlocks ends all blocks of an organization, those that go on and those that wait for a worker, and the rounds by hand. The workers can't go by
// the switch alone: if it's on again before they have asked, they never hear that it was off. It needs lockIssuing. What was cancelled along with
// a block of the usual scans is done again right away.
func cancelBlocks(ctx context.Context, tx pgx.Tx, org string, now time.Time) error {
	fail := func(err error) error { return fmt.Errorf("results: ending the scans of every port: %w", err) }
	rows, _ := tx.Query(ctx, `UPDATE enrichment_jobs SET cancelled_at = $2 WHERE org_id = $1 AND has_block AND NOT block_done AND cancelled_at IS NULL AND coalesce(lost_at, start_before) > $2
		RETURNING CASE WHEN phase1_done OR block_only THEN '' ELSE job_id END`, org, now)
	jobs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fail(err)
	}
	// Before the schedule, as everywhere.
	if _, err := tx.Exec(ctx, `UPDATE device_block_state SET manual_next_block = NULL WHERE org_id = $1 AND manual_next_block IS NOT NULL`, org); err != nil {
		return fail(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule s SET asked_at = `+askedNow("$2")+` WHERE s.org_id = $1 AND s.job_id = ANY ($3) AND `+issued, org, now, jobs); err != nil {
		return fail(err)
	}
	return nil
}

// AsResultsDo returns a context in which the names are those that the role results goes by, since it's the one that sends the blocks. The API
// can have another setting, if somebody has changed it and only restarted one of them, and then differs is true. Until results has said, it's
// what's set here.
func AsResultsDo(ctx context.Context, q db.Querier, org identity.OrgID) (as context.Context, differs bool, err error) {
	var stored *[]string
	if err := q.QueryRow(ctx, `SELECT every_port_results FROM organizations WHERE org_id = $1`, org).Scan(&stored); errors.Is(err, pgx.ErrNoRows) || err == nil && stored == nil {
		return ctx, false, nil
	} else if err != nil {
		return ctx, false, fmt.Errorf("results: looking for whom the scans go by: %w", err)
	}
	_, names := liftedFor(ctx)
	return context.WithValue(ctx, onlyThese{}, *stored), !slices.Equal(agreedFor(names), *stored), nil
}

// SetWholeBlocks switches whole-block scanning on or off for org. A yes is about those who may get blocks now, and not about others later. Whatever
// goes on from before ends, since that was for another yes.
func SetWholeBlocks(ctx context.Context, tx pgx.Tx, org identity.OrgID, on bool, now time.Time) error {
	if on && !blocksInThisVersion(ctx) {
		return ErrWholeBlocksNotReady
	}
	var names []string
	if on {
		_, names = liftedFor(ctx)
	}
	if err := lockIssuing(ctx, tx, string(org)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE organizations SET whole_blocks = $2, every_port_names = $3, every_port_since = CASE WHEN $2 THEN coalesce(every_port_since, $4) ELSE every_port_since END WHERE org_id = $1`,
		org, on, agreedFor(names), now); err != nil {
		return err
	}
	return cancelBlocks(ctx, tx, string(org), now)
}

// scanners is an SQL expression: the workers that scan a device in an address space, which can be those of its site only. never is as in atSite: whoever
// decides something in the role results has to pass it on, or else it's about the workers of a site that the job doesn't go to.
func scanners(org, space, device, now string, never ...netip.Prefix) string {
	return `(SELECT worker_id FROM scan_workers(` + org + `, ` + space + `, ` + atSite(org, device, space, now, never...) + `, ` + now + `))`
}

// allWorkersSupportBlocks reports whether there is at least one live worker for a device in space and EVERY live worker
// for it supports whole blocks. An old worker (supports_blocks = false) must never receive a block job.
func allWorkersSupportBlocks(ctx context.Context, q db.Querier, org, space, device string, now time.Time, never ...netip.Prefix) (bool, error) {
	var liveCount, unsupported int
	err := q.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE NOT w.supports_blocks)
		FROM worker_address_spaces a
		JOIN workers w USING (org_id, worker_id)
		WHERE a.org_id = $1 AND a.address_space_id = $2 AND w.checked_at > $3 AND w.worker_id IN `+scanners("$1", "$2", "$4", "$5", never...),
		org, space, now.Add(-live), device, now).Scan(&liveCount, &unsupported)
	if err != nil {
		return false, err
	}
	return liveCount > 0 && unsupported == 0, nil
}

// isKnownComputerOrNAS reports whether the device is strongly classified as a computer, server, or NAS.
func isKnownComputerOrNAS(ctx context.Context, q db.Querier, org, device string) (bool, error) {
	return devices.KnownToBe(ctx, q, org, device, classify.General, "storage-misc")
}

// rangeController returns the first controller or medical device in any non-overridden range containing
// device's active bindings in space.
func rangeController(ctx context.Context, q db.Querier, org, space, device string) (blockerID, blockerName string, err error) {
	rows, _ := q.Query(ctx, `
		SELECT DISTINCT b2.device_id FROM bindings b1
		JOIN ranges r ON r.org_id = b1.org_id AND r.address_space_id = b1.address_space_id AND r.cidr >>= b1.ip AND NOT r.whole_blocks_override
		JOIN bindings b2 ON b2.org_id = r.org_id AND b2.address_space_id = r.address_space_id AND r.cidr >>= b2.ip AND b2.closed_at IS NULL AND b2.device_id IS NOT NULL
		WHERE b1.org_id = $1 AND b1.address_space_id = $2 AND b1.device_id = $3 AND b1.closed_at IS NULL AND b2.device_id <> $3
		ORDER BY 1`, org, space, device)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return "", "", err
	}
	is, err := areDangerous(ctx, q, org, ids)
	if err != nil {
		return "", "", err
	}
	for _, id := range ids {
		if !is[id].machine {
			continue
		}
		blockerName, err = nameIn(ctx, q, org, space, id)
		return id, blockerName, err
	}
	return "", "", nil
}

// nameIn is what to call a device for somebody who knows one address space: its name, or else its address there.
func nameIn(ctx context.Context, q db.Querier, org, space, device string) (name string, err error) {
	err = q.QueryRow(ctx, `SELECT coalesce(`+called.Name+`, (SELECT host(ip) FROM bindings b WHERE b.org_id = $1 AND b.device_id = $2 AND b.address_space_id = $3 AND b.closed_at IS NULL ORDER BY ip LIMIT 1), d.device_id)
		FROM devices d WHERE d.org_id = $1 AND d.device_id = $2`, org, device, space).Scan(&name)
	return name, err
}

// unscannedFor is how long the others in a range wait for a device that hasn't had a whole scan: since it's been there, and since the one that waits
// had its own first scan with blocks switched on. Usual scans are more than 21 hours apart, so by the next one that's over.
const unscannedFor = 20 * time.Hour

// neverScanned is an SQL condition: that the device of a binding b hasn't had a scan of all ports that only machines have, though somebody is going to
// scan it, and it's not one that never answers. Nobody ever scans the hosts of Panoptes itself, and they aren't due at any time. A phone that makes up
// its MAC address is no machine: those have the one that they were made with. Whether it has a line of its own that says so is up to the query.
func neverScanned(space string) string {
	return `NOT EXISTS (SELECT 1 FROM device_aliases o JOIN device_block_state l ON l.org_id = o.org_id AND l.device_id = o.old_device_id AND l.address_space_id = ` + space + ` WHERE o.org_id = $1 AND o.new_device_id = b.device_id AND l.looked_at IS NOT NULL)
		AND NOT EXISTS (SELECT 1 FROM enrichment_schedule s WHERE s.org_id = $1 AND s.device_id = b.device_id AND s.address_space_id = ` + space + ` AND (s.due_at = 'infinity' OR s.outcome = 'complete' AND s.silent))
		AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = $1 AND d.device_id = b.device_id AND d.randomized)
		AND NOT EXISTS (SELECT 1 FROM enrichment_choices e WHERE e.org_id = $1 AND e.device_id = b.device_id AND e.off)
		AND NOT EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = b.org_id AND (x.address_space_id IS NULL OR x.address_space_id = b.address_space_id) AND x.cidr >>= b.ip)
		AND ` + settled + ` AND ` + scannable + ` AND ` + wanted + ` AND ` + invited
}

// rangeUnknown returns a device in one of a device's ranges that could be a controller for all that's known, or "" if there's none: it hasn't had a scan
// yet that tried all of their ports, and it's not one that nobody can scan or that never answers. Once is enough. If its scans never get to their end, the
// others don't wait for longer than unscannedFor.
func rangeUnknown(ctx context.Context, q db.Querier, org, space, device string, now time.Time) (which string, err error) {
	err = q.QueryRow(ctx, `
		WITH near AS MATERIALIZED (SELECT b.* FROM bindings a
			JOIN ranges r ON r.org_id = a.org_id AND r.address_space_id = a.address_space_id AND r.cidr >>= a.ip AND NOT r.whole_blocks_override
			JOIN bindings b ON b.org_id = r.org_id AND b.address_space_id = r.address_space_id AND r.cidr >>= b.ip AND b.closed_at IS NULL AND b.device_id <> $3 AND NOT b.contested AND b.generation > 0
			WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.device_id = $3 AND a.closed_at IS NULL),
		-- Nearly all of them have been scanned. The rest of the conditions takes far more, so it's only for those that are left.
		b AS MATERIALIZED (SELECT n.* FROM near n WHERE NOT EXISTS (SELECT 1 FROM device_block_state l WHERE l.org_id = $1 AND l.address_space_id = $2 AND l.device_id = n.device_id AND l.looked_at IS NOT NULL))
		SELECT coalesce((SELECT b.device_id FROM b WHERE `+neverScanned("$2")+`
			AND greatest((SELECT d.first_seen FROM devices d WHERE d.org_id = $1 AND d.device_id = b.device_id),
				coalesce((SELECT l.first_scan_at FROM device_block_state l WHERE l.org_id = $1 AND l.device_id = $3 AND l.address_space_id = $2), 'infinity')) > $4 ORDER BY 1 LIMIT 1), '')`, org, space, device, now.Add(-unscannedFor)).Scan(&which)
	if err != nil {
		return "", fmt.Errorf("results: looking whether all devices of a range have been scanned: %w", err)
	}
	return which, nil
}

type blockElig struct {
	ok          bool
	why         BlockWhy
	blockerID   string
	blockerName string
	quarter     bool
	listenOnly  bool
	// scanned is when the last complete ordinary scan was. Nil: there has to be one first.
	scanned *time.Time
	// mayAllow says that a person can let the device have blocks again.
	mayAllow bool
}

func checkBlockEligibility(ctx context.Context, q db.Querier, org, space, device string, now time.Time, never ...netip.Prefix) (blockElig, error) {
	on, err := WholeBlocksEnabled(ctx, q, identity.OrgID(org))
	if err != nil {
		return blockElig{}, err
	}
	if !on {
		return blockElig{why: BlockWhyOff}, nil
	}
	if in, err := inTrial(ctx, q, org, device); err != nil {
		return blockElig{}, err
	} else if !in {
		return blockElig{why: BlockWhyNotInTrial}, nil
	}
	supported, err := allWorkersSupportBlocks(ctx, q, org, space, device, now, never...)
	if err != nil {
		return blockElig{}, err
	}
	if !supported {
		return blockElig{why: BlockWhyOldWorker}, nil
	}
	is, err := areDangerous(ctx, q, org, []string{device})
	if err != nil {
		return blockElig{}, err
	}
	switch d := is[device]; {
	case d.machine:
		return blockElig{why: BlockWhyMachine}, nil
	case d.printer:
		return blockElig{why: BlockWhyPrinter}, nil
	}
	state, err := loadBlockState(ctx, q, org, space, device)
	if err != nil {
		return blockElig{}, err
	}
	if state.off && (state.reason == string(BlockWhyMachine) || state.reason == string(BlockWhyPrinter)) {
		return blockElig{why: BlockWhy(state.reason), mayAllow: true}, nil
	}
	if bid, bname, err := rangeController(ctx, q, org, space, device); err != nil {
		return blockElig{}, err
	} else if bid != "" {
		return blockElig{why: BlockWhyRangeController, blockerID: bid, blockerName: bname}, nil
	}

	// Check ordinary stopped_looks >= 3 and device_block_state.
	var stoppedLooks int
	if err := q.QueryRow(ctx, `SELECT coalesce(max(s.stopped_looks), 0) FROM (SELECT $2::text AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = $2) p
			CROSS JOIN LATERAL (SELECT stopped_looks FROM enrichment_schedule WHERE org_id = $1 AND device_id = p.id AND address_space_id = $3 LIMIT 1) s`,
		org, device, space).Scan(&stoppedLooks); err != nil {
		return blockElig{}, err
	}
	switch {
	case state.takesEverything != nil && !state.off:
		return blockElig{why: BlockWhyTakesEverything, mayAllow: true}, nil
	case state.off && state.reason != string(BlockWhyStoppedAnswering):
		return blockElig{why: BlockWhyHarmSuspected, mayAllow: true}, nil
	case state.off || stoppedLooks >= stoppedLooksLimit:
		return blockElig{why: BlockWhyStoppedAnswering, mayAllow: true}, nil
	case state.harmUnanswered || state.pausedUntil != nil && state.pausedUntil.After(now):
		return blockElig{why: BlockWhyPaused}, nil
	}

	// Everything that was open is refused, and nothing has been open since. Either the worker is shut out, or the ports have really closed, and that only shows
	// if nothing else gives a reason for it meanwhile. See refusedSince.
	var refusing bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM doubted_closings c WHERE c.org_id = $1 AND c.address_space_id = $3 AND `+partOf("c.device_id", "$2")+` AND c.held AND c.transport = 'tcp'
			AND NOT EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $3 AND `+partOf("s.device_id", "$2")+` AND s.transport = 'tcp' AND s.last_seen > c.first_at))`,
		org, device, space).Scan(&refusing); err != nil {
		return blockElig{}, err
	}
	if refusing {
		return blockElig{why: BlockWhyRefusing}, nil
	}
	var shutOut bool // the worker, by everybody
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM worker_address_spaces a JOIN workers w USING (org_id, worker_id) WHERE a.org_id = $1 AND a.address_space_id = $2 AND w.checked_at > $3 AND w.shut_out_told
			AND w.worker_id IN `+scanners("$1", "$2", "$4", "$5", never...)+`)`, org, space, now.Add(-live), device, now).Scan(&shutOut); err != nil {
		return blockElig{}, err
	}
	if shutOut {
		return blockElig{why: BlockWhyShutOut}, nil
	}

	// Check active block_stops for this space, device, or any range containing its active bindings.
	var stopped bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM block_stops s
		WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.until_at > $4 AND (
			(s.cidr IS NULL AND s.device_id IS NULL)
			OR s.device_id = $3
			OR (s.cidr IS NOT NULL AND EXISTS (
				SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.device_id = $3 AND b.closed_at IS NULL AND s.cidr >>= b.ip
			))
		))`, org, space, device, now).Scan(&stopped); err != nil {
		return blockElig{}, err
	}
	if stopped {
		return blockElig{why: BlockWhyRangeStopped}, nil
	}

	if unknown, err := rangeUnknown(ctx, q, org, space, device, now); err != nil {
		return blockElig{}, err
	} else if unknown != "" {
		name, err := nameIn(ctx, q, org, space, unknown)
		return blockElig{why: BlockWhyRangeUnknown, blockerID: unknown, blockerName: name}, err
	}

	// On a port outside usual, worker only listens when device type is unknown.
	var hasType bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_types_now WHERE org_id = $1 AND device_id = $2 AND type IS NOT NULL AND type <> '')`,
		org, device).Scan(&hasType); err != nil {
		return blockElig{}, err
	}

	return blockElig{ok: true, quarter: state.quarter, listenOnly: !hasType, scanned: state.scanned}, nil
}

// nextInRound returns the next block of a manual round, and the port that it starts at. What has been covered since a time is left out.
func nextInRound(have map[int]covered, since time.Time) (n int, start uint16, ok bool) {
	for n := range profile.BlockCount {
		if c := have[n]; !c.complete(n) || c.at == nil || c.at.Before(since) {
			return n, startOf(n, have[n]), true
		}
	}
	return 0, 0, false
}

// startOf returns where a block goes on, or where it begins if it was covered to its end.
func startOf(n int, c covered) uint16 {
	first, last := profile.BlockBounds(n)
	if c.to >= int(first) && c.to < int(last) {
		return uint16(c.to + 1) //nolint:gosec // within 1..65535
	}
	return first
}

// nextDaily returns the block of a day: one that has been begun, or else the one that was covered the longest ago. One that's cut off again and
// again without getting any further has its next turn after all others.
func nextDaily(have map[int]covered) (int, uint16) {
	best := 0
	for n := range profile.BlockCount {
		c := have[n]
		at, waits := c.turn()
		if c.to > 0 && !c.complete(n) && !waits {
			return n, startOf(n, c)
		}
		switch oldest, _ := have[best].turn(); {
		case oldest == nil:
		case at == nil || at.Before(*oldest):
			best = n
		}
	}
	return best, startOf(best, have[best])
}

// eyeSawRecently reports whether an eye has seen device within blockEyeSawWindow.
func eyeSawRecently(ctx context.Context, q db.Querier, org, device string, now time.Time) bool {
	var saw bool
	_ = q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE org_id = $1 AND device_id = $2 AND last_seen >= $3)`,
		org, device, now.Add(-blockEyeSawWindow)).Scan(&saw)
	return saw
}

// RequestAllPorts queues "Scan every port now" for device across its eligible address spaces,
// running blocks 0..6 sequentially (skipping blocks covered within the last 7 days).
func RequestAllPorts(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, now time.Time) error {
	on, err := WholeBlocksEnabled(ctx, tx, org)
	if err != nil {
		return err
	}
	if !on {
		return ErrBlocksOff
	}
	rows, _ := tx.Query(ctx, `
		SELECT DISTINCT b.address_space_id FROM bindings b
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.closed_at IS NULL AND NOT b.contested AND `+settled+` AND `+scannable+`
			AND NOT EXISTS (SELECT 1 FROM enrichment_choices e WHERE e.org_id = b.org_id AND e.device_id = b.device_id AND e.off)
		ORDER BY 1`, org, device)
	spaces, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("results: listing address spaces for all-ports scan: %w", err)
	}
	if len(spaces) == 0 {
		return ErrNotNow
	}

	queued := 0
	var firstBlockErr error
	for _, space := range spaces {
		elig, err := checkBlockEligibility(ctx, tx, string(org), space, string(device), now)
		if err != nil {
			return err
		}
		if !elig.ok {
			if firstBlockErr == nil {
				firstBlockErr = &ErrBlocksNotEligible{Why: elig.why, BlockerName: elig.blockerName}
			}
			continue
		}
		if held, err := lockBlockState(ctx, tx, string(org), space, string(device)); err != nil {
			return err
		} else if !held {
			return ErrNotNow
		}
		if err := eyeAnswered(ctx, tx, string(org), space, string(device)); err != nil {
			return err
		}
		have, err := loadCoverage(ctx, tx, string(org), space, string(device))
		if err != nil {
			return err
		}
		since := now.Add(-blockRecentWindow)
		nextBlock, _, ok := nextInRound(have, since)
		if !ok {
			// All of them are recent, and somebody wants them all the same: that's a whole round.
			since, nextBlock = now, 0
		}
		// One that's on goes on. When its next block is due says nothing about the ordinary scan, which has its own time.
		if _, err := tx.Exec(ctx, `UPDATE device_block_state SET manual_next_block = $4, manual_started_at = $5, round_since = $6, round_at = $5, round_tries = 0
			WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND manual_next_block IS NULL`, org, device, space, nextBlock, now, since); err != nil {
			return fmt.Errorf("results: starting all-ports scan: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, asked_at) VALUES ($1, $2, $3, $4, 'requested', $4)
			ON CONFLICT DO NOTHING`, org, device, space, now); err != nil {
			return fmt.Errorf("results: scheduling all-ports scan: %w", err)
		}
		queued++
	}
	if queued == 0 {
		if firstBlockErr != nil {
			return firstBlockErr
		}
		return ErrNotNow
	}
	return nil
}

// BlockProgress reads whole-block coverage and eligibility for one device in one address space.
func BlockProgress(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID, space string, now time.Time) (BlockStatus, error) {
	st := BlockStatus{TotalPorts: 65535, UDPAsked: len(contract.UDPProbes())}
	on, err := WholeBlocksEnabled(ctx, q, org)
	if err != nil || !on {
		return st, err
	}
	st.Enabled = true

	// Determine target IP (IPv4 before IPv6, oldest-held first).
	var ip *netip.Addr
	if err := q.QueryRow(ctx, `SELECT ip FROM bindings
		WHERE org_id = $1 AND address_space_id = $2 AND device_id = $3 AND closed_at IS NULL AND NOT contested AND generation > 0
		ORDER BY family(ip), last_held DESC, ip LIMIT 1`, org, space, device).Scan(&ip); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return st, err
	}
	if ip != nil {
		u := ip.Unmap()
		st.TargetIP = &u
	}

	have, err := loadCoverage(ctx, q, string(org), space, string(device))
	if err != nil {
		return st, err
	}
	doneBlocks := 0
	var lastCovered time.Time
	for n, c := range have {
		first, last := profile.BlockBounds(n)
		switch {
		case c.full != nil: // a new round is no reason to forget the last one, nor what that one rests on
			doneBlocks++
			st.TriedPorts += int(last) - int(first) + 1
			st.Unchecked = st.Unchecked || c.fullUnchecked
			if c.full.After(lastCovered) {
				lastCovered = *c.full
			}
		default:
			st.TriedPorts += max(0, c.to-int(first)+1)
			st.Unchecked = st.Unchecked || c.unchecked
		}
	}
	st.Complete = doneBlocks == profile.BlockCount

	state, err := loadBlockState(ctx, q, string(org), space, string(device))
	if err != nil {
		return st, err
	}
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_block_state WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND manual_next_block IS NOT NULL)`,
		org, device, space).Scan(&st.ManualRunning); err != nil {
		return st, err
	}
	switch { // a round whose blocks don't count any more hasn't ended
	case st.Complete && state.roundEnded != nil:
		st.LastRoundEnded = *state.roundEnded
	case st.Complete:
		st.LastRoundEnded = lastCovered
	}

	elig, err := checkBlockEligibility(ctx, q, string(org), space, string(device), now)
	if err != nil {
		return st, err
	}
	st.MayAllow = elig.mayAllow
	if !elig.ok {
		st.WhyNot = elig.why
		st.BlockerID = elig.blockerID
		st.BlockerName = elig.blockerName
	} else if !st.Complete {
		st.EstimatedDone = doneBy(have, now)
	}
	return st, nil
}

// attachBlock gives an ordinary job the block of the day, if its device may have one and there's a place.
func (r *Results) attachBlock(ctx context.Context, tx pgx.Tx, org string, d due, c *circle, o *out, otherDue bool, job *enrichv1.Job, now time.Time) (bool, error) {
	// Never with a brand-new device's first scan.
	if r.cfg.noDaily || d.first || d.reason == "new_device" || o.blocks >= c.blockPlaces(otherDue) {
		return false, nil
	}
	// What costs least comes first.
	state, err := loadBlockState(ctx, tx, org, d.space, d.device)
	if err != nil || state.off || state.scanned == nil || state.lastBlock != nil && now.Sub(*state.lastBlock) < blockDailyGap {
		return false, err
	}
	// This has the line of the schedule already. So it doesn't wait for whoever has the other one, and wants this.
	free, round, err := freeForBlock(ctx, tx, org, d.space, d.device, now)
	if err != nil || !free || round {
		return false, err
	}
	elig, err := checkBlockEligibility(ctx, tx, org, d.space, d.device, now, r.cfg.Never...)
	if err != nil || !elig.ok {
		return false, err
	}
	if err := eyeAnswered(ctx, tx, org, d.space, d.device); err != nil {
		return false, err
	}
	have, err := loadCoverage(ctx, tx, org, d.space, d.device)
	if err != nil {
		return false, err
	}
	n, start := nextDaily(have)
	job.Block = profile.Block(n, start, elig.quarter, elig.listenOnly, false, eyeSawRecently(ctx, tx, org, d.device, now))
	o.blocks++
	return true, nil
}

// freeForBlock locks a device's line for blocks, and reports whether it can have one now: nobody else has the line, and no
// job is out for any part of it, in any address space. round says that a manual round is on.
func freeForBlock(ctx context.Context, tx pgx.Tx, org, space, device string, now time.Time) (free, round bool, err error) {
	err = tx.QueryRow(ctx, `SELECT manual_next_block IS NOT NULL FROM device_block_state WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 FOR UPDATE SKIP LOCKED`, org, device, space).Scan(&round)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err == nil { // whoever adds to its harm has the schedule still to lock, so this doesn't wait for them
		err = tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(`+turnOf+`)`, org, device).Scan(&free)
	}
	if err == nil && !free {
		return false, round, nil
	}
	if err == nil {
		err = takeHarmAlong(ctx, tx, org, space, device)
	}
	if err == nil {
		err = tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM enrichment_jobs WHERE org_id = $1 AND `+partOf("device_id", "$2")+` AND (finished_at IS NULL OR cancelled_at IS NOT NULL AND has_block AND NOT block_done) AND coalesce(lost_at, start_before) > $3)`,
			org, device, now).Scan(&free)
	}
	if err != nil {
		return false, false, fmt.Errorf("results: looking whether device %s can have a block: %w", device, err)
	}
	return free, round, nil
}

// roundsDue returns the devices whose manual round is due for its next block. What's due as an ordinary scan, or what
// somebody has asked for, comes first. It locks their lines.
func (r *Results) roundsDue(ctx context.Context, tx pgx.Tx, org string, lanes []lane, at *desk, most int, now time.Time) ([]due, error) {
	if most <= 0 {
		return nil, nil
	}
	spaces, _ := split(lanes)
	inLine, args := at.inLine(lanes, 5)
	from := `device_block_state b JOIN enrichment_schedule s USING (org_id, device_id, address_space_id) LEFT JOIN devices d USING (org_id, device_id) LEFT JOIN enrichment_choices e USING (org_id, device_id)
		WHERE b.org_id = $1 AND b.address_space_id = ANY ($2) AND b.manual_next_block IS NOT NULL AND b.round_at <= $3
			AND s.due_at > $3 AND NOT ` + issued + ` AND (s.asked_at IS NULL OR s.asked_at <= s.issued_at) AND ` + inLine
	rows, _ := tx.Query(ctx, `
		SELECT s.device_id, s.address_space_id, s.at_site, s.reason, coalesce(e.profile, 'default'), coalesce(e.off, false), coalesce(d.site_id, ''), b.round_at, (`+firstNetwork("$1", "s.address_space_id", "s.device_id")+`)
		FROM `+from+` AND (b.device_id, b.address_space_id) IN (SELECT x.device_id, x.address_space_id FROM (
				SELECT b.device_id, b.address_space_id, row_number() OVER (PARTITION BY d.site_id ORDER BY b.round_at, b.device_id, b.address_space_id) AS turn FROM `+from+`) x WHERE x.turn <= $4)
		ORDER BY b.round_at, b.device_id, b.address_space_id FOR UPDATE OF b, s SKIP LOCKED`, append([]any{org, spaces, now, most}, args...)...)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (due, error) {
		d := due{round: true}
		var site *string
		err := row.Scan(&d.device, &d.space, &site, &d.reason, &d.profile, &d.off, &d.site, &d.dueAt, &d.network)
		d.lane = at.laneOf(d.space, site)
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("results: looking for blocks that are due: %w", err)
	}
	return list, nil
}

// chooseRounds takes places for blocks of manual rounds, and never more than half of them. The sites take turns here, too.
func (c *circle) chooseRounds(o *out, rounds []due, otherDue bool) (picked []due) {
	taken := map[schedKey]bool{}
	for o.all < c.places && c.free(o) && o.blocks < c.blockPlaces(otherDue) {
		var best *candidate
		seen := map[string]bool{}
		for _, d := range rounds {
			if taken[d.key()] || seen[d.site] || o.at[d.lane] >= c.at[d.lane] {
				continue
			}
			seen[d.site] = true
			if it := (candidate{due: d, turn: o.turn(d.site)}); best == nil || it.before(best) {
				best = &it
			}
		}
		if best == nil {
			return picked
		}
		picked = append(picked, best.due)
		taken[best.key()] = true
		o.takes(&best.due)
	}
	return picked
}

// nextOfRound gives a job the next block of its device's manual round. If it returns false, there's no job now, and it has
// seen to when there's one.
func (r *Results) nextOfRound(ctx context.Context, tx pgx.Tx, org string, d due, job *enrichv1.Job, now time.Time) (bool, error) {
	fail := func(err error) (bool, error) {
		return false, fmt.Errorf("results: going on with every port of device %s: %w", d.device, err)
	}
	end := func(set string, args ...any) (bool, error) {
		if _, err := tx.Exec(ctx, `UPDATE device_block_state SET manual_next_block = NULL `+set+` WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`,
			append([]any{org, d.device, d.space}, args...)...); err != nil {
			return fail(err)
		}
		return false, nil
	}
	free, _, err := freeForBlock(ctx, tx, org, d.space, d.device, now)
	if err != nil {
		return false, err
	}
	if !free { // such as another address space, or another part of it
		if _, err := tx.Exec(ctx, `UPDATE device_block_state SET round_at = $4 WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, d.device, d.space, now.Add(time.Minute)); err != nil {
			return fail(err)
		}
		return false, nil
	}
	elig, err := checkBlockEligibility(ctx, tx, org, d.space, d.device, now, r.cfg.Never...)
	if err != nil {
		return false, err
	}
	if !elig.ok || len(contract.Targets(job)) == 0 {
		return end("")
	}
	var tries int
	var since *time.Time
	if err := tx.QueryRow(ctx, `SELECT round_tries, round_since FROM device_block_state WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, d.device, d.space).Scan(&tries, &since); err != nil {
		return fail(err)
	}
	if elig.scanned == nil || now.Sub(*elig.scanned) > blockScanFresh {
		// An ordinary scan comes first. If it finds the device well, the round goes on right after it.
		if tries >= roundTries {
			return end("")
		}
		if _, err := tx.Exec(ctx, `UPDATE device_block_state SET round_at = $4, round_tries = round_tries + 1 WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, d.device, d.space, now); err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET due_at = $4, reason = 'requested', asked_at = $4 WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, d.device, d.space, now); err != nil {
			return fail(err)
		}
		return false, nil
	}
	if err := eyeAnswered(ctx, tx, org, d.space, d.device); err != nil {
		return false, err
	}
	have, err := loadCoverage(ctx, tx, org, d.space, d.device)
	if err != nil {
		return false, err
	}
	if since == nil {
		since = &time.Time{}
	}
	n, start, ok := nextInRound(have, *since)
	if !ok {
		return end(", round_ended_at = $4", now)
	}
	job.Block = profile.Block(n, start, elig.quarter, elig.listenOnly, true, eyeSawRecently(ctx, tx, org, d.device, now))
	job.Profile.TcpPorts, job.Profile.FirstTcpPorts, job.Profile.UdpProbes = nil, nil, nil
	if _, err := tx.Exec(ctx, `UPDATE device_block_state SET manual_next_block = $4, ordinary_due_at = (SELECT due_at FROM enrichment_schedule WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3)
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, d.device, d.space, n); err != nil {
		return fail(err)
	}
	return true, nil
}

// keepForBlock keeps a job underway whose first phase is over, until its block is.
func (a *applier) keepForBlock(ctx context.Context) error {
	fail := func(err error) error { return fmt.Errorf("results: keeping a job underway for its block: %w", err) }
	kept, err := a.Exec(ctx, `UPDATE enrichment_jobs SET phase1_done = true, finished_at = NULL, outcome = NULL WHERE org_id = $1 AND job_id = $2 AND NOT block_done AND NOT phase1_done`, a.org, a.job.GetJobId())
	if err != nil {
		return fail(err)
	}
	if kept.RowsAffected() == 0 {
		return nil
	}
	if _, err := a.Exec(ctx, `UPDATE device_block_state b SET ordinary_due_at = s.due_at FROM enrichment_schedule s
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.address_space_id = $3 AND s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $4`,
		a.org, a.job.GetDeviceId(), a.space, a.job.GetJobId()); err != nil {
		return fail(err)
	}
	if _, err := a.Exec(ctx, `UPDATE enrichment_schedule s SET finished_at = NULL, due_at = j.lost_at FROM enrichment_jobs j
		WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $4 AND j.org_id = s.org_id AND j.job_id = s.job_id AND s.due_at <> 'infinity'`,
		a.org, a.job.GetDeviceId(), a.space, a.job.GetJobId()); err != nil {
		return fail(err)
	}
	return nil
}

// settleBlock takes in the end of a block. It never counts silence, and says nothing about when the next ordinary scan is.
func (r *Results) settleBlock(ctx context.Context, a *applier, have *run) error {
	b := a.job.GetBlock()
	if b == nil {
		return nil
	}
	org, space, device, at := string(a.org), a.space, a.job.GetDeviceId(), have.end.at
	fail := func(err error) error {
		return fmt.Errorf("results: noting what came of a block of device %s: %w", device, err)
	}
	set := func(sql string, args ...any) error {
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET `+sql+` WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, append([]any{org, device, space}, args...)...); err != nil {
			return fail(err)
		}
		return nil
	}
	forward, waiting, err := r.takeBlockIn(ctx, a, have)
	if err != nil {
		return err
	}
	if before, _, err := a.blockDone(ctx); err != nil || before {
		return err // the second delivery can be refused twice, and the first one can have more to say after that
	}
	over := have.over()
	if have.delivery > 1 && !have.looked && !a.deleted {
		// Whoever had the job first may have said what became of the block before it gave the job back. If all of that has arrived, it's in already,
		// see settle, and decides how a round by hand goes on.
		var said, all bool
		if err := a.QueryRow(ctx, `
			SELECT count(*) > 0, coalesce(bool_or(counts AND block_covered_to > 0), false), coalesce(bool_or(counts AND block_covered_to = 0 AND block_tried_to > 0), false), coalesce(bool_or(is_block AND block_takes_everything), false)
			FROM (SELECT *, is_block AND used AND NOT spoiled AND NOT block_lost AND NOT block_takes_everything AS counts FROM enrichment_runs
				WHERE org_id = $1 AND job_id = $2 AND given_back AND NOT stopped AND delivery = 1 AND cardinality(parts) >= expected) r`, org, a.job.GetJobId()).Scan(&said, &forward, &waiting, &all); err != nil {
			return fail(err)
		}
		over = over || all
		if !said {
			// The worker that had the job before may have been killed in the middle of the block, and then nobody knows how the device took it. So
			// silence after this is no sleep, and with a round by hand, a usual scan has to find the device well first.
			if err := set(`last_stopped_at = greatest(last_stopped_at, $4::timestamptz), unanswered = true, scanned_at = CASE WHEN $5 THEN NULL ELSE scanned_at END`, at, b.GetOnly()); err != nil {
				return err
			}
			if !b.GetOnly() && !a.cancelled {
				if err := noteFruitless(ctx, a.Tx, org, space, device, int(b.GetNumber()), at); err != nil {
					return err
				}
			}
		}
	}

	outcome := outcomeName(have.end.outcome)
	if a.cancelled && have.end.outcome != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		outcome = outcomeCancelled
	}
	// If the first phase isn't over yet, going by what has arrived, the job ends with that.
	if _, err := a.Exec(ctx, `UPDATE enrichment_jobs SET block_done = true, outcome = CASE WHEN finished_at IS NOT NULL THEN outcome WHEN phase1_done THEN 'complete' WHEN block_only THEN $4 ELSE outcome END,
			finished_at = CASE WHEN phase1_done OR block_only THEN coalesce(finished_at, $3) ELSE finished_at END, worker_id = coalesce(worker_id, $5)
		WHERE org_id = $1 AND job_id = $2`, org, a.job.GetJobId(), at, outcome, have.end.worker); err != nil {
		return fail(err)
	}

	if b.GetOnly() && !a.cancelled { // whoever cancels has ended the round, and somebody can have begun another one since
		switch {
		case over: // see noteTrouble
			if err := set(`manual_next_block = NULL`); err != nil {
				return err
			}
		case forward:
			if err := r.goOn(ctx, a, at); err != nil {
				return err
			}
		default:
			wait, tries := roundRetry, roundTries
			if waiting {
				wait, tries = eyeWait, eyeTries
			}
			if err := set(`round_tries = round_tries + 1, round_at = $4, manual_next_block = CASE WHEN round_tries + 1 < $5 THEN manual_next_block END`, at.Add(wait), tries); err != nil {
				return err
			}
		}
	}

	// The ordinary scan is due when it would have been anyway, or now if somebody has asked for one meanwhile.
	if _, err := a.Exec(ctx, `UPDATE enrichment_schedule s SET finished_at = greatest(s.finished_at, s.issued_at, $4::timestamptz),
			due_at = CASE WHEN s.asked_at > s.issued_at THEN $4::timestamptz ELSE coalesce((SELECT ordinary_due_at FROM device_block_state WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3), $4::timestamptz) END
		FROM enrichment_jobs j WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $5 AND j.org_id = $1 AND j.job_id = $5 AND (j.phase1_done OR j.block_only) AND `+issued,
		org, device, space, at, a.job.GetJobId()); err != nil {
		return fail(err)
	}
	return nil
}

// takeBlockIn takes in what a block has come to, whether it got to its end or its worker gave it back. forward says that the device's ports are covered
// further than before, and waiting that this takes an eye. The job goes on being underway.
func (r *Results) takeBlockIn(ctx context.Context, a *applier, have *run) (forward, waiting bool, err error) {
	b, org, space, device, at := a.job.GetBlock(), string(a.org), a.space, a.job.GetDeviceId(), have.end.at
	if a.deleted {
		return false, false, nil
	}
	set := func(sql string) error {
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET `+sql+` WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, device, space, at); err != nil {
			return fmt.Errorf("results: noting what came of a block of device %s: %w", device, err)
		}
		return nil
	}
	if have.looked {
		if err := set(`last_block_at = greatest(last_block_at, $4::timestamptz)`); err != nil {
			return false, false, err
		}
	}
	// What was found at an address that has become somebody else's says nothing about this device, and if a part is missing,
	// nobody knows what was in it.
	if have.used && !have.blockLost && !have.spoiled && !have.blockTakesEverything && have.blockIP != nil {
		g := goneOver{block: int(b.GetNumber()), from: int(b.GetStartPort()), issued: a.issued, at: at, ip: *have.blockIP, unchecked: have.blockUnchecked}
		switch {
		case have.blockCoveredTo > 0: // and it's one of the job's ports, see contract.CheckAnswers
			g.to = int(have.blockCoveredTo)
			if forward, err = cover(ctx, a.Tx, org, space, device, g); err != nil {
				return false, false, err
			}
		case have.blockTriedTo > 0 && !have.stopped:
			g.to, waiting = int(have.blockTriedTo), true
			if err := awaitEye(ctx, a.Tx, org, space, device, g); err != nil {
				return false, false, err
			}
		case have.looked && !have.over() && !have.blockStopped && !a.cancelled && !b.GetOnly(): // a manual round counts for itself, see roundTries
			if counted, _, err := a.blockDone(ctx); err != nil || counted {
				return false, false, err // the second delivery was there first
			}
			if err := noteFruitless(ctx, a.Tx, org, space, device, int(b.GetNumber()), at); err != nil {
				return false, false, err
			}
		}
	}
	if have.blockTakesEverything {
		if err := set(`takes_everything_at = $4`); err != nil {
			return false, false, err
		}
	}
	if forward && !have.over() {
		if err := roundOver(ctx, a, at); err != nil {
			return false, false, err
		}
	}
	if have.used && have.answered && have.blockIP != nil {
		if err := a.refreshLastServicesBlock(ctx, *have.blockIP); err != nil {
			return false, false, err
		}
	}
	return forward, waiting, nil
}

// blockDone reports whether it's settled what became of the job's block, and whether the job was kept underway for that. See keepForBlock.
func (a *applier) blockDone(ctx context.Context) (done, kept bool, err error) {
	if err := a.QueryRow(ctx, `SELECT block_done, phase1_done FROM enrichment_jobs WHERE org_id = $1 AND job_id = $2`, a.org, a.job.GetJobId()).Scan(&done, &kept); err != nil {
		return false, false, fmt.Errorf("results: looking whether a job's block is over: %w", err)
	}
	return done, kept, nil
}

// over reports whether a block has come to something that ends it, and all others of its device for now.
func (r *run) over() bool { return r.stopped || r.blockTakesEverything || r.blockEndedBy > 0 }

// goOn has the next block of a manual round come right after this one, or ends the round.
func (r *Results) goOn(ctx context.Context, a *applier, at time.Time) error {
	org, device := string(a.org), a.job.GetDeviceId()
	var since *time.Time
	err := a.QueryRow(ctx, `SELECT round_since FROM device_block_state WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, device, a.space).Scan(&since)
	if err == nil && since == nil {
		since = &time.Time{}
	}
	if err != nil {
		return fmt.Errorf("results: going on with every port of device %s: %w", device, err)
	}
	have, err := loadCoverage(ctx, a.Tx, org, a.space, device)
	if err != nil {
		return err
	}
	var next *int
	if n, _, ok := nextInRound(have, *since); ok {
		next = &n
	}
	if _, err := a.Exec(ctx, `UPDATE device_block_state SET manual_next_block = CASE WHEN manual_next_block IS NOT NULL THEN $4::smallint END, round_at = $5, round_tries = 0,
			round_ended_at = CASE WHEN $4::smallint IS NULL THEN $5 ELSE round_ended_at END
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, device, a.space, next, at); err != nil {
		return fmt.Errorf("results: going on with every port of device %s: %w", device, err)
	}
	return nil
}

// noteTrouble takes in at once what a part of a block says that the device has to be protected from. The rest of the block may never
// come. Only what's covered needs all of it.
func (r *Results) noteTrouble(ctx context.Context, a *applier, have *run, res *enrichv1.Result, at time.Time) error {
	if a.deleted {
		return nil
	}
	if have.blockEndedBy > 0 && res.GetBlockEndedByPort() > 0 {
		// However the port calls itself later, and whatever becomes of its history.
		why := BlockWhyMachine
		if dial.Printer(uint16(have.blockEndedBy)) { //nolint:gosec // it has been checked
			why = BlockWhyPrinter
		}
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET blocked_off = true, blocked_reason = $4, manual_next_block = NULL WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`,
			a.org, a.job.GetDeviceId(), a.space, string(why)); err != nil {
			return fmt.Errorf("results: noting that a block came across a port of a machine: %w", err)
		}
	}
	if !have.stopped || have.troubleNoted {
		return nil
	}
	have.troubleNoted = true
	if _, err := a.Exec(ctx, `UPDATE device_block_state SET manual_next_block = NULL WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, a.org, a.job.GetDeviceId(), a.space); err != nil {
		return fmt.Errorf("results: ending a round: %w", err)
	}
	return r.stoppedInBlock(ctx, a, have, at)
}

// stoppedInBlock decides what it means that a device has stopped answering during a block. If it was silent by itself before, in the
// week before the block and since the last one that stopped, it's asleep. So one silence excuses one time. Everything else may be harm: the pauses get longer, and the third time, it's off.
func (r *Results) stoppedInBlock(ctx context.Context, a *applier, have *run, at time.Time) error {
	org, space, device := string(a.org), a.space, a.job.GetDeviceId()
	fail := func(err error) error {
		return fmt.Errorf("results: noting that device %s has stopped answering during a block: %w", device, err)
	}
	of, err := nowPartOf(ctx, a.Tx, org, device)
	if err != nil {
		return err
	}
	pause := `UPDATE device_block_state SET last_stopped_at = greatest(last_stopped_at, $4::timestamptz), paused_until = greatest(paused_until, $5::timestamptz), unanswered = $6 OR unanswered
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`
	if have.blockLost || !have.used {
		// It has another address by now, so nobody could answer at that one.
		var gone bool
		if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND `+partOf("b.device_id", "$3")+` AND b.closed_at IS NULL
			AND b.ip IS DISTINCT FROM $4::inet AND b.opened_at >= $5)`, org, space, of, have.blockIP, a.issued).Scan(&gone); err != nil {
			return fail(err)
		}
		if gone {
			if _, err := a.Exec(ctx, pause, org, device, space, at, at.Add(blockCooldown), false); err != nil {
				return fail(err)
			}
			return nil
		}
	}

	// The bus can give out a job again that has been done. That's one time, not two.
	before, err := loadBlockState(ctx, a.Tx, org, space, of)
	if err != nil {
		return err
	}
	var counted, sleeper bool
	if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM block_harm_events WHERE org_id = $1 AND event_id = $4), EXISTS (
			SELECT 1 FROM enrichment_runs r JOIN enrichment_jobs j USING (org_id, job_id)
			WHERE j.org_id = $1 AND `+partOf("j.device_id", "$2")+` AND j.address_space_id = $3 AND NOT r.is_block AND NOT j.block_only
				AND r.looked AND NOT r.answered AND r.used AND r.outcome = $7 AND NOT r.given_back AND NOT r.spoiled AND NOT r.after_stop
				AND r.ended_at >= $5 AND r.ended_at < $6 AND ($8::timestamptz IS NULL OR r.ended_at > $8))`,
		org, of, space, a.job.GetJobId(), a.issued.Add(-blockSleeperLookback), a.issued, int32(enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE), before.lastStop).Scan(&counted, &sleeper); err != nil {
		return fail(err)
	}
	if counted {
		return nil
	}
	if _, err := a.Exec(ctx, pause, org, device, space, at, at.Add(blockCooldown), true); err != nil {
		return fail(err)
	}
	if sleeper {
		return nil
	}
	state, err := loadBlockState(ctx, a.Tx, org, space, of)
	if err != nil {
		return err
	}
	wait := blockHarmFirst
	if state.harm >= 1 {
		wait = blockHarmSecond
	}
	if _, err := a.Exec(ctx, `UPDATE device_block_state SET harm_count = harm_count + 1, quarter_pace = true, last_harm_at = $4, harm_unanswered = true, paused_until = greatest(paused_until, $5::timestamptz),
			blocked_off = blocked_off OR $6, blocked_reason = CASE WHEN $6 AND NOT blocked_off THEN 'harm_suspected' ELSE blocked_reason END
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, device, space, at, at.Add(wait), state.harm+1 >= 3); err != nil {
		return fail(err)
	}
	return r.stopNetwork(ctx, a, of, have.blockIP, at)
}

// stopNetwork ends the blocks of a whole network for a day if this was the third device in it within an hour that a worker
// may have harmed, or those of the address space if they're in several.
func (r *Results) stopNetwork(ctx context.Context, a *applier, device string, ip *netip.Addr, at time.Time) error {
	fail := func(err error) error { return fmt.Errorf("results: stopping the blocks of a network: %w", err) }
	var network *netip.Prefix
	if ip != nil {
		n, err := networkOf(ctx, a.Tx, string(a.org), a.space, *ip)
		if err != nil {
			return err
		}
		network = &n
	}
	// Two that are harmed at the same moment don't see each other. So whoever counts here takes turns.
	if _, err := a.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('block_harm_events ' || $1 || ' ' || $2 || ' ' || $3, 0))`, string(a.org), a.space, a.worker); err != nil {
		return fail(err)
	}
	if _, err := a.Exec(ctx, `INSERT INTO block_harm_events (org_id, event_id, address_space_id, worker_id, device_id, range_cidr, ip, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`,
		a.org, a.job.GetJobId(), a.space, a.worker, device, network, ip, at); err != nil {
		return fail(err)
	}
	var here, all, networks int
	if err := a.QueryRow(ctx, `SELECT count(DISTINCT device_id) FILTER (WHERE range_cidr = $4), count(DISTINCT device_id), count(DISTINCT range_cidr) FROM block_harm_events
		WHERE org_id = $1 AND address_space_id = $2 AND worker_id = $3 AND occurred_at BETWEEN $5 AND $6`, a.org, a.space, a.worker, network, at.Add(-blockRangeStopWindow), at.Add(blockRangeStopWindow)).
		Scan(&here, &all, &networks); err != nil {
		return fail(err)
	}
	stop := func(network *netip.Prefix, why string) error {
		if _, err := a.Exec(ctx, `INSERT INTO block_stops (org_id, stop_id, address_space_id, worker_id, cidr, reason, created_at, until_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			a.org, db.NewID(), a.space, a.worker, network, why, at, at.Add(blockRangeStopFor)); err != nil {
			return fail(err)
		}
		return nil
	}
	if network != nil && here >= blockRangeStopCount {
		if err := stop(network, "three devices stopped answering within a day"); err != nil {
			return err
		}
	}
	if networks >= 2 && all >= blockRangeStopCount {
		return stop(nil, "three devices across multiple ranges stopped answering within a day")
	}
	return nil
}

// roundOver notes that a whole round is done, once all blocks have been covered since the last one ended. If all of them have
// been begun and covered since the last harm, the device is well.
func roundOver(ctx context.Context, a *applier, at time.Time) error {
	org, device := string(a.org), a.job.GetDeviceId()
	of, err := nowPartOf(ctx, a.Tx, org, device)
	if err != nil {
		return err
	}
	have, err := loadCoverage(ctx, a.Tx, org, a.space, of)
	if err != nil {
		return err
	}
	state, err := loadBlockState(ctx, a.Tx, org, a.space, of)
	if err != nil {
		return err
	}
	ended, well := true, true
	for n := range profile.BlockCount {
		c := have[n]
		done := c.complete(n) && c.at != nil
		ended = ended && done && (state.roundEnded == nil || c.at.After(*state.roundEnded))
		well = well && done && (state.lastHarm == nil || c.began != nil && c.began.After(*state.lastHarm))
	}
	if ended && !a.job.GetBlock().GetOnly() { // a manual round knows itself what it has left out. See goOn.
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET round_ended_at = $4, first_round_done = true WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, device, a.space, at); err != nil {
			return fmt.Errorf("results: noting the end of a round: %w", err)
		}
	}
	if well && (state.harm > 0 || state.quarter) {
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET harm_count = 0, quarter_pace = false, own_tries = 0, awake_harm = false WHERE org_id = $1 AND address_space_id = $3 AND `+partOf("device_id", "$2")+` AND NOT blocked_off`, org, of, a.space); err != nil {
			return fmt.Errorf("results: noting that a round went well: %w", err)
		}
	}
	return nil
}

// triesReadOnly reports whether a job tries all ports that only machines and printers have.
func triesReadOnly(job *enrichv1.Job) bool {
	ports, err := contract.PortsIn(job.GetProfile().GetTcpPorts())
	return err == nil && contract.Ports(dial.AllReadOnly()...).Within(ports)
}
