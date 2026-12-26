package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// ErrNotNow means that a device can't be looked at.
var ErrNotNow = errors.New("the device has no address of ours that could be looked at, or it's switched off for the device")

// settled is an SQL condition: that the address of the binding b doesn't keep changing hands. If it
// does, nobody knows whose services a look would find. Ingest asks for one once that's over.
const settled = `NOT EXISTS (SELECT 1 FROM unsettled_addresses u WHERE u.org_id = b.org_id AND u.address_space_id = b.address_space_id AND u.ip = b.ip)`

// wanted is an SQL condition: that nobody has said that the devices of the range that the address of the binding b is
// in aren't to be scanned. Two eyes can have the same range, and then it takes only one of them.
const wanted = `NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND NOT r.port_scan AND r.cidr >>= b.ip)`

// issued is an SQL condition: that the schedule's row s has a job that hasn't ended. The row is due
// when that job counts as lost, and until then there mustn't be another one.
const issued = `(s.issued_at IS NOT NULL AND (s.finished_at IS NULL OR s.finished_at < s.issued_at) AND s.due_at <> 'infinity')`

// askedNow is an SQL expression for the schedule's asked_at when someone asks at a time. While a job is
// out, that's always after it was issued: these times can come from the clocks of different programs, or
// of the database, and then whoever asks now would seem to have asked before.
func askedNow(at string) string {
	return `CASE WHEN ` + issued + ` THEN greatest(` + at + `, s.issued_at + interval '1 microsecond') ELSE ` + at + ` END`
}

// underway is an SQL condition: that this job can still be running. $1 is now.
const underway = `(` + issued + ` AND s.due_at > $1)`

// Request has a device looked at soon because a person wants it, in every address space where it
// has an address. If someone is looking at it right now, there's another look after that one, and
// not both at once, however often this is called.
func Request(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, now time.Time) error {
	done, err := tx.Exec(ctx, `
		INSERT INTO enrichment_schedule AS s (org_id, device_id, address_space_id, due_at, reason, asked_at)
		SELECT DISTINCT b.org_id, b.device_id, b.address_space_id, $1::timestamptz, 'requested', $1::timestamptz FROM bindings b
		WHERE b.org_id = $2 AND b.device_id = $3 AND b.closed_at IS NULL AND NOT b.contested AND `+settled+` AND `+scannable+`
			AND NOT EXISTS (SELECT 1 FROM enrichment_choices e WHERE e.org_id = b.org_id AND e.device_id = b.device_id AND e.off)
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE
			SET due_at = CASE WHEN `+underway+` THEN s.due_at ELSE least(s.due_at, EXCLUDED.due_at) END,
				reason = EXCLUDED.reason, asked_at = `+askedNow("EXCLUDED.asked_at"), now, org, device)
	if err != nil {
		return fmt.Errorf("results: asking for a look at device %s: %w", device, err)
	}
	if done.RowsAffected() == 0 {
		return ErrNotNow
	}
	return nil
}

// Settings are what someone has chosen for one device. The zero value is what's usual.
type Settings struct {
	// Off: no worker connects to it. That holds for jobs that are out there already, within the
	// time that an exclusion takes.
	Off bool
	// Every is how often it's looked at. Zero: as often as every other device.
	Every time.Duration
	// Full: at every TCP port, and not only at the ones that services are usually on.
	Full bool
}

// MinEvery and MaxEvery are the limits of Settings.Every.
const (
	MinEvery = time.Hour
	MaxEvery = 90 * 24 * time.Hour
)

// SettingsOf returns the settings of a device.
func SettingsOf(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) (Settings, error) {
	var s Settings
	var every *time.Duration
	err := q.QueryRow(ctx, `SELECT off, every, profile = 'full' FROM enrichment_choices WHERE org_id = $1 AND device_id = $2`, org, device).Scan(&s.Off, &every, &s.Full)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, fmt.Errorf("results: reading the settings of device %s: %w", device, err)
	}
	if every != nil {
		s.Every = *every
	}
	return s, nil
}

// Configure replaces the settings of a device, and those of the ones that have been merged into it.
// If it's to be looked at more or less often, that counts from the last look.
func Configure(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, s Settings, now time.Time) error {
	if s.Every != 0 && (s.Every < MinEvery || s.Every > MaxEvery) {
		return fmt.Errorf("results: a device can't be looked at every %v", s.Every)
	}
	fail := func(err error) error {
		return fmt.Errorf("results: changing the settings of device %s: %w", device, err)
	}
	// So that two changes take turns.
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, org, device); err != nil {
		return fail(err)
	}
	before, err := SettingsOf(ctx, tx, org, device)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM enrichment_settings e WHERE e.org_id = $1 AND (e.device_id = $2
			OR e.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = $2))`, org, device); err != nil {
		return fail(err)
	}
	if s != (Settings{}) {
		profile, every := "default", &s.Every
		if s.Full {
			profile = "full"
		}
		if s.Every == 0 {
			every = nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO enrichment_settings (org_id, device_id, off, every, profile) VALUES ($1, $2, $3, $4, $5)`,
			org, device, s.Off, every, profile); err != nil {
			return fail(err)
		}
		// Each part is left alone for itself too. If somebody undoes the merge, that one isn't scanned either.
		if s.Off {
			if _, err := tx.Exec(ctx, `INSERT INTO enrichment_settings (org_id, device_id, off)
				SELECT org_id, old_device_id, true FROM device_aliases WHERE org_id = $1 AND new_device_id = $2`, org, device); err != nil {
				return fail(err)
			}
		}
	}
	if s.Every != before.Every || s.Off != before.Off {
		// How often is usual, only the one who issues the jobs knows. It finds out by looking once.
		if _, err := tx.Exec(ctx, `
			UPDATE enrichment_schedule s SET due_at = CASE WHEN s.finished_at IS NULL OR $4::interval IS NULL THEN $1::timestamptz
				ELSE greatest($1::timestamptz, s.finished_at + $4::interval) END
			WHERE s.org_id = $2 AND s.device_id = $3 AND NOT `+underway, now, org, device, nullable(s.Every)); err != nil {
			return fail(err)
		}
	}
	return nil
}

func nullable(d time.Duration) *time.Duration {
	if d == 0 {
		return nil
	}
	return &d
}

// State is how it stands with looking at a device in one address space.
type State int

const (
	// Planned: there will be a look, at Scan.Due.
	Planned State = iota + 1
	// Underway: a worker is looking at it, or will as soon as it gets to it.
	Underway
	// Off: someone has switched it off for the device.
	Off
	// NoAddress: the device has no address there, or only one that others are using too.
	NoAddress
	// Excluded: all of its addresses there are excluded.
	Excluded
	// NoWorker: it's nobody's job there.
	NoWorker
	// NoWorkerAtSite: there are workers, and each is only for other sites.
	NoWorkerAtSite
	// Unsettled: its addresses there keep changing hands, so it isn't known whose services a look
	// would find. That can last for a day.
	Unsettled
	// NotOurs: all of its addresses there are on the internet, and nobody has said that they belong to
	// the organization.
	NotOurs
	// TooFar: the same, but an eye has met one of them on its network. The worker that tried isn't on that
	// network.
	TooFar
	// RangeOff: somebody has switched it off for the ranges that its addresses there are in.
	RangeOff
	// Visiting: its addresses there are in networks for visitors, where nobody is scanned but network devices and
	// what somebody has marked as known.
	Visiting
)

// Scan is what's known of looking at a device in one address space.
type Scan struct {
	SpaceID, SpaceName string
	State              State
	// Due is when the next look is, if State is Planned. It's in the past if there's a queue.
	Due time.Time
	// Again: someone has asked for another look after the one that's underway.
	Again bool
	// Cancelled: someone has cancelled the one that's underway, and the worker hasn't stopped yet.
	Cancelled bool
	// Finished is when the last look ended, and Outcome how: complete, cut_short, refused or cancelled. Zero:
	// there hasn't been one.
	Finished time.Time
	Outcome  string
	// Refused are the addresses that the last look left alone, and why. If those are all, Outcome is refused.
	Refused []Refusal
	// Silent: the last look tried ports, and nothing answered on any of them, not even to say that one is closed.
	Silent bool
	// LastCancelled: somebody has cancelled the last look. If Outcome is complete, it was done by then.
	LastCancelled bool
	// Stopped is in how many looks in a row it stopped answering in the middle, up to the last one.
	Stopped int
	// Withheld is why the last look asked nothing on top of the usual, and WithheldIP the address that was the reason, if it
	// was one. Empty: it could have.
	Withheld   Withheld
	WithheldIP *netip.Addr
	// WorkerID and WorkerName say who did the last look, unless that's too long ago.
	WorkerID, WorkerName string
	// AwaySince is when the worker was last heard that will do the next look, or the last one of those. Zero: one is there, or State isn't
	// Planned.
	AwaySince        time.Time
	AwayID, AwayName string
	// WaitsForGuard: that worker is there, and waits until its host's firewall guard limits where it may go.
	WaitsForGuard bool
	// NobodyAt is the device's site, if State is NoWorkerAtSite and somebody knows it.
	NobodyAtID, NobodyAtName string
	// Elsewhere are the addresses that aren't scanned, since they're at other sites than the one whose workers scan the device.
	Elsewhere []Elsewhere
	// Block summarizes whole-block port coverage and eligibility for this device in this address space.
	Block BlockStatus
}

// Elsewhere is an address of a device at another site. SiteID is empty if nobody knows at which.
type Elsewhere struct {
	IP               netip.Addr
	SiteID, SiteName string
}

// elsewhere returns those of a device in each address space.
func elsewhere(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID, now time.Time) (map[string][]Elsewhere, error) {
	workers, err := loadCrew(ctx, q, string(org), now)
	if err != nil || !workers.bySite() {
		return nil, err
	}
	rows, _ := q.Query(ctx, `SELECT b.address_space_id, b.ip, coalesce(e.site, ''), coalesce(l.name, ''), coalesce(`+atSite("$1", "$2", "b.address_space_id", "")+`, '')
		FROM bindings b JOIN devices v USING (org_id, device_id) CROSS JOIN LATERAL (SELECT `+addressSite+` AS site) e LEFT JOIN sites l ON l.org_id = b.org_id AND l.site_id = e.site
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.closed_at IS NULL ORDER BY b.ip`, org, device)
	out := map[string][]Elsewhere{}
	var space, at string
	var one Elsewhere
	_, err = pgx.ForEachRow(rows, []any{&space, &one.IP, &one.SiteID, &one.SiteName, &at}, func() error {
		mine, _ := workers.laneOf(space, at, now)
		if its, _ := workers.laneOf(space, one.SiteID, now); its != mine {
			out[space] = append(out[space], one)
		}
		return nil
	})
	return out, err
}

// Refusal is an address that a worker left alone, though a job was about it.
type Refusal struct {
	IP  netip.Addr `json:"ip"`
	Why Why        `json:"why"`
}

// Why is why a worker left an address alone.
type Why string

const (
	// RefusedExcluded: somebody has excluded it since the job was issued.
	RefusedExcluded Why = "excluded"
	// RefusedForbidden: the worker's own limits say so. It's one of its host's addresses, or one that it was told
	// never to connect to, or it isn't for the address space any more.
	RefusedForbidden Why = "forbidden"
	// RefusedUnreachable: the worker's host has no route to it.
	RefusedUnreachable Why = "unreachable"
	// RefusedTooFar: it could be a stranger's, and it isn't on the worker's own network.
	RefusedTooFar Why = "too_far"
	// RefusedGuarded: the firewall guard on the worker's host doesn't let it there.
	RefusedGuarded Why = "guarded"
	// RefusedOther is a reason that this version doesn't know.
	RefusedOther Why = "other"
)

var refusals = map[enrichv1.TargetRefusal]Why{
	enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED: RefusedExcluded, enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN: RefusedForbidden,
	enrichv1.TargetRefusal_TARGET_REFUSAL_UNREACHABLE: RefusedUnreachable, enrichv1.TargetRefusal_TARGET_REFUSAL_TOO_FAR: RefusedTooFar,
	enrichv1.TargetRefusal_TARGET_REFUSAL_GUARDED: RefusedGuarded,
}

// Scans returns how it stands in each address space where a device has an address, or has been
// looked at.
func Scans(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID, now time.Time) ([]Scan, error) {
	settings, err := SettingsOf(ctx, q, org, device)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		WITH places AS (
			SELECT b.address_space_id, count(*) FILTER (WHERE b.usable) AS usable, count(*) FILTER (WHERE b.usable AND b.ours) AS ours, count(*) FILTER (WHERE b.usable AND b.certain) AS certain,
				count(*) FILTER (WHERE b.usable AND b.ours AND b.allowed) AS allowed, count(*) FILTER (WHERE b.usable AND b.ours AND b.allowed AND b.wanted) AS wanted,
				count(*) FILTER (WHERE b.usable AND b.ours AND b.allowed AND b.wanted AND b.invited) AS invited,
				count(*) FILTER (WHERE b.usable AND b.ours AND b.allowed AND b.wanted AND b.invited AND b.settled) AS settled
			FROM (SELECT b.address_space_id, NOT b.contested AND b.generation > 0 AND NOT b.ip <<= '169.254.0.0/16' AND NOT b.ip <<= 'fe80::/10' AS usable,
					NOT EXISTS (SELECT 1 FROM exclusions x
						WHERE x.org_id = b.org_id AND (x.address_space_id IS NULL OR x.address_space_id = b.address_space_id) AND x.cidr >>= b.ip) AS allowed,
					`+wanted+` AS wanted, `+invited+` AS invited, `+settled+` AS settled, `+scannable+` AS ours, `+inventory.Ours+` AS certain
				FROM bindings b WHERE b.org_id = $2 AND b.device_id = $3 AND b.closed_at IS NULL) b
			GROUP BY b.address_space_id)
		SELECT a.address_space_id, a.name, o.whole_blocks, coalesce(p.usable, 0), coalesce(p.ours, 0), coalesce(p.certain, 0) = 0 AND s.too_far_at IS NOT NULL, coalesce(p.allowed, 0), coalesce(p.wanted, 0), coalesce(p.invited, 0), coalesce(p.settled, 0),
			EXISTS `+scanners("$2", "a.address_space_id", "$3", "$1")+`,
			-- Nobody of those is there, or can do anything, and the one that was heard last.
			CASE WHEN here.last <= $1::timestamptz - interval '`+strconv.Itoa(int(live/time.Second))+` seconds' THEN here.last END, coalesce(here.name, ''), coalesce(here.worker_id, ''), coalesce(here.guard, false),
			coalesce(site.site_id, ''), coalesce(site.name, ''), EXISTS (SELECT 1 FROM worker_address_spaces w JOIN worker_keys k USING (org_id, worker_id) WHERE w.org_id = $2 AND w.address_space_id = a.address_space_id AND k.revoked_at IS NULL),
			coalesce(`+underway+`, false), nullif(s.due_at, 'infinity'), coalesce(s.asked_at > s.issued_at, false),
			EXISTS (SELECT 1 FROM enrichment_jobs c WHERE c.org_id = a.org_id AND c.job_id = s.job_id AND c.cancelled_at IS NOT NULL AND NOT c.recalled AND c.finished_at IS NULL),
			s.finished_at, coalesce(s.outcome, ''), coalesce(s.refusals, '[]'), coalesce(s.silent, false), coalesce(s.cancelled, false), CASE WHEN s.stopped_at = s.finished_at THEN s.stopped_looks ELSE 0 END, coalesce(w.worker_id, ''), coalesce(w.name, ''), coalesce(s.withheld, ''), s.withheld_ip
		FROM address_spaces a
		JOIN organizations o ON o.org_id = a.org_id
		LEFT JOIN LATERAL (SELECT w.worker_id, w.name, greatest(w.checked_at, k.enrolled_at) AS last, bool_and(w.waits_for_guard <> '' OR w.checked_at IS NULL OR w.checked_at <= $1::timestamptz - interval '`+strconv.Itoa(int(live/time.Second))+` seconds') OVER () AND w.waits_for_guard <> '' AS guard FROM workers w JOIN worker_keys k ON k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL
			WHERE w.org_id = $2 AND w.worker_id IN `+scanners("$2", "a.address_space_id", "$3", "$1")+` ORDER BY coalesce(w.waits_for_guard = '' AND w.checked_at > $1::timestamptz - interval '2 minutes', false) DESC, w.waits_for_guard <> '' DESC, 3 DESC, 1 LIMIT 1) here ON true
		LEFT JOIN sites site ON site.org_id = $2 AND site.site_id = `+atSite("$2", "$3", "a.address_space_id", "")+`
		LEFT JOIN places p ON p.address_space_id = a.address_space_id
		LEFT JOIN enrichment_schedule s ON s.org_id = a.org_id AND s.device_id = $3 AND s.address_space_id = a.address_space_id
		LEFT JOIN LATERAL (SELECT j.worker_id FROM enrichment_jobs j
			WHERE j.org_id = a.org_id AND j.device_id = $3 AND j.address_space_id = a.address_space_id AND j.finished_at = s.finished_at
			ORDER BY j.issued_at DESC LIMIT 1) j ON true
		LEFT JOIN workers w ON w.org_id = a.org_id AND w.worker_id = j.worker_id
		WHERE a.org_id = $2 AND (p.address_space_id IS NOT NULL OR s.device_id IS NOT NULL)
		ORDER BY lower(a.name), a.address_space_id`, now, org, device)
	if err != nil {
		return nil, fmt.Errorf("results: reading the looks at device %s: %w", device, err)
	}
	var wholeBlocks bool
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s Scan, err error) {
		var usable, ours, allowed, open, invited, steady int
		var staffed, out, far bool
		var due, finished, away *time.Time
		var awayName, awayID, siteID, siteName string
		var guard, others bool // others: there are workers, whoever they're for
		if err := row.Scan(&s.SpaceID, &s.SpaceName, &wholeBlocks, &usable, &ours, &far, &allowed, &open, &invited, &steady, &staffed, &away, &awayName, &awayID, &guard, &siteID, &siteName, &others, &out, &due, &s.Again, &s.Cancelled, &finished, &s.Outcome, &s.Refused, &s.Silent, &s.LastCancelled, &s.Stopped, &s.WorkerID, &s.WorkerName, &s.Withheld, &s.WithheldIP); err != nil {
			return s, err
		}
		if finished != nil {
			s.Finished = *finished
		}
		switch {
		case settings.Off:
			s.State = Off
		case usable == 0:
			s.State = NoAddress
		case ours == 0:
			s.State = NotOurs
		case allowed == 0:
			s.State = Excluded
		case open == 0:
			s.State = RangeOff
		case invited == 0:
			s.State = Visiting
		case far:
			s.State = TooFar
		case out:
			s.State = Underway
		case steady == 0:
			s.State = Unsettled
		case !staffed:
			s.State = NoWorker
		default:
			// Without a time, it's just waiting to be put into the schedule.
			s.State, s.Due = Planned, now
			if due != nil {
				s.Due = *due
			}
		}
		if s.State == NoWorker && others {
			s.State, s.NobodyAtID, s.NobodyAtName = NoWorkerAtSite, siteID, siteName
		}
		switch {
		case s.State != Planned:
		case guard:
			s.AwayID, s.AwayName, s.WaitsForGuard = awayID, awayName, true
		case away != nil:
			s.AwaySince, s.AwayID, s.AwayName = *away, awayID, awayName
		}
		s.Again, s.Cancelled = s.Again && s.State == Underway, s.Cancelled && s.State == Underway
		return s, nil
	})
	if err != nil {
		return nil, fmt.Errorf("results: reading the looks at device %s: %w", device, err)
	}
	there, err := elsewhere(ctx, q, org, device, now)
	if err != nil {
		return nil, fmt.Errorf("results: reading which addresses of device %s are at another site: %w", device, err)
	}
	for i := range list {
		list[i].Elsewhere = there[list[i].SpaceID]
	}
	if wholeBlocks && blocksInThisVersion(ctx) {
		for i := range list {
			if list[i].Block, err = BlockProgress(ctx, q, org, device, list[i].SpaceID, now); err != nil {
				return nil, fmt.Errorf("results: reading block coverage of device %s: %w", device, err)
			}
		}
	}
	return list, nil
}
