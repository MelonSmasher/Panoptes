package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// maxScreens is how many VNC screens of a device a job allows a look at.
	maxScreens = 2
	// screenAgain is how long after a look the next one can be, whatever came of the last. It's a bit less than a day, so
	// that a daily scan always has one.
	screenAgain = 20 * time.Hour
)

var screenOutcomes = map[enrichv1.ScreenOutcome]string{
	enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN: "seen", enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD: "password",
	enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY: "turned_away", enrichv1.ScreenOutcome_SCREEN_OUTCOME_FAILED: "failed",
}

// allowScreens lets a job look at the VNC screens of its device, if a person has allowed that for the device: those that
// were there at the last scan and that nobody has looked at today. One that was gone after the last look isn't
// among them.
func (r *Results) allowScreens(ctx context.Context, tx pgx.Tx, job *enrichv1.Job, now time.Time) error {
	if !r.cfg.Screens || !r.pictures() || !job.GetProfile().GetIdentify() {
		return nil
	}
	rows, _ := tx.Query(ctx, `
		SELECT DISTINCT s.port FROM active_services s
		WHERE s.org_id = $1 AND `+isDevice("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.transport = 'tcp' AND s.protocol = 'vnc'
			AND (SELECT c.allowed FROM picture_choices c WHERE c.org_id = $1 AND c.kind = 'vnc' AND `+isDevice("c.device_id", "$2")+` ORDER BY c.allowed, c.said_at DESC, c.device_id LIMIT 1)
			AND NOT EXISTS (SELECT 1 FROM screen_looks l WHERE l.org_id = $1 AND `+isDevice("l.device_id", "$2")+` AND l.address_space_id = $3 AND l.port = s.port
				AND l.still_there = false)
			AND NOT `+hadLook("screen")+`
		ORDER BY s.port LIMIT $5`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), now.Add(-screenAgain), maxScreens)
	ports, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return fmt.Errorf("results: looking for screens that somebody has allowed: %w", err)
	}
	for _, p := range ports {
		u, err := newUpload(ctx, tx, job)
		if err != nil {
			return err
		}
		job.Screens = append(job.Screens, &enrichv1.Screen{Port: uint32(p), Upload: u}) //nolint:gosec // the database has only ports
	}
	return nil
}

// screens records looks and clears pictures when access now requires a login.
func (a *applier) screens(ctx context.Context, ip netip.Addr, device identity.DeviceID, t *enrichv1.TargetResult) error {
	for _, s := range t.GetScreens() {
		outcome := screenOutcomes[s.GetOutcome()]
		if outcome == "" {
			outcome = "failed" // a newer worker knows more
		}
		at := a.when(s.GetLookedAt().AsTime())
		if outcome == "seen" {
			late, err := a.latePicture(ctx, device, t, "vnc", s.GetPort(), at)
			if err != nil {
				return err
			}
			if late {
				continue
			}
		}
		tag, err := a.Exec(ctx, `
			INSERT INTO screen_looks AS l (org_id, device_id, address_space_id, port, ip, outcome, viewed, reason, width, height, looked_at, job_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT (org_id, device_id, address_space_id, port) DO UPDATE SET ip = EXCLUDED.ip, outcome = EXCLUDED.outcome, viewed = EXCLUDED.viewed, reason = EXCLUDED.reason,
				width = EXCLUDED.width, height = EXCLUDED.height, looked_at = EXCLUDED.looked_at, job_id = EXCLUDED.job_id, still_there = NULL
			WHERE l.looked_at < EXCLUDED.looked_at`,
			a.org, device, a.space, s.GetPort(), ip, outcome, s.GetViewed(), s.GetReason(), s.GetWidth(), s.GetHeight(), at, a.job.GetJobId())
		if err != nil {
			return fmt.Errorf("results: noting what came of a look at a screen: %w", err)
		}
		if tag.RowsAffected() != 0 && outcome == "password" {
			if err := inventory.DropPortPictures(ctx, a.Tx, a.org, device, "vnc", a.space, s.GetPort()); err != nil {
				return err
			}
			a.Touch(device)
		}
	}
	return nil
}

// afterLooks notes whether the VNC servers that somebody has looked at are still there. Only the first scan after the
// look says something about it, and only if the host is awake: a server that's gone later has other reasons. That can be at
// another address, if the device doesn't have the one any more where somebody looked. Then it's only gone if none of the
// device's others has it, and none is left where nobody has looked yet.
func (a *applier) afterLooks(ctx context.Context, ip netip.Addr, device identity.DeviceID, t *enrichv1.TargetResult, open map[place]bool) error {
	if !t.GetResponded() {
		return nil
	}
	type pending struct {
		Device string
		Port   int32
		Job    string
		At     time.Time
		IP     netip.Addr
	}
	rows, _ := a.Query(ctx, `SELECT device_id, port, job_id, looked_at, ip FROM screen_looks l WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3
		AND (ip = $4 OR NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $3 AND b.ip = l.ip AND b.closed_at IS NULL AND `+isDevice("b.device_id", "$2")+`))
		AND viewed AND still_there IS NULL AND job_id <> $5 AND looked_at < $6`, a.org, device, a.space, ip, a.job.GetJobId(), a.issued)
	ports, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pending])
	if err != nil {
		return fmt.Errorf("results: looking for screens that were looked at: %w", err)
	}
	if len(ports) == 0 {
		return nil
	}
	attempted, err := contract.PortsIn(t.GetTcp().GetAttempted())
	if err != nil {
		return err // it has been checked
	}
	for _, l := range ports {
		p := l.Port
		if !attempted.Has(uint16(p)) { //nolint:gosec // the database has only ports
			continue
		}
		if _, err := a.Exec(ctx, `UPDATE screen_looks SET still_there = $5 WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND port = $4
			AND ip = $6 AND job_id = $7 AND looked_at = $8 AND viewed AND still_there IS NULL
			AND ($5 OR ip = $9 OR NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND `+isDevice("b.device_id", "$10")+` AND b.address_space_id = $3 AND b.closed_at IS NULL
				AND b.ip <> $9 AND NOT b.ip <<= 'fe80::/10' AND (
					NOT EXISTS (SELECT 1 FROM enriched_addresses e WHERE e.org_id = $1 AND e.address_space_id = $3 AND e.ip = b.ip AND e.generation = b.generation)
					OR EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $3 AND s.ip = b.ip AND s.transport = 'tcp' AND s.port = $4 AND s.protocol = 'vnc'))))`,
			a.org, l.Device, a.space, p, open[place{"tcp", uint32(p)}], l.IP, l.Job, l.At, ip, device); err != nil { //nolint:gosec // likewise
			return fmt.Errorf("results: noting whether a screen is still there: %w", err)
		}
	}
	return nil
}

// ErrPictureDeviceChanged means a device disappeared or merged while its choice was being saved.
var ErrPictureDeviceChanged = errors.New("the device changed; refresh the page and try again")

// ErrNoScreens means that this installation takes no pictures of screens.
var ErrNoScreens = errors.New("pictures of screens are switched off for this installation")

// AllowScreens says for some devices whether VNC screens may be looked at. Saying yes again also lets one be looked at that
// was gone after the last look. With a no, the pictures go right away. It returns the devices for which that changes
// anything. Whoever calls it has them indexed again.
func AllowScreens(ctx context.Context, tx pgx.Tx, org identity.OrgID, devices []identity.DeviceID, allowed bool, by string, now time.Time) (changed []identity.DeviceID, err error) {
	if err := inventory.LockPictures(ctx, tx, org); err != nil {
		return nil, err
	}
	// In the same order each time, so that two changes take turns.
	rows, _ := tx.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND device_id = ANY($2) AND status <> 'merged' ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, devices)
	known, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return nil, fmt.Errorf("results: looking for devices: %w", err)
	}
	if !allowed && len(known) != len(devices) {
		return nil, ErrPictureDeviceChanged
	}
	for _, d := range known {
		was, err := screensAllowed(ctx, tx, org, d)
		if err != nil {
			return nil, err
		}
		gone, err := tx.Exec(ctx, `DELETE FROM screen_looks WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND (still_there = false OR NOT $3)`, org, d, allowed)
		if err != nil {
			return nil, fmt.Errorf("results: forgetting looks at screens: %w", err)
		}
		if allowed && was == allowed && gone.RowsAffected() == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at) SELECT $1, device_id, 'vnc', $3, $4, $5 FROM devices WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`
			ON CONFLICT (org_id, device_id, kind) DO UPDATE SET revision = DEFAULT, allowed = EXCLUDED.allowed, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at`, org, d, allowed, by, now); err != nil {
			return nil, fmt.Errorf("results: writing whether screens may be looked at: %w", err)
		}
		if !allowed {
			if err := inventory.DropPictures(ctx, tx, org, d, "vnc"); err != nil {
				return nil, err
			}
		}
		changed = append(changed, d)
	}
	return changed, nil
}

func screensAllowed(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) (allowed bool, err error) {
	err = q.QueryRow(ctx, `SELECT allowed FROM picture_choices WHERE org_id = $1 AND kind = 'vnc' AND `+isDevice("device_id", "$2")+` ORDER BY allowed, said_at DESC, device_id LIMIT 1`, org, device).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("results: reading whether screens may be looked at: %w", err)
	}
	return allowed, nil
}

// ScreenLook is what came of the last look at a VNC screen.
type ScreenLook struct {
	SpaceID, SpaceName string
	Port               int
	Outcome, Reason    string
	Width, Height      int
	At                 time.Time
	// Gone says that the port didn't answer any more at the first scan after it.
	Gone bool
}

// Screens is how it stands with the VNC screens of a device.
type Screens struct {
	Allowed bool
	// By is a user's ID, and empty if nobody has said anything.
	By    string
	At    time.Time
	Ports []int
	Looks []ScreenLook
}

// ScreensOf returns how it stands with the VNC screens of a device.
func ScreensOf(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) (*Screens, error) {
	out := &Screens{}
	fail := func(err error) (*Screens, error) {
		return nil, fmt.Errorf("results: reading about the screens of device %s: %w", device, err)
	}
	err := q.QueryRow(ctx, `SELECT allowed, said_by, said_at FROM picture_choices WHERE org_id = $1 AND kind = 'vnc' AND `+isDevice("device_id", "$2")+` ORDER BY allowed, said_at DESC, device_id LIMIT 1`,
		org, device).Scan(&out.Allowed, &out.By, &out.At)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail(err)
	}
	rows, _ := q.Query(ctx, `SELECT DISTINCT port FROM active_services WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = 'tcp' AND protocol = 'vnc' ORDER BY port`, org, device)
	if out.Ports, err = pgx.CollectRows(rows, pgx.RowTo[int]); err != nil {
		return fail(err)
	}
	// Of two devices that are one now, the newer look.
	rows, _ = q.Query(ctx, `SELECT * FROM (
			SELECT DISTINCT ON (l.address_space_id, l.port) l.address_space_id, a.name, l.port, l.outcome, l.reason, l.width, l.height, l.looked_at, coalesce(NOT l.still_there, false)
			FROM screen_looks l JOIN address_spaces a USING (org_id, address_space_id)
			WHERE l.org_id = $1 AND `+isDevice("l.device_id", "$2")+` ORDER BY l.address_space_id, l.port, l.looked_at DESC) x ORDER BY port, name LIMIT 20`, org, device)
	if out.Looks, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ScreenLook]); err != nil {
		return fail(err)
	}
	return out, nil
}

// The shared lock also covers the first installation choice, when no settings row exists.
// Ordinary scans copy pictures forward, so they take the same locks as picture results.
func lockPictures(ctx context.Context, tx pgx.Tx, org, device string) error {
	if err := inventory.LockPictures(ctx, tx, identity.OrgID(org)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, org, device)
	return err
}

// grantSQL returns the identity of the effective grant. Regranting generates a new identity
// even when the clock hasn't advanced. A refusal masks the installation default.
func grantSQL(device, kind string) string {
	choices := ` FROM picture_choices c WHERE c.org_id = $1 AND c.kind = '` + kind + `' AND ` + isDevice("c.device_id", device)
	fallback := "NULL::uuid"
	if kind == "camera" {
		fallback = `(SELECT revision FROM picture_settings WHERE org_id = $1 AND kind = 'camera' AND allowed)`
	}
	return `CASE WHEN EXISTS (SELECT 1` + choices + `) THEN (SELECT CASE WHEN allowed THEN revision END` + choices + ` ORDER BY allowed, said_at DESC, device_id LIMIT 1) ELSE ` + fallback + ` END`
}

func (a *applier) checkPictures(ctx context.Context, device identity.DeviceID, t *enrichv1.TargetResult) error {
	if err := lockPictures(ctx, a.Tx, string(a.org), string(device)); err != nil {
		return err
	}
	if len(a.job.GetScreens())+len(a.job.GetCameras()) == 0 {
		return nil
	}
	var screen, camera bool
	if err := a.QueryRow(ctx, `SELECT coalesce(screen_grant = `+grantSQL("$2", "vnc")+`, false),
		coalesce(camera_grant = `+grantSQL("$2", "camera")+`, false) FROM enrichment_jobs WHERE org_id = $1 AND job_id = $3`,
		a.org, device, a.job.GetJobId()).Scan(&screen, &camera); err != nil {
		return err
	}
	if !screen || !a.screensOn {
		t.Screens = nil
	}
	if !camera || !a.camerasOn {
		t.Cameras = nil
	}
	for _, s := range t.GetServices() {
		if s.GetProtocol() == "vnc" && (!screen || !a.screensOn) || s.GetProtocol() == "rtsp" && (!camera || !a.camerasOn) {
			s.Screenshot = nil
		}
	}
	return nil
}

// latePicture compares looks across addresses and aliases. Equal times can
// be two parts of the same answer, but a password or login takes precedence.
func (a *applier) latePicture(ctx context.Context, device identity.DeviceID, t *enrichv1.TargetResult, protocol string, port uint32, at time.Time) (bool, error) {
	table, blocked := "screen_looks", "password"
	if protocol == "rtsp" {
		table, blocked = "camera_looks", "login"
	}
	var late bool
	if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT FROM `+table+` WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`
		AND address_space_id = $3 AND port = $4 AND (looked_at > $5 OR (looked_at = $5 AND outcome = $6)))`,
		a.org, device, a.space, port, at, blocked).Scan(&late); err != nil {
		return false, err
	}
	if late {
		for _, s := range t.GetServices() {
			if s.GetProtocol() == protocol && s.GetPort() == port {
				s.Screenshot = nil
			}
		}
	}
	return late, nil
}
