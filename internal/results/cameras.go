package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

var cameraOutcomes = map[enrichv1.CameraOutcome]string{
	enrichv1.CameraOutcome_CAMERA_OUTCOME_SEEN: "seen", enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN: "login",
	enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_STREAM: "no_stream", enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_DECODER: "no_decoder",
	enrichv1.CameraOutcome_CAMERA_OUTCOME_UNKNOWN_FORMAT: "unknown_format", enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED: "failed",
}

// camerasAllowed is an SQL expression: whether pictures of a device's cameras may be taken. $1 is the organization. What
// somebody has said about the device counts, and else what's said for all of them.
func camerasAllowed(device string) string {
	return `coalesce((SELECT c.allowed FROM picture_choices c WHERE c.org_id = $1 AND c.kind = 'camera' AND ` + isDevice("c.device_id", device) + ` ORDER BY c.allowed, c.said_at DESC, c.device_id LIMIT 1),
		(SELECT s.allowed FROM picture_settings s WHERE s.org_id = $1 AND s.kind = 'camera'), false)`
}

// allowCameras lets a job ask the cameras of its device for a picture, if that's allowed: those that were there at the last
// scan and that nobody has asked today. One that wanted a login isn't among them.
func (r *Results) allowCameras(ctx context.Context, tx pgx.Tx, job *enrichv1.Job, now time.Time) error {
	if !r.cfg.Cameras || !r.pictures() || !job.GetProfile().GetIdentify() {
		return nil
	}
	rows, _ := tx.Query(ctx, `
		SELECT DISTINCT s.port FROM active_services s
		WHERE s.org_id = $1 AND `+isDevice("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.transport = 'tcp' AND s.protocol = 'rtsp' AND `+camerasAllowed("$2")+`
			AND NOT EXISTS (SELECT 1 FROM camera_looks l WHERE l.org_id = $1 AND `+isDevice("l.device_id", "$2")+` AND l.address_space_id = $3 AND l.port = s.port
				AND l.outcome = 'login')
			AND NOT `+hadLook("camera")+`
		ORDER BY s.port LIMIT $5`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), now.Add(-screenAgain), maxScreens)
	ports, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return fmt.Errorf("results: looking for cameras that somebody has allowed: %w", err)
	}
	if len(ports) == 0 {
		return nil
	}
	paths, err := announcedPaths(ctx, tx, job)
	if err != nil {
		return err
	}
	for _, p := range ports {
		u, err := newUpload(ctx, tx, job)
		if err != nil {
			return err
		}
		job.Cameras = append(job.Cameras, &enrichv1.Camera{Port: uint32(p), Upload: u, Path: paths[p]}) //nolint:gosec // the database has only ports
	}
	return nil
}

// loginWords are in the addresses of cameras that take a user's name and password there. Asking at one would be logging in,
// even if the camera says it itself.
var loginWords = regexp.MustCompile(`(?i)use?r|uname|pass|pwd|auth|token|login|secret|key|cred|admin|account|session|cookie|(?:^|[^a-z])pin(?:[^a-z]|$)|(?:^|[/?&;_-])(?:u|p|pw|uid|sid)=|[@%]`)

// announcedPaths returns where cameras of a job's device have their video, by port, as they announce it over mDNS: the path
// in the TXT record of an _rtsp._tcp service. Whoever is on that network can announce something for them too, so it's never
// more than what the worker asks that very port for. Without one, the worker asks for "/".
func announcedPaths(ctx context.Context, q db.Querier, job *enrichv1.Job) (map[int32]string, error) {
	rows, _ := q.Query(ctx, `
		SELECT port, data FROM passive_services
		WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND protocol = 'mdns' AND transport = 'tcp' AND lower(fields ->> 'service') = '_rtsp._tcp'
		ORDER BY last_seen DESC, instance`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId())
	paths := map[int32]string{}
	var port int32
	var data string
	if _, err := pgx.ForEachRow(rows, []any{&port, &data}, func() error {
		// The attributes come last, each on a line of its own.
		for line := range strings.Lines(data) {
			key, path, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || paths[port] != "" || !strings.EqualFold(key, "path") {
				continue
			}
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			if contract.StreamPath.MatchString(path) && !loginWords.MatchString(path) {
				paths[port] = path
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: looking for where a camera has its video: %w", err)
	}
	return paths, nil
}

// cameras records looks and clears pictures when access now requires a login. Two devices that are one now can each have had
// a look, and a camera that's busy with the first turns the second away. That one doesn't undo that it wanted a login.
func (a *applier) cameras(ctx context.Context, device identity.DeviceID, t *enrichv1.TargetResult) error {
	for _, c := range t.GetCameras() {
		outcome := cameraOutcomes[c.GetOutcome()]
		if outcome == "" {
			outcome = "failed" // a newer worker knows more
		}
		at := a.when(c.GetLookedAt().AsTime())
		if outcome == "seen" {
			late, err := a.latePicture(ctx, device, t, "rtsp", c.GetPort(), at)
			if err != nil {
				return err
			}
			if late {
				continue
			}
		}
		tag, err := a.Exec(ctx, `
			INSERT INTO camera_looks AS l (org_id, device_id, address_space_id, port, outcome, codec, looked_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (org_id, device_id, address_space_id, port) DO UPDATE SET outcome = EXCLUDED.outcome, codec = EXCLUDED.codec, looked_at = greatest(l.looked_at, EXCLUDED.looked_at)
			WHERE CASE WHEN l.outcome = 'login' THEN EXCLUDED.outcome IN ('login', 'seen') AND l.looked_at < EXCLUDED.looked_at
				WHEN EXCLUDED.outcome = 'login' THEN l.outcome <> 'seen' OR l.looked_at < EXCLUDED.looked_at
				ELSE l.looked_at < EXCLUDED.looked_at END`,
			a.org, device, a.space, c.GetPort(), outcome, c.GetCodec(), at)
		if err != nil {
			return fmt.Errorf("results: noting what came of a look at a camera: %w", err)
		}
		if tag.RowsAffected() != 0 && outcome == "login" {
			if err := inventory.DropPortPictures(ctx, a.Tx, a.org, device, "rtsp", a.space, c.GetPort()); err != nil {
				return err
			}
			a.Touch(device)
		}
	}
	return nil
}

// looksAnyway keeps what came of looks at an address that's somebody else's by now, as far as that says when the next one may
// be: that a camera wanted a login, and that a VNC server has had a viewer, which some don't survive. As with noteAsked, that
// holds whatever has become of the address. The pictures themselves are gone.
func (a *applier) looksAnyway(ctx context.Context, ip netip.Addr, t *enrichv1.TargetResult) error {
	t.Services = nil
	for _, s := range t.GetScreens() {
		if s.GetOutcome() == enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN {
			s.Outcome = enrichv1.ScreenOutcome_SCREEN_OUTCOME_FAILED
		}
	}
	t.Cameras = slices.DeleteFunc(t.GetCameras(), func(c *enrichv1.CameraLook) bool {
		return c.GetOutcome() != enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN
	})
	if len(t.GetCameras())+len(t.GetScreens()) == 0 {
		return nil
	}
	var device identity.DeviceID // which can be a part of another one by now, or gone
	err := a.QueryRow(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2), $2)`,
		a.org, a.job.GetDeviceId()).Scan(&device)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("results: looking for the device of a picture: %w", err)
	}
	if err := a.checkPictures(ctx, device, t); err != nil {
		return err
	}
	if err := a.screens(ctx, ip, device, t); err != nil {
		return err
	}
	return a.cameras(ctx, device, t)
}

// ErrNoCameras means that this installation takes no pictures of cameras.
var ErrNoCameras = errors.New("pictures of cameras are switched off for this installation")

// AllowCameras says for some devices whether pictures of their cameras may be taken, whatever is said for all. Saying yes
// again also has one asked again that wanted a login. With a no, the pictures go right away. It returns the devices for
// which that changes anything. Whoever calls it has them indexed again.
func AllowCameras(ctx context.Context, tx pgx.Tx, org identity.OrgID, devices []identity.DeviceID, allowed bool, by string, now time.Time) (changed []identity.DeviceID, err error) {
	return setCameras(ctx, tx, org, devices, allowed, false, by, now)
}

// ErrCameraStopped means the page offered a retry under consent that no longer applies.
var ErrCameraStopped = errors.New("camera pictures are no longer allowed for this device")

// RetryCamera forgets a login finding without changing who allowed the pictures.
func RetryCamera(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID) ([]identity.DeviceID, error) {
	return setCameras(ctx, tx, org, []identity.DeviceID{device}, true, true, "", time.Time{})
}

func setCameras(ctx context.Context, tx pgx.Tx, org identity.OrgID, devices []identity.DeviceID, allowed, retry bool, by string, now time.Time) (changed []identity.DeviceID, err error) {
	if err := inventory.LockPictures(ctx, tx, org); err != nil {
		return nil, err
	}
	rows, _ := tx.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND device_id = ANY($2) AND status <> 'merged' ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, devices)
	known, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return nil, fmt.Errorf("results: looking for devices: %w", err)
	}
	if (!allowed || retry) && len(known) != len(devices) {
		return nil, ErrPictureDeviceChanged
	}
	for _, d := range known {
		var was *bool
		if err := tx.QueryRow(ctx, `SELECT (SELECT allowed FROM picture_choices WHERE org_id = $1 AND kind = 'camera' AND `+isDevice("device_id", "$2")+` ORDER BY allowed, said_at DESC, device_id LIMIT 1)`, org, d).Scan(&was); err != nil {
			return nil, fmt.Errorf("results: reading whether a camera may be asked: %w", err)
		}
		gone, err := tx.Exec(ctx, `DELETE FROM camera_looks WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND (outcome = 'login' OR NOT $3)`, org, d, allowed)
		if err != nil {
			return nil, fmt.Errorf("results: forgetting looks at cameras: %w", err)
		}
		// Older clients sent a plain yes to clear a login under the default.
		if retry || (allowed && was == nil && gone.RowsAffected() > 0) {
			var permitted bool
			if err := tx.QueryRow(ctx, `SELECT `+camerasAllowed("$2"), org, d).Scan(&permitted); err != nil {
				return nil, err
			}
			if retry && !permitted {
				return nil, ErrCameraStopped
			}
			if permitted {
				if gone.RowsAffected() > 0 {
					changed = append(changed, d)
				}
				continue
			}
		}
		if allowed && was != nil && *was == allowed && gone.RowsAffected() == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at) SELECT $1, device_id, 'camera', $3, $4, $5 FROM devices WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`
			ON CONFLICT (org_id, device_id, kind) DO UPDATE SET revision = DEFAULT, allowed = EXCLUDED.allowed, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at`, org, d, allowed, by, now); err != nil {
			return nil, fmt.Errorf("results: writing whether a camera may be asked: %w", err)
		}
		if !allowed {
			if err := inventory.DropPictures(ctx, tx, org, d, "rtsp"); err != nil {
				return nil, err
			}
		}
		changed = append(changed, d)
	}
	return changed, nil
}

// AllowAllCameras says the same for all devices that nobody has decided about. With a no, their pictures go right away: it
// returns the devices that had one, and whoever calls it has them indexed again.
func AllowAllCameras(ctx context.Context, tx pgx.Tx, org identity.OrgID, allowed bool, by string, now time.Time) (changed bool, devices []identity.DeviceID, err error) {
	if err := inventory.LockPictureSettings(ctx, tx, org); err != nil {
		return false, nil, err
	}
	was, err := CamerasOfAll(ctx, tx, org)
	if err != nil {
		return false, nil, err
	}
	if allowed && was.Allowed == allowed && was.By != "" {
		return false, nil, nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO picture_settings (org_id, kind, allowed, said_by, said_at) VALUES ($1, 'camera', $2, $3, $4)
		ON CONFLICT (org_id, kind) DO UPDATE SET revision = DEFAULT, allowed = EXCLUDED.allowed, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at`, org, allowed, by, now); err != nil {
		return false, nil, fmt.Errorf("results: writing whether cameras may be asked: %w", err)
	}
	if allowed {
		return true, nil, nil
	}
	// A merged family may have relied on the default for just some parts.
	// A remaining yes must not become a grant for the whole family.
	if _, err := tx.Exec(ctx, `WITH parts AS (
		SELECT old_device_id AS part, new_device_id AS root FROM device_aliases WHERE org_id = $1
		UNION SELECT new_device_id, new_device_id FROM device_aliases WHERE org_id = $1
	), incomplete AS (
		SELECT root FROM parts p LEFT JOIN picture_choices c ON c.org_id = $1 AND c.device_id = p.part AND c.kind = 'camera'
		GROUP BY root HAVING NOT bool_and(coalesce(c.allowed, false))
	)
	DELETE FROM picture_choices c USING parts p JOIN incomplete USING (root)
	WHERE c.org_id = $1 AND c.kind = 'camera' AND c.allowed AND c.device_id = p.part`, org); err != nil {
		return false, nil, err
	}
	rows, _ := tx.Query(ctx, `SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.status <> 'merged' AND NOT `+camerasAllowed("d.device_id")+`
		AND EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND `+isDevice("s.device_id", "d.device_id")+` AND s.protocol = 'rtsp' AND s.screenshot_id IS NOT NULL)
		ORDER BY d.device_id COLLATE "C" FOR NO KEY UPDATE OF d`, org)
	if devices, err = pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID]); err != nil {
		return false, nil, fmt.Errorf("results: looking for pictures of cameras: %w", err)
	}
	for _, d := range devices {
		if err := inventory.DropPictures(ctx, tx, org, d, "rtsp"); err != nil {
			return false, nil, err
		}
	}
	return true, devices, nil
}

// Said is what somebody has decided. By is a user's ID, and empty if nobody has said anything.
type Said struct {
	Allowed bool
	By      string
	At      time.Time
}

// CamerasOfAll returns what's said for all devices.
func CamerasOfAll(ctx context.Context, q db.Querier, org identity.OrgID) (s Said, err error) {
	err = q.QueryRow(ctx, `SELECT allowed, said_by, said_at FROM picture_settings WHERE org_id = $1 AND kind = 'camera'`, org).Scan(&s.Allowed, &s.By, &s.At)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, fmt.Errorf("results: reading whether cameras may be asked: %w", err)
	}
	return s, nil
}

// CameraLook is what came of asking a camera the last time.
type CameraLook struct {
	SpaceID, SpaceName string
	Port               int
	Outcome, Codec     string
	At                 time.Time
}

// Cameras is how it stands with the cameras of a device.
type Cameras struct {
	// Allowed is what counts, and Said what somebody has decided about this device.
	Allowed bool
	Said    Said
	Ports   []int
	Looks   []CameraLook
}

// CamerasOf returns how it stands with the cameras of a device.
func CamerasOf(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) (*Cameras, error) {
	out := &Cameras{}
	fail := func(err error) (*Cameras, error) {
		return nil, fmt.Errorf("results: reading about the cameras of device %s: %w", device, err)
	}
	if err := q.QueryRow(ctx, `SELECT `+camerasAllowed("$2"), org, device).Scan(&out.Allowed); err != nil {
		return fail(err)
	}
	err := q.QueryRow(ctx, `SELECT allowed, said_by, said_at FROM picture_choices WHERE org_id = $1 AND kind = 'camera' AND `+isDevice("device_id", "$2")+` ORDER BY allowed, said_at DESC, device_id LIMIT 1`,
		org, device).Scan(&out.Said.Allowed, &out.Said.By, &out.Said.At)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail(err)
	}
	rows, _ := q.Query(ctx, `SELECT DISTINCT port FROM active_services WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = 'tcp' AND protocol = 'rtsp' ORDER BY port`, org, device)
	if out.Ports, err = pgx.CollectRows(rows, pgx.RowTo[int]); err != nil {
		return fail(err)
	}
	rows, _ = q.Query(ctx, `SELECT * FROM (
			SELECT DISTINCT ON (l.address_space_id, l.port) l.address_space_id, a.name, l.port, l.outcome, l.codec, l.looked_at
			FROM camera_looks l JOIN address_spaces a USING (org_id, address_space_id)
			WHERE l.org_id = $1 AND `+isDevice("l.device_id", "$2")+` ORDER BY l.address_space_id, l.port, l.looked_at DESC) x ORDER BY port, name LIMIT 20`, org, device)
	if out.Looks, err = pgx.CollectRows(rows, pgx.RowToStructByPos[CameraLook]); err != nil {
		return fail(err)
	}
	return out, nil
}
