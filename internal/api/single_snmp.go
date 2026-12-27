package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/singlemib"
)

const (
	singleTestTimeout = 25 * time.Second
)

var errNoSuchSingleLogin = refuse(connect.CodeNotFound, "there's no such device SNMP login")

func (s infrastructureService) singleLost(err error) error {
	if s.singleAccess.Usable() != nil {
		return s.noKey(err)
	}
	return refuse(connect.CodeFailedPrecondition, "the server can't open these single-device credentials with its key any more; enter them again")
}

// useSingleLogin opens a named login from single_snmp_logins ONLY. Switch login IDs in snmp_logins
// are always rejected with NOT_FOUND.
func (s infrastructureService) useSingleLogin(ctx context.Context, tx pgx.Tx, orgID, loginID string) (*access, error) {
	if strings.TrimSpace(loginID) == "" {
		return nil, refuse(connect.CodeInvalidArgument, "choose a named device SNMP login")
	}
	a := &access{login: loginID}
	var sealed []byte
	err := tx.QueryRow(ctx, `SELECT credentials, version, username, auth_protocol, priv_protocol
		FROM single_snmp_logins WHERE org_id = $1 AND login_id = $2`, orgID, loginID).
		Scan(&sealed, &a.version, &a.username, &a.auth, &a.priv)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoSuchSingleLogin
	}
	if err != nil {
		return nil, fmt.Errorf("reading a single-device SNMP login: %w", err)
	}
	if a.credentials, err = s.singleAccess.OpenLogin(sealed, orgID, loginID); err != nil {
		return nil, s.singleLost(err)
	}
	return a, nil
}

func listSingleLogins(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.SingleSnmpLogin, error) {
	rows, err := q.Query(ctx, `
		SELECT l.login_id, l.name, l.version, l.username, l.auth_protocol, l.priv_protocol, l.created_at, l.entered_at, l.revision,
			(SELECT count(*) FROM single_approvals a WHERE a.org_id = l.org_id AND a.login_id = l.login_id)
		FROM single_snmp_logins l
		WHERE l.org_id = $1 AND ($2 = '' OR l.login_id = $2)
		ORDER BY lower(l.name), l.login_id`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing single-device SNMP logins: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.SingleSnmpLogin, error) {
		l := &apiv1.SingleSnmpLogin{Access: &apiv1.InfrastructureDevice_Access{}}
		var created, entered time.Time
		var count int64
		var rev int
		a := l.GetAccess()
		err := row.Scan(&l.LoginId, &l.Name, &a.Version, &a.Username, &a.AuthProtocol, &a.PrivProtocol, &created, &entered, &rev, &count)
		l.Revision = revisionOf(l.GetName(), a, rev)
		l.CreatedAt, l.EnteredAt = timestamp(&created), timestamp(&entered)
		l.Warnings = warnings(a.GetVersion(), a.GetAuthProtocol(), a.GetPrivProtocol())
		l.DeviceCount = uint32(max(count, 0)) //nolint:gosec // bounded
		return l, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing single-device SNMP logins: %w", err)
	}
	byID := make(map[string]*apiv1.SingleSnmpLogin, len(list))
	for _, l := range list {
		byID[l.GetLoginId()] = l
	}
	rows, err = q.Query(ctx, `
		SELECT sa.login_id, sa.device_id, coalesce(`+calledName+`, ''), host(sa.ip), sa.auth_failed, sa.restored_at IS NOT NULL
		FROM single_approvals sa JOIN devices d ON d.org_id = sa.org_id AND d.device_id = sa.device_id
		WHERE sa.org_id = $1 AND ($2 = '' OR sa.login_id = $2)
		ORDER BY sa.ip, sa.device_id`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing who takes a single-device SNMP login: %w", err)
	}
	var login string
	var d apiv1.SingleSnmpLogin_Device
	if _, err := pgx.ForEachRow(rows, []any{&login, &d.DeviceId, &d.Name, &d.Address, &d.AuthFailed, &d.WaitsSinceRestore}, func() error {
		if l := byID[login]; l != nil {
			l.Devices = append(l.Devices, &apiv1.SingleSnmpLogin_Device{DeviceId: d.GetDeviceId(), Name: d.GetName(), Address: d.GetAddress(), AuthFailed: d.GetAuthFailed(), WaitsSinceRestore: d.GetWaitsSinceRestore()})
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing who takes a single-device SNMP login: %w", err)
	}
	return list, nil
}

func (s infrastructureService) getSingleLogin(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.SingleSnmpLogin, error) {
	return only(id, errNoSuchSingleLogin, func() ([]*apiv1.SingleSnmpLogin, error) { return listSingleLogins(ctx, q, orgID, id) })
}

func singleLoginFacts(l *apiv1.SingleSnmpLogin) facts {
	return facts{"name": l.GetName(), "snmp": l.GetAccess().GetVersion()}
}

// ListSingleSnmpLogins implements the service.
func (s infrastructureService) ListSingleSnmpLogins(ctx context.Context, _ *connect.Request[apiv1.ListSingleSnmpLoginsRequest]) (*connect.Response[apiv1.ListSingleSnmpLoginsResponse], error) {
	list, err := listSingleLogins(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListSingleSnmpLoginsResponse{Logins: list}), nil
}

// CreateSingleSnmpLogin implements the service.
func (s infrastructureService) CreateSingleSnmpLogin(ctx context.Context, req *connect.Request[apiv1.CreateSingleSnmpLoginRequest]) (*connect.Response[apiv1.CreateSingleSnmpLoginResponse], error) {
	who := caller(ctx)
	name, err := checkSettingName(req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	a, err := checkLogin(req.Msg.GetAccess())
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, refuse(connect.CodeInvalidArgument, "a login needs an SNMPv3 user, or a community string")
	}
	id, resp := db.NewID(), &apiv1.CreateSingleSnmpLoginResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		sealed, err := s.singleAccess.SealLogin(a.credentials, who.orgID, id)
		if err != nil {
			return s.noKey(err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol, created_at, entered_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)`,
			who.orgID, id, name, sealed, a.version, a.username, a.auth, a.priv, s.now()); err != nil {
			if pe := (*pgconn.PgError)(nil); errors.As(err, &pe) && pe.ConstraintName == "single_snmp_logins_one_per_name" {
				return nameTaken("a login", name)
			}
			return fmt.Errorf("saving a single-device SNMP login: %w", err)
		}
		if resp.Login, err = s.getSingleLogin(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"single_snmp_login.created", id, name, compare(nil, singleLoginFacts(resp.GetLogin()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added a single-device SNMP login", "login", id, "version", a.version, "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateSingleSnmpLogin implements the service. Replacing credentials keeps all active approvals
// using this login in one transaction under LockSettings, assigning each a fresh generation and
// clearing its sequence count, auth_failed/refusal state, readings, in-flight chunks, reading-alert
// streaks (single_alerts), and search projection/timestamps (projection, last_read_at, refresh_after;
// clearing projection enqueues single_reindex so search drops old values) while preserving device,
// address, eye, MAC, check_mac, pinned engine, and user hidden-disk choices (disks, disks_forgotten).
// Switching between v2c and v3 while devices use the login is refused with FAILED_PRECONDITION.
func (s infrastructureService) UpdateSingleSnmpLogin(ctx context.Context, req *connect.Request[apiv1.UpdateSingleSnmpLoginRequest]) (*connect.Response[apiv1.UpdateSingleSnmpLoginResponse], error) {
	who, id := caller(ctx), req.Msg.GetLoginId()
	name, err := checkSettingName(req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	a, err := checkLogin(req.Msg.GetAccess())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateSingleSnmpLoginResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getSingleLogin(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if err := s.asksIf(ctx, a != nil, changingLogin); err != nil {
			return err
		}
		taken := func(err error) error {
			if pe := (*pgconn.PgError)(nil); errors.As(err, &pe) && pe.ConstraintName == "single_snmp_logins_one_per_name" {
				return nameTaken("a login", name)
			}
			return fmt.Errorf("saving a single-device SNMP login: %w", err)
		}
		var eyes []string
		if a == nil {
			if _, err := tx.Exec(ctx, `UPDATE single_snmp_logins SET name = $3 WHERE org_id = $1 AND login_id = $2`, who.orgID, id, name); err != nil {
				return taken(err)
			}
		} else {
			// Also if it's the same as before: whoever enters it again wants the devices asked again that refused it.
			if err := single.LockEyes(ctx, tx, who.orgID, single.Whose{Login: id}); err != nil {
				return fmt.Errorf("locking approvals for single-device login: %w", err)
			}
			type approvalRow struct {
				deviceID, eyeID, gen string
			}
			appRows, err := tx.Query(ctx, `SELECT device_id, eye_id, generation FROM single_approvals
				WHERE org_id = $1 AND login_id = $2 ORDER BY device_id COLLATE "C" FOR UPDATE`, who.orgID, id)
			if err != nil {
				return fmt.Errorf("locking approvals for single-device login: %w", err)
			}
			approvals, err := pgx.CollectRows(appRows, func(r pgx.CollectableRow) (x approvalRow, err error) {
				err = r.Scan(&x.deviceID, &x.eyeID, &x.gen)
				return x, err
			})
			if err != nil {
				return fmt.Errorf("locking approvals for single-device login: %w", err)
			}
			if len(approvals) > 0 && a.version != old.GetAccess().GetVersion() {
				word := "devices are"
				if len(approvals) == 1 {
					word = "device is"
				}
				return refuse(connect.CodeFailedPrecondition, "can't switch this login between SNMPv2c and SNMPv3 while %d %s using it; create a new login instead", len(approvals), word)
			}
			sealed, err := s.singleAccess.SealLogin(a.credentials, who.orgID, id)
			if err != nil {
				return s.noKey(err)
			}
			if _, err := tx.Exec(ctx, `
				UPDATE single_snmp_logins
				SET name = $3, credentials = $4, version = $5, username = $6, auth_protocol = $7, priv_protocol = $8, entered_at = $9, revision = revision + 1
				WHERE org_id = $1 AND login_id = $2`,
				who.orgID, id, name, sealed, a.version, a.username, a.auth, a.priv, s.now()); err != nil {
				return taken(err)
			}
			if len(approvals) > 0 {
				devIDs := make([]string, len(approvals))
				oldGens := make([]string, len(approvals))
				newGens := make([]string, len(approvals))
				for i, ap := range approvals {
					devIDs[i] = ap.deviceID
					oldGens[i] = ap.gen
					newGens[i] = db.NewID()
					if !slices.Contains(eyes, ap.eyeID) {
						eyes = append(eyes, ap.eyeID)
					}
				}
				if _, err := tx.Exec(ctx, `DELETE FROM single_values WHERE org_id = $1 AND device_id = ANY($2)`, who.orgID, devIDs); err != nil {
					return fmt.Errorf("clearing values for rotated single-device login: %w", err)
				}
				if _, err := tx.Exec(ctx, `DELETE FROM snapshot_chunks WHERE org_id = $1 AND single_generation = ANY($2)`, who.orgID, oldGens); err != nil {
					return fmt.Errorf("clearing chunks for rotated single-device login: %w", err)
				}
				if _, err := tx.Exec(ctx, `DELETE FROM single_alerts WHERE org_id = $1 AND generation = ANY($2)`, who.orgID, oldGens); err != nil {
					return fmt.Errorf("clearing reading alert states for rotated single-device login: %w", err)
				}
				// Clear projection/last_read_at/refresh_after (clearing projection fires single_changed
				// to enqueue single_reindex so search drops old values). Carry over disks and
				// disks_forgotten so user hidden-disk preferences survive passphrase rotation and
				// re-match by immutable volume identity on the next hrStorageTable poll.
				if _, err := tx.Exec(ctx, `UPDATE single_approvals AS a
					SET generation = v.generation, high_sequence = 0, auth_failed = false, auth_refused_since = NULL, auth_refusal_count = 0, refused_why = '', other_since = NULL, restored_at = NULL,
						stamps = '{}'::jsonb, projection = NULL, last_read_at = NULL, refresh_after = NULL, issued_at = clock_timestamp()
					FROM unnest($2::text[], $3::text[]) AS v(device_id, generation)
					WHERE a.org_id = $1 AND a.device_id = v.device_id`, who.orgID, devIDs, newGens); err != nil {
					return fmt.Errorf("rotating approvals for single-device login: %w", err)
				}
			}
		}
		if err := s.tellPollers(ctx, tx, who.orgID, eyes...); err != nil {
			return err
		}
		if resp.Login, err = s.getSingleLogin(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		before, after := singleLoginFacts(old), singleLoginFacts(resp.GetLogin())
		before["credentials"], after["credentials"] = long("as they were"), long("as they were")
		if a != nil {
			after["credentials"] = long("entered again")
		}
		return s.recordChange(ctx, tx, "single_snmp_login.changed", id, old.GetName(), before, after)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a single-device SNMP login", "login", id, "credentials_changed", a != nil, "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteSingleSnmpLogin implements the service. Deletes the login and revokes all approvals using
// it in the same transaction under LockSettings.
func (s infrastructureService) DeleteSingleSnmpLogin(ctx context.Context, req *connect.Request[apiv1.DeleteSingleSnmpLoginRequest]) (*connect.Response[apiv1.DeleteSingleSnmpLoginResponse], error) {
	who, id := caller(ctx), req.Msg.GetLoginId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getSingleLogin(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		eyeRows, err := tx.Query(ctx, `SELECT DISTINCT eye_id FROM single_approvals WHERE org_id = $1 AND login_id = $2`, who.orgID, id)
		if err != nil {
			return fmt.Errorf("finding eyes using single-device login: %w", err)
		}
		eyes, err := pgx.CollectRows(eyeRows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("finding eyes using single-device login: %w", err)
		}
		if err := single.RevokeLogin(ctx, tx, who.orgID, id); err != nil {
			return fmt.Errorf("revoking approvals for deleted single-device login: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM single_snmp_logins WHERE org_id = $1 AND login_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting a single-device SNMP login: %w", err)
		}
		if err := s.tellPollers(ctx, tx, who.orgID, eyes...); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"single_snmp_login.deleted", id, old.GetName(), compare(singleLoginFacts(old), nil)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted a single-device SNMP login", "login", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteSingleSnmpLoginResponse{}), nil
}

// ---------------------------------------------------------------- per-device single SNMP settings

type checkedSingleTarget struct {
	deviceID string
	kind     enrollv1.SingleDevice_Kind
	space    string
	ip       netip.Addr
	port     uint32
	eyeID    string
	loginID  string
}

func checkSingleTarget(t *apiv1.SingleSnmpTarget) (checkedSingleTarget, error) {
	if t == nil {
		return checkedSingleTarget{}, refuse(connect.CodeInvalidArgument, "target is required")
	}
	out := checkedSingleTarget{
		deviceID: strings.TrimSpace(t.GetDeviceId()),
		space:    strings.TrimSpace(t.GetAddressSpaceId()),
		port:     t.GetPort(),
		eyeID:    strings.TrimSpace(t.GetEyeId()),
		loginID:  strings.TrimSpace(t.GetLoginId()),
	}
	if out.deviceID == "" {
		return out, refuse(connect.CodeInvalidArgument, "choose a device")
	}
	switch t.GetKind() {
	case apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER:
		out.kind = enrollv1.SingleDevice_KIND_PRINTER
	case apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS:
		out.kind = enrollv1.SingleDevice_KIND_UPS
	case apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_STORAGE:
		out.kind = enrollv1.SingleDevice_KIND_STORAGE
	default:
		return out, refuse(connect.CodeInvalidArgument, "choose whether the device is a printer, battery backup, or storage box")
	}
	if out.eyeID == "" {
		return out, refuse(connect.CodeInvalidArgument, "choose an eye")
	}
	if out.loginID == "" {
		return out, refuse(connect.CodeInvalidArgument, "choose a named device SNMP login")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(t.GetAddress()))
	if err != nil || !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
		return out, refuse(connect.CodeInvalidArgument, "%q isn't a valid IP address", t.GetAddress())
	}
	out.ip = ip.Unmap()
	if out.port == 0 {
		out.port = 161
	}
	if out.port > 65535 {
		return out, refuse(connect.CodeInvalidArgument, "port %d isn't valid", out.port)
	}
	return out, nil
}

type singleCheckResult struct {
	eyeCurveKey        string
	eyeName            string
	login              *access
	onlyMAC            []byte
	pinnedEng          []byte
	warnings           []string
	newDest            bool
	knowsSingleDevices bool
}

// verifySinglePlacement checks every security and placement precondition under LockSettings:
// current approved unrevoked eye key, plan reachability, exclusions, open uncontested binding,
// mutual exclusion with switches (device/aliases/IP/infrastructure_addresses), and mayuse.May.
func (s infrastructureService) verifySinglePlacement(ctx context.Context, tx pgx.Tx, orgID string, t *checkedSingleTarget) (singleCheckResult, error) {
	var res singleCheckResult
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return res, err
	}
	eye, ok := p.eyes[t.eyeID]
	if !ok {
		return res, errNoSuchEye
	}
	res.eyeName = eye.Name
	if elsewhere, err := mayuse.IsElsewhere(ctx, tx, orgID, t.eyeID); err != nil {
		return res, err
	} else if elsewhere {
		return res, refuse(connect.CodeFailedPrecondition, "the eye %s is on another network", res.eyeName)
	}
	// Resolve address space from eye's site if not provided.
	if t.space == "" {
		var siteID string
		if err := tx.QueryRow(ctx, `SELECT site_id FROM eyes WHERE org_id = $1 AND eye_id = $2`, orgID, t.eyeID).Scan(&siteID); err != nil {
			return res, fmt.Errorf("looking up an eye's site: %w", err)
		}
		site, err := getSite(ctx, tx, orgID, siteID)
		if err != nil {
			return res, err
		}
		t.space = site.GetAddressSpace().GetId()
	}
	space, err := getSpace(ctx, tx, orgID, t.space)
	if err != nil {
		return res, err
	}
	// Eye must have a current approved, unrevoked curve key.
	var approved bool
	err = tx.QueryRow(ctx, `SELECT k.curve_key, coalesce(k.approved, false) FROM eye_keys k
		WHERE k.org_id = $1 AND k.eye_id = $2 AND k.revoked_at IS NULL`, orgID, t.eyeID).Scan(&res.eyeCurveKey, &approved)
	if errors.Is(err, pgx.ErrNoRows) || !approved || !enroll.ValidCurveKey(res.eyeCurveKey) {
		return res, refuse(connect.CodeFailedPrecondition, "the eye %s isn't let in", res.eyeName)
	}
	if err != nil {
		return res, fmt.Errorf("checking eye key: %w", err)
	}
	var hbRaw []byte
	hbErr := tx.QueryRow(ctx, `SELECT heartbeat FROM eye_heartbeats WHERE org_id = $1 AND eye_id = $2`, orgID, t.eyeID).Scan(&hbRaw)
	if hbErr != nil && !errors.Is(hbErr, pgx.ErrNoRows) {
		return res, fmt.Errorf("checking eye capabilities: %w", hbErr)
	}
	if hbErr == nil && len(hbRaw) > 0 {
		hb := &eyev1.Heartbeat{}
		if proto.Unmarshal(hbRaw, hb) == nil {
			if !hb.GetSingleDevices() {
				return res, refuse(connect.CodeFailedPrecondition, "the eye %s is too old to read this device", res.eyeName)
			}
			res.knowsSingleDevices = true
		}
	}
	if why := p.unreadableSingle(t.eyeID, t.ip, t.space, space.GetName()); why != "" {
		return res, refuse(connect.CodeInvalidArgument, "%s", why)
	}
	var excluded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM exclusions WHERE org_id = $1 AND (address_space_id IS NULL OR address_space_id = $2) AND cidr >>= $3::inet)`,
		orgID, t.space, t.ip).Scan(&excluded); err != nil {
		return res, fmt.Errorf("checking exclusions: %w", err)
	}
	if excluded {
		return res, refuse(connect.CodeInvalidArgument, "%s is excluded, so it can't be read", t.ip)
	}

	// Open named single-device login (never accepts a switch login ID).
	if res.login, err = s.useSingleLogin(ctx, tx, orgID, t.loginID); err != nil {
		return res, err
	}

	// Verify canonical non-infrastructure device with open, uncontested binding at (space, ip).
	var mac *string
	err = tx.QueryRow(ctx, `SELECT b.mac::text FROM devices d JOIN bindings b USING (org_id, device_id)
		WHERE d.org_id = $1 AND d.device_id = $2 AND d.kind <> 'infrastructure' AND d.status <> 'merged'
			AND b.address_space_id = $3 AND b.ip = $4 AND b.closed_at IS NULL AND NOT b.contested`,
		orgID, t.deviceID, t.space, t.ip).Scan(&mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return res, refuse(connect.CodeFailedPrecondition, "it isn't at %s now, or another device uses that address too", t.ip)
	}
	if err != nil {
		return res, fmt.Errorf("checking device binding: %w", err)
	}
	if res.login.version != "v3" && mac == nil {
		return res, refuse(connect.CodeFailedPrecondition, "nobody has seen its MAC address yet, and SNMPv2c needs that")
	}

	// Mutual exclusion with infrastructure switches by device, aliases, IP, and infrastructure_addresses.
	var switchConflict bool
	if err := tx.QueryRow(ctx, `SELECT is_network_gear($1, $2, $3, $4)`, orgID, t.deviceID, t.space, t.ip).Scan(&switchConflict); err != nil {
		return res, fmt.Errorf("checking switch conflict: %w", err)
	}
	if switchConflict {
		return res, refuse(connect.CodeFailedPrecondition, "this device is among the network gear")
	}

	// Evaluate mayuse.May.
	atFacts, err := mayuse.AtAddresses(ctx, tx, orgID, t.space, []netip.Addr{t.ip})
	if err != nil {
		return res, err
	}
	asked := atFacts[t.ip]
	asked.ByHand = true
	asked.EyeLetIn = true
	asked.Port = int(t.port)
	if res.login.version == "v3" {
		if res.login.priv == "" || res.login.priv == "none" {
			asked.Login = mayuse.V3Open
		} else {
			asked.Login = mayuse.V3
		}
	} else {
		asked.Login = mayuse.V2C
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = $2)`, orgID, t.eyeID).Scan(&asked.EyeSaysWhere); err != nil {
		return res, fmt.Errorf("checking eye addresses: %w", err)
	}
	// It's settled here for as long as the device is read like this, so it doesn't depend on whether the interface is up
	// right now. While it isn't, the eye can't check, and sends nothing.
	var attachedIPv4 bool
	if err := tx.QueryRow(ctx, `SELECT family($4::inet) = 4 AND EXISTS (
		SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = $2 AND r.address_space_id = $3 AND r.kind = 'attached' AND r.cidr >>= $4::inet)`,
		orgID, t.eyeID, t.space, t.ip).Scan(&attachedIPv4); err != nil {
		return res, fmt.Errorf("checking attached IPv4 reachability: %w", err)
	}
	// Check whether an identical active approval already exists (for new-destination confirmation & pinned engine).
	var existingSame bool
	// One that waits since a restore isn't the same any more: by now, somebody else can have the address.
	if err := tx.QueryRow(ctx, `SELECT restored_at IS NULL, engine_id FROM single_approvals
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND ip = $4 AND port = $5 AND eye_id = $6 AND login_id = $7`,
		orgID, t.deviceID, t.space, t.ip, t.port, t.eyeID, t.loginID).Scan(&existingSame, &res.pinnedEng); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return res, fmt.Errorf("checking existing single-device approval: %w", err)
	}
	res.newDest = !existingSame
	if res.login.version == "v3" && len(res.pinnedEng) > 0 {
		asked.Proven = true
		asked.TookV3 = true
	}
	if why := mayuse.May(asked); why != mayuse.Yes {
		return res, refuse(connect.CodeFailedPrecondition, "the login isn't sent: %s", why.Because(mayuse.About{Single: true}))
	}
	if res.login.version != "v3" {
		res.warnings = append(res.warnings, "SNMPv2c isn't encrypted, so anybody who can listen in gets the community string.")
		if attachedIPv4 {
			if res.onlyMAC, err = parseMAC(*mac); err != nil { // without one, it was refused above
				return res, fmt.Errorf("reading the MAC address of device %s: %w", t.deviceID, err)
			}
		} else {
			res.warnings = append(res.warnings, "The eye can't check who has the address before it asks, so whoever does gets the community string.")
		}
	}
	return res, nil
}

func parseMAC(s string) ([]byte, error) {
	var b [6]byte
	n, err := fmt.Sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5])
	if err != nil || n != 6 {
		return nil, errors.New("invalid MAC")
	}
	return b[:], nil
}

// singleWaits returns the reason and help text for a withheld single-device approval via mayuse/words.go.
func singleWaits(why mayuse.Reason) (waits, help string) {
	about := mayuse.About{Record: true, Single: true}
	waits = why.Because(about)
	if h := why.Help(about); h != "" {
		help = strings.ToUpper(h[:1]) + h[1:]
	}
	return waits, help
}

func getSingleApproval(ctx context.Context, q db.Querier, orgID, deviceID string, now time.Time) (*apiv1.SingleSnmpApproval, error) {
	var out apiv1.SingleSnmpApproval
	var spaceID, spaceName, eyeID, eyeName, loginID, loginName string
	var ip netip.Addr
	var kind int32
	var eng, hbRaw []byte
	var issued time.Time
	var withheld string
	var silent, refused, other *time.Time
	err := q.QueryRow(ctx, `
		SELECT sa.device_id, sa.kind, sa.address_space_id, a.name, sa.ip, sa.port,
			sa.eye_id, e.name, sa.login_id, coalesce(l.name, ''), sa.generation, sa.auth_failed, sa.engine_id, sa.issued_at, sa.withheld, sa.auth_refused_since, sa.refused_why, sa.other_since, h.heartbeat,
			CASE WHEN h.received_at <= $3 THEN h.received_at END
		FROM single_approvals sa
		JOIN address_spaces a ON a.org_id = sa.org_id AND a.address_space_id = sa.address_space_id
		JOIN eyes e ON e.org_id = sa.org_id AND e.eye_id = sa.eye_id
		LEFT JOIN single_snmp_logins l ON l.org_id = sa.org_id AND l.login_id = sa.login_id
		LEFT JOIN eye_heartbeats h ON h.org_id = sa.org_id AND h.eye_id = sa.eye_id
		WHERE sa.org_id = $1 AND sa.device_id = $2`, orgID, deviceID, now.Add(-eyeSilent)).
		Scan(&out.DeviceId, &kind, &spaceID, &spaceName, &ip, &out.Port,
			&eyeID, &eyeName, &loginID, &loginName, &out.Generation, &out.AuthFailed, &eng, &issued, &withheld, &refused, &out.RefusedWhy, &other, &hbRaw, &silent)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading single-device approval: %w", err)
	}
	out.Kind = apiv1.SingleDeviceKind(kind)
	out.AddressSpace = &apiv1.Named{Id: spaceID, Name: spaceName}
	out.Address = ip.Unmap().String()
	out.Eye = &apiv1.Named{Id: eyeID, Name: eyeName}
	out.Login = &apiv1.Named{Id: loginID, Name: loginName}
	out.EnginePinned = len(eng) > 0
	out.IssuedAt = timestamp(&issued)
	out.EyeOfflineSince, out.RefusedSince, out.OtherIdentitySince = timestamp(silent), timestamp(refused), timestamp(other)
	out.Waits, out.WaitsHelp = singleWaits(mayuse.Reason(withheld))
	if len(hbRaw) > 0 {
		hb := &eyev1.Heartbeat{}
		if proto.Unmarshal(hbRaw, hb) == nil {
			for _, p := range hb.GetSingleDeviceProblems() {
				if p.GetDeviceId() == deviceID {
					out.Stopped = strings.TrimRight(cut(p.GetMessage()), ".")
					break
				}
			}
		}
	}
	return &out, nil
}

// GetSingleSnmp implements the service.
func (s infrastructureService) GetSingleSnmp(ctx context.Context, req *connect.Request[apiv1.GetSingleSnmpRequest]) (*connect.Response[apiv1.GetSingleSnmpResponse], error) {
	approval, err := getSingleApproval(ctx, s.pool, caller(ctx).orgID, req.Msg.GetDeviceId(), s.now())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetSingleSnmpResponse{Approval: approval}
	if approval == nil {
		e, err := single.Ended(ctx, s.pool, caller(ctx).orgID, req.Msg.GetDeviceId())
		if err != nil {
			return nil, fmt.Errorf("asking why a device isn't read any more: %w", err)
		}
		if e != nil {
			resp.Ended = &apiv1.SingleSnmpEnding{Kind: apiv1.SingleDeviceKind(e.Kind), Address: e.IP.String(), Why: e.Why, EndedAt: timestamp(&e.At)}
		}
	}
	return connect.NewResponse(resp), nil
}

// TestSingleSnmp implements the service. Checks eye key, mayuse.May, placement, mutual exclusion,
// and password confirmation for new destinations, then sends a double-sealed one-shot command to
// the eye over cmd.<org>.<eye> and returns a sanitized preview.
func (s infrastructureService) TestSingleSnmp(ctx context.Context, req *connect.Request[apiv1.TestSingleSnmpRequest]) (*connect.Response[apiv1.TestSingleSnmpResponse], error) {
	who := caller(ctx)
	t, err := checkSingleTarget(req.Msg.GetTarget())
	if err != nil {
		return nil, err
	}
	if s.cfg.Configs == nil || s.cfg.Configs.Key == nil {
		return nil, refuse(connect.CodeFailedPrecondition, "this server can't seal a single-device test: PANOPTES_CURVE_KEY is missing")
	}
	var check singleCheckResult
	entered := t
	if err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		t = entered // as in SaveSingleSnmp
		var err error
		if check, err = s.verifySinglePlacement(ctx, tx, who.orgID, &t); err != nil {
			return err
		}
		if err := s.asksIf(ctx, check.newDest, sendingLogin); err != nil {
			return err
		}
		if s.cfg.NATS == nil {
			return refuse(connect.CodeUnavailable, "the message bus isn't available right now")
		}
		if !check.knowsSingleDevices {
			return refuse(connect.CodeFailedPrecondition, "nobody has heard from the eye %s yet", check.eyeName)
		}
		// From here on, the login is on its way.
		return s.record(ctx, tx, logged{"single_snmp.tested", t.deviceID, t.ip.String(), facts{
			"eye": t.eyeID, "login": t.loginID, "address": t.ip.String(), "port": fmt.Sprint(t.port),
		}})
	}); err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating test nonce: %w", err)
	}
	payload := &eyev1.SingleDeviceTestPayload{
		OrgId:          who.orgID,
		EyeId:          t.eyeID,
		AddressSpaceId: t.space,
		Ip:             t.ip.AsSlice(),
		Port:           t.port,
		Kind:           t.kind,
		Credentials:    check.login.credentials,
		EngineId:       slices.Clone(check.pinnedEng),
		OnlyMac:        slices.Clone(check.onlyMAC),
		Nonce:          nonce,
	}
	sealed, err := enroll.SealSingleTestAt(payload, s.cfg.Configs.Key, check.eyeCurveKey, s.now())
	if err != nil {
		return nil, fmt.Errorf("sealing single-device test: %w", err)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, singleTestTimeout)
	defer cancel()
	reply, err := bus.Send(cmdCtx, s.cfg.NATS, who.orgID, t.eyeID, &eyev1.Command{
		Command: &eyev1.Command_TestSingleDevice{
			TestSingleDevice: &eyev1.TestSingleDevice{
				Sealed:    sealed,
				RequestId: db.NewID(),
			},
		},
	})
	if errors.Is(err, bus.ErrNoAnswer) {
		return nil, refuse(connect.CodeUnavailable, "the eye %s doesn't answer", check.eyeName)
	}
	if err != nil {
		return nil, fmt.Errorf("sending single-device test to eye: %w", err)
	}
	if reply.GetOutcome() == eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND {
		return nil, refuse(connect.CodeFailedPrecondition, "the eye %s is too old to read this device", check.eyeName)
	}
	if reply.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED {
		return nil, refuse(connect.CodeFailedPrecondition, "%s", or(cut(reply.GetMessage()), "the eye couldn't run the test"))
	}

	res := reply.GetSingleDeviceTest()
	if res == nil {
		return nil, refuse(connect.CodeFailedPrecondition, "the eye %s is too old to read this device", check.eyeName)
	}
	isV3 := check.login.version == "v3"
	if err := validateSingleTestReply(t.kind, isV3, check.pinnedEng, res); err != nil {
		return nil, refuse(connect.CodeInternal, "%s", err.Error())
	}
	resp := &apiv1.TestSingleSnmpResponse{Warnings: check.warnings}
	if f := res.GetFailure(); f != nil {
		resp.Ok = false
		resp.FailureCode = singleFailureCode(f.GetCode())
		resp.FailureMessage = or(cut(f.GetMessage()), "couldn't read the device")
		return connect.NewResponse(resp), nil
	}
	resp.Ok = true
	readings, err := single.Preview(t.kind, res.GetGroups(), s.now())
	if err != nil {
		return nil, refuse(connect.CodeFailedPrecondition, "the eye %s is too old to read this device", check.eyeName)
	}
	resp.Readings = readingsOut(readings)
	return connect.NewResponse(resp), nil
}

func validateSingleTestReply(kind enrollv1.SingleDevice_Kind, isV3 bool, pinnedEng []byte, res *eyev1.SingleDeviceTest) error {
	eng := res.GetSnmpEngine()
	id := eng.GetId()
	if !isV3 && (eng != nil || len(id) > 0) {
		return errors.New("the eye returned an SNMPv3 engine ID for an SNMPv2c test")
	}
	if eng != nil {
		if len(id) < 5 || len(id) > 32 {
			return errors.New("the eye returned an invalid SNMP engine ID")
		}
		if len(pinnedEng) > 0 && !bytes.Equal(id, pinnedEng) {
			return errors.New("the eye returned an engine ID that doesn't match the pinned device")
		}
	}
	if res.GetFailure() != nil {
		return nil
	}
	if isV3 && len(id) < 5 {
		return errors.New("the eye claimed SNMPv3 success without a verified engine ID")
	}
	allowed := map[string]bool{}
	for _, o := range singlemib.Objects() {
		if o.Kind == kind {
			allowed[o.Name] = true
		}
	}
	seen := map[string]bool{}
	for _, g := range res.GetGroups() {
		name := g.GetMibObject()
		if !allowed[name] {
			return errors.New("the eye returned an unexpected MIB object")
		}
		if seen[name] {
			return errors.New("the eye returned a duplicate MIB object")
		}
		seen[name] = true
	}
	return nil
}

func singleFailureCode(code envelopev1.SnapshotErrorCode) string {
	switch code {
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
		return "auth"
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
		return "other_device"
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT:
		return "timeout"
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE:
		return "no_route"
	default:
		return "error"
	}
}

// SaveSingleSnmp implements the service.
func (s infrastructureService) SaveSingleSnmp(ctx context.Context, req *connect.Request[apiv1.SaveSingleSnmpRequest]) (*connect.Response[apiv1.SaveSingleSnmpResponse], error) {
	who := caller(ctx)
	t, err := checkSingleTarget(req.Msg.GetTarget())
	if err != nil {
		return nil, err
	}
	resp, entered := &apiv1.SaveSingleSnmpResponse{}, t
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		t = entered // its address space is filled in from the database, and anew each time that this is tried
		check, err := s.verifySinglePlacement(ctx, tx, who.orgID, &t)
		if err != nil {
			return err
		}
		if err := s.asksIf(ctx, true, sendingLogin); err != nil {
			return err
		}
		var oldEye string
		_ = tx.QueryRow(ctx, `SELECT eye_id FROM single_approvals WHERE org_id = $1 AND device_id = $2`, who.orgID, t.deviceID).Scan(&oldEye)

		_, err = single.Approve(ctx, tx, single.Approval{
			Org:    who.orgID,
			Device: t.deviceID,
			Space:  t.space,
			Eye:    t.eyeID,
			Login:  t.loginID,
			IP:     t.ip,
			Port:   t.port,
			Kind:   t.kind,
			V3:     check.login.version == "v3",
		})
		if errors.Is(err, single.ErrIneligible) {
			return refuse(connect.CodeFailedPrecondition, "%s", err.Error())
		}
		if err != nil {
			return fmt.Errorf("approving single-device SNMP polling: %w", err)
		}
		checkMAC := check.login.version != "v3" && len(check.onlyMAC) > 0
		if _, err := tx.Exec(ctx, `UPDATE single_approvals SET check_mac = $3 WHERE org_id = $1 AND device_id = $2`,
			who.orgID, t.deviceID, checkMAC); err != nil {
			return fmt.Errorf("recording single-device MAC check: %w", err)
		}
		// Drop any in-flight management-network tries for this address or any open binding of this device,
		// so they never leave the try in an eye's config or admit it as network gear.
		tryRows, err := tx.Query(ctx, `UPDATE gear_tries g
			SET state = 'dropped', why = $4, ended_at = $5, put_away = true
			WHERE g.org_id = $1 AND g.state = 'trying'
				AND ((g.address_space_id = $2 AND g.ip = $3::inet)
					OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = $6 AND b.closed_at IS NULL AND b.address_space_id = g.address_space_id AND b.ip = g.ip))
			RETURNING g.eye_id`, who.orgID, t.space, t.ip, singleTryDroppedWhy, s.now(), t.deviceID)
		if err != nil {
			return fmt.Errorf("dropping gear tries for single device: %w", err)
		}
		droppedEyes, err := pgx.CollectRows(tryRows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("dropping gear tries for single device: %w", err)
		}
		// Whoever has pressed before to have it read as network gear means something else now. Without this, that press would count again
		// once it isn't read as a single device any more. That it's to be left alone stays.
		if _, err := tx.Exec(ctx, `DELETE FROM gear_choices g WHERE g.org_id = $1 AND g.wanted = 'read'
			AND (g.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = $4)
				OR g.ip = $3::inet AND EXISTS (SELECT 1 FROM management_networks n WHERE n.org_id = $1 AND n.management_network_id = g.management_network_id AND n.address_space_id = $2))`,
			who.orgID, t.space, t.ip, t.deviceID); err != nil {
			return fmt.Errorf("forgetting a press for a single device: %w", err)
		}
		eyes := append([]string{oldEye, t.eyeID}, droppedEyes...)
		if err := s.tellPollers(ctx, tx, who.orgID, eyes...); err != nil {
			return err
		}
		if resp.Approval, err = getSingleApproval(ctx, tx, who.orgID, t.deviceID, s.now()); err != nil {
			return err
		}
		resp.Warnings = check.warnings
		return s.record(ctx, tx, logged{"single_snmp.saved", t.deviceID, t.ip.String(), facts{
			"eye": t.eyeID, "login": t.loginID, "address": t.ip.String(), "port": fmt.Sprint(t.port),
		}})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "approved single-device SNMP polling", "device", t.deviceID, "eye", t.eyeID, "login", t.loginID, "by", who.id)
	return connect.NewResponse(resp), nil
}

// StopSingleSnmp implements the service.
func (s infrastructureService) StopSingleSnmp(ctx context.Context, req *connect.Request[apiv1.StopSingleSnmpRequest]) (*connect.Response[apiv1.StopSingleSnmpResponse], error) {
	who := caller(ctx)
	deviceID := strings.TrimSpace(req.Msg.GetDeviceId())
	if deviceID == "" {
		return nil, refuse(connect.CodeInvalidArgument, "choose a device")
	}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		var oldEye string
		err := tx.QueryRow(ctx, `SELECT eye_id FROM single_approvals WHERE org_id = $1 AND device_id = $2`, who.orgID, deviceID).Scan(&oldEye)
		if errors.Is(err, pgx.ErrNoRows) {
			leaveOut(ctx)
			// It has ended by itself, and nobody wants it back.
			return single.Forget(ctx, tx, who.orgID, deviceID)
		}
		if err != nil {
			return fmt.Errorf("reading single-device approval: %w", err)
		}
		if err := single.LockEyes(ctx, tx, who.orgID, single.Whose{Eyes: []string{oldEye}}); err != nil {
			return fmt.Errorf("stopping single-device SNMP polling: %w", err)
		}
		if err := single.Revoke(ctx, tx, who.orgID, deviceID); err != nil {
			return fmt.Errorf("stopping single-device SNMP polling: %w", err)
		}
		if err := s.tellPollers(ctx, tx, who.orgID, oldEye); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"single_snmp.stopped", deviceID, "", nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "stopped single-device SNMP polling", "device", deviceID, "by", who.id)
	return connect.NewResponse(&apiv1.StopSingleSnmpResponse{}), nil
}
