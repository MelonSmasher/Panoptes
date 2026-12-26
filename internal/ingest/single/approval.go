package single

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

type Approval struct {
	Org, Device, Space, Eye, Login string
	IP                             netip.Addr
	Port                           uint32
	Kind                           cfg.SingleDevice_Kind
	V3                             bool
}

var ErrIneligible = errors.New("the device cannot be read at this address through this eye")

func eligible(ctx context.Context, tx pgx.Tx, a Approval, proven bool) (bool, error) {
	facts, err := mayuse.AtAddresses(ctx, tx, a.Org, a.Space, []netip.Addr{a.IP})
	if err != nil {
		return false, err
	}
	asked, found := facts[a.IP]
	if !found {
		return false, nil
	}
	asked.ByHand = true
	asked.Proven = proven
	asked.Port = int(a.Port)
	var open bool // it's signed, and anybody can read it
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM eye_keys k WHERE k.org_id=$1 AND k.eye_id=$2 AND k.approved AND k.revoked_at IS NULL)
 AND EXISTS(SELECT 1 FROM ranges r WHERE r.org_id=$1 AND r.eye_id=$2 AND r.address_space_id=$3 AND r.cidr >>= $4::inet)
 AND NOT is_network_gear($1,$5,$3,$4),
 EXISTS (SELECT FROM single_snmp_logins l WHERE l.org_id=$1 AND l.login_id=$6 AND l.version='v3' AND l.priv_protocol IN ('','none'))`, a.Org, a.Eye, a.Space, a.IP, a.Device, a.Login).Scan(&asked.EyeLetIn, &open)
	switch {
	case open:
		asked.Login = mayuse.V3Open
	case a.V3:
		asked.Login = mayuse.V3
	}
	return mayuse.May(asked) == mayuse.Yes, err
}

// Approve is called after administrator confirmation and login validation. Replacing
// even the same login starts a new generation. The caller builds the new config.
func Approve(ctx context.Context, tx pgx.Tx, a Approval) (*pb.SingleTarget, error) {
	a.IP = a.IP.Unmap()
	if a.Kind < cfg.SingleDevice_KIND_PRINTER || a.Kind > cfg.SingleDevice_KIND_STORAGE || a.Port == 0 || a.Port > 65535 || strings.TrimSpace(a.Login) == "" || !a.IP.IsValid() || a.IP.IsUnspecified() || a.IP.IsMulticast() || a.IP.Zone() != "" {
		return nil, ErrIneligible
	}
	if err := db.LockSettings(ctx, tx, a.Org); err != nil {
		return nil, err
	}
	// Inventory holds the binding before its trigger deletes the approval.
	// Follow that order here. Revoke takes the approval lock below.
	var mac *string
	err := tx.QueryRow(ctx, `SELECT b.mac::text FROM devices d JOIN bindings b USING(org_id,device_id)
 WHERE d.org_id=$1 AND d.device_id=$2 AND d.kind<>'infrastructure' AND d.status<>'merged'
 AND b.address_space_id=$3 AND b.ip=$4 AND b.closed_at IS NULL AND NOT b.contested FOR NO KEY UPDATE OF d,b`, a.Org, a.Device, a.Space, a.IP).Scan(&mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrIneligible
	}
	if err != nil {
		return nil, err
	}
	ok, err := eligible(ctx, tx, a, false)
	if err != nil {
		return nil, err
	}
	if !ok || (!a.V3 && mac == nil) {
		return nil, ErrIneligible
	}
	if err := LockEyes(ctx, tx, a.Org, Whose{Eyes: []string{a.Eye}, Device: a.Device}); err != nil {
		return nil, err
	}
	if err := Revoke(ctx, tx, a.Org, a.Device); err != nil {
		return nil, err
	}
	if err := Forget(ctx, tx, a.Org, a.Device); err != nil {
		return nil, err
	}
	gen := db.NewID()
	_, err = tx.Exec(ctx, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3,approved_mac)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::macaddr)`, a.Org, a.Device, gen, a.Space, a.IP, a.Port, a.Eye, a.Login, int32(a.Kind), a.V3, mac)
	if err != nil {
		return nil, err
	}
	return &pb.SingleTarget{DeviceId: a.Device, AddressSpaceId: a.Space, Ip: a.IP.AsSlice(), Port: a.Port, ApprovalGeneration: gen}, nil
}

func Revoke(ctx context.Context, tx pgx.Tx, org, device string) error {
	_, err := tx.Exec(ctx, "DELETE FROM single_approvals WHERE org_id=$1 AND device_id=$2", org, device)
	return err
}

// Why an approval ended without anybody stopping it. The migration of single_endings has all of them.
const (
	otherDevice = "other_device" // another one answered
	loginGone   = "login"
	isGear      = "switch" // it has an address that network gear has
)

const ending = ` RETURNING org_id,device_id,kind,ip)
 INSERT INTO single_endings(org_id,device_id,kind,ip,why) SELECT org_id,device_id,kind,ip,$3 FROM gone
 ON CONFLICT(org_id,device_id) DO UPDATE SET kind=excluded.kind,ip=excluded.ip,why=excluded.why,ended_at=excluded.ended_at`

// endFor ends an approval, and keeps why for the device's page.
func endFor(ctx context.Context, tx pgx.Tx, org, device, why string) error {
	_, err := tx.Exec(ctx, "WITH gone AS (DELETE FROM single_approvals WHERE org_id=$1 AND device_id=$2"+ending, org, device, why)
	return err
}

// Ending is why a device isn't read any more although nobody has stopped that.
type Ending struct {
	Kind cfg.SingleDevice_Kind
	IP   netip.Addr
	Why  string
	At   time.Time
}

// own is a device and what became a part of it: an approval of one of those ends when they're merged.
const own = `(device_id=$2 OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id=$1 AND new_device_id=$2))`

// Ended returns the last one, or nil.
func Ended(ctx context.Context, q db.Querier, org, device string) (*Ending, error) {
	var e Ending
	err := q.QueryRow(ctx, "SELECT kind,ip,why,ended_at FROM single_endings WHERE org_id=$1 AND "+own+" ORDER BY ended_at DESC LIMIT 1", org, device).Scan(&e.Kind, &e.IP, &e.Why, &e.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.IP = e.IP.Unmap()
	return &e, nil
}

// Forget takes that away, once somebody has decided what's next.
func Forget(ctx context.Context, tx pgx.Tx, org, device string) error {
	_, err := tx.Exec(ctx, "DELETE FROM single_endings WHERE org_id=$1 AND "+own, org, device)
	return err
}

// LockAll takes the approvals of some devices in the order in which everybody does who takes several. After them, the eyes
// can be locked, which a trigger does when an approval goes or changes. See internal/db/lock_order.go.
func LockAll(ctx context.Context, tx pgx.Tx, org string, devices []string) error {
	_, err := tx.Exec(ctx, `SELECT FROM single_approvals WHERE org_id=$1 AND device_id=ANY($2) ORDER BY device_id COLLATE "C" FOR UPDATE`, org, devices)
	return err
}

// Whose is whose eyes to look for, for LockEyes: some eyes, and the ones that read a device or with a login.
type Whose struct {
	Eyes          []string
	Device, Login string
}

// LockEyes takes everything that some eyes read. Whoever changes one approval writes the config of its eye in the same
// transaction, and that takes all of them. By then the trigger has locked the eye, so it would be too late.
func LockEyes(ctx context.Context, tx pgx.Tx, org string, of Whose) error {
	_, err := tx.Exec(ctx, `SELECT FROM single_approvals a WHERE a.org_id=$1 AND (a.eye_id=ANY($2)
 OR a.eye_id IN (SELECT b.eye_id FROM single_approvals b WHERE b.org_id=$1 AND (b.device_id=$3 OR b.login_id=$4)))
 ORDER BY a.device_id COLLATE "C" FOR UPDATE`, org, of.Eyes, of.Device, of.Login)
	return err
}

// RevokeLogin ends the approvals of all devices that take a login.
func RevokeLogin(ctx context.Context, tx pgx.Tx, org, login string) error {
	if err := db.LockSettings(ctx, tx, org); err != nil {
		return err
	}
	if err := LockEyes(ctx, tx, org, Whose{Login: login}); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "WITH gone AS (DELETE FROM single_approvals WHERE org_id=$1 AND login_id=$2"+ending, org, login, loginGone)
	return err
}
