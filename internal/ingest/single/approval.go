package single

import (
	"context"
	"errors"
	"net/netip"
	"strings"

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
	if a.V3 {
		asked.Login = mayuse.V3
	}
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM eye_keys k WHERE k.org_id=$1 AND k.eye_id=$2 AND k.approved AND k.revoked_at IS NULL)
 AND EXISTS(SELECT 1 FROM ranges r WHERE r.org_id=$1 AND r.eye_id=$2 AND r.address_space_id=$3 AND r.cidr >>= $4::inet)
 AND NOT EXISTS (SELECT FROM infrastructure_devices i WHERE i.org_id=$1 AND (i.device_id=$5 OR (i.address_space_id=$3 AND i.address=$4)
 OR EXISTS (SELECT FROM device_aliases d WHERE d.org_id=$1 AND d.old_device_id=i.device_id AND d.new_device_id=$5)))
 AND NOT EXISTS (SELECT FROM infrastructure_addresses i WHERE i.org_id=$1 AND i.address_space_id=$3 AND i.ip=$4)
 AND NOT EXISTS (SELECT FROM bindings b WHERE b.org_id=$1 AND b.device_id=$5 AND b.closed_at IS NULL AND
 (EXISTS (SELECT FROM infrastructure_devices i WHERE i.org_id=$1 AND i.address_space_id=b.address_space_id AND i.address=b.ip)
 OR EXISTS (SELECT FROM infrastructure_addresses i WHERE i.org_id=$1 AND i.address_space_id=b.address_space_id AND i.ip=b.ip)))`, a.Org, a.Eye, a.Space, a.IP, a.Device).Scan(&asked.EyeLetIn)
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
	if err := Revoke(ctx, tx, a.Org, a.Device); err != nil {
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

func RevokeLogin(ctx context.Context, tx pgx.Tx, org, login string) error {
	if err := db.LockSettings(ctx, tx, org); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM single_approvals WHERE org_id=$1 AND login_id=$2", org, login)
	return err
}
