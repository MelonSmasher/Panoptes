package server

import (
	"context"
	"net/netip"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// addDaily puts a temporary first look in an approved eye's config. The
// record itself remains out of service, with no regular polling or VRFs.
func (c Configs) addDaily(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	org, eye := config.GetOrgId(), config.GetEyeId()
	rows, _ := tx.Query(ctx, `SELECT g.try_id,d.infrastructure_device_id,d.address,d.address_space_id,CASE WHEN `+mayuse.OldInUse("s")+` THEN s.old_credentials ELSE s.credentials END,s.credentials,g.new_login,s.port
        FROM gear_daily g JOIN infrastructure_devices d USING(org_id,infrastructure_device_id)
        JOIN infrastructure_snmp s USING(org_id,infrastructure_device_id)
        WHERE g.org_id=$1 AND g.eye_id=$2 AND g.last_version IS NULL AND NOT g.closed AND NOT g.conflict AND g.asked_at>d.out_of_service_at
            AND g.asked_at>now()-interval '30 minutes' AND d.last_poller_eye_id=g.eye_id ORDER BY g.try_id`, org, eye)
	type check struct {
		Try, ID string
		Address netip.Addr
		Space   string
		Sealed  []byte // the one that worked last
		Next    []byte // the one that takes its place, or the same
		New     bool   // it's the turn of that one
		Port    uint32
	}
	pending, err := pgx.CollectRows(rows, pgx.RowToStructByPos[check])
	if err != nil || len(pending) == 0 {
		return err
	}
	if elsewhere, err := mayuse.IsElsewhere(ctx, tx, org, eye); err != nil || elsewhere {
		return err // whoever has the address there is somebody else
	}
	allowed, err := mayuse.Daily(ctx, tx, org, eye)
	if err != nil {
		return err
	}
	keys := NewDeviceSecrets(c.Secrets)
	for _, p := range pending {
		f, ok := allowed[p.ID]
		if !ok {
			continue
		}
		sealed := p.Sealed
		if p.New && f.TakesNew() {
			sealed = p.Next
		}
		credentials, err := keys.OpenCredentials(sealed, org, p.ID)
		if err != nil {
			continue
		}
		d := &enrollv1.InfrastructureDevice{InfrastructureDeviceId: p.Try, Ip: p.Address.Unmap().AsSlice(), AddressSpaceId: p.Space, Port: p.Port, FirstLook: true, Profile: enrollv1.SnmpProfile_SNMP_PROFILE_AUTO, Credentials: credentials}
		if f.Login == mayuse.V2C {
			if credentials.GetCommunity() == nil {
				continue
			}
			for _, m := range f.MACs {
				d.OnlyMacs = append(d.OnlyMacs, m)
			}
			d.OnlyMac = d.OnlyMacs[0]
		} else {
			if credentials.GetUser() == nil {
				continue
			}
			d.EngineId, d.Tied = f.Engine, true
		}
		for _, m := range notInAFirstLook {
			d.Schedules = append(d.Schedules, &enrollv1.Schedule{Method: m, Off: true})
		}
		config.InfrastructureDevices = append(config.InfrastructureDevices, d)
	}
	return nil
}
