package server

import (
	"context"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// GearReadsItself says whether gear in management networks can be read by itself, after a press. It's off for now, because
// from there on, logins go out without anybody choosing the device. While it's off, nobody can press,
// nothing is tried, and gear is only listed.
const GearReadsItself = false

// notInAFirstLook are the methods that a first look at a device leaves out. An eye that knows about first looks does that
// anyway. An older one at least reads no more than this. Some of it can crash or restart a switch with an old version, and
// nobody knows yet which one this has. Older eyes turn off EDP along with LLDP, and it's here so that it doesn't hang on that.
var notInAFirstLook = []envelopev1.Method{
	envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_EDP,
	envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS,
}

// addTries adds what the eye is to take a first look at: gear in a management network that nobody has read yet. Whether
// the login may go there is asked again for each config. What may not isn't in there, and whoever tends the tries ends it.
func (c Configs) addTries(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	if !c.ReadsGear {
		return nil
	}
	tries, err := mayuse.Tries(ctx, tx, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return err
	}
	keys := NewDeviceSecrets(c.Secrets)
	for _, t := range tries {
		t.EyeLetIn = true // it may only be decided in this transaction, and nobody calls this otherwise
		if t.Stale || mayuse.MayTry(t) != mayuse.Yes || len(t.Engine) == 0 {
			continue
		}
		var sealed []byte
		if err := tx.QueryRow(ctx, `SELECT credentials FROM snmp_logins WHERE org_id = $1 AND login_id = $2`, config.GetOrgId(), t.LoginID).Scan(&sealed); err != nil {
			return err
		}
		credentials, err := keys.OpenLogin(sealed, config.GetOrgId(), t.LoginID)
		if err != nil || credentials.GetUser() == nil {
			continue // without the key, there's nothing to try it with, and the login's page says so
		}
		d := &enrollv1.InfrastructureDevice{
			InfrastructureDeviceId: t.ID, Ip: t.At.AsSlice(), Port: mayuse.Port, AddressSpaceId: t.Space, Profile: enrollv1.SnmpProfile_SNMP_PROFILE_AUTO,
			Credentials: credentials, EngineId: t.Engine, FirstLook: true,
		}
		for _, m := range notInAFirstLook {
			d.Schedules = append(d.Schedules, &enrollv1.Schedule{Method: m, Off: true})
		}
		config.InfrastructureDevices = append(config.InfrastructureDevices, d)
	}
	return nil
}
