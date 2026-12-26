package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
)

// DeviceSecrets encrypts what it takes to read infrastructure devices, for the database. What's
// in there never leaves the server, except in the sealed config of the eye that needs it.
type DeviceSecrets struct{ box *secrets.Box }

// NewDeviceSecrets returns them for an installation's keys. Without any, everything fails with
// secrets.ErrNoKey.
func NewDeviceSecrets(keys *secrets.Keyring) DeviceSecrets {
	return DeviceSecrets{keys.For("snmp credentials")}
}

// Usable returns secrets.ErrNoKey if there's no key.
func (s DeviceSecrets) Usable() error { return s.box.Usable() }

// SealCredentials encrypts the credentials of a device.
func (s DeviceSecrets) SealCredentials(c *enrollv1.SnmpCredentials, orgID, deviceID string) ([]byte, error) {
	return s.seal(c, orgID, deviceID, "credentials")
}

// OpenCredentials decrypts them.
func (s DeviceSecrets) OpenCredentials(sealed []byte, orgID, deviceID string) (*enrollv1.SnmpCredentials, error) {
	return s.open(sealed, orgID, deviceID, "credentials")
}

// SealLogin encrypts the credentials of a login, which several devices take. Each of those has a copy, which
// is encrypted with SealCredentials.
func (s DeviceSecrets) SealLogin(c *enrollv1.SnmpCredentials, orgID, loginID string) ([]byte, error) {
	return s.seal(c, orgID, loginID, "login")
}

// OpenLogin decrypts them.
func (s DeviceSecrets) OpenLogin(sealed []byte, orgID, loginID string) (*enrollv1.SnmpCredentials, error) {
	return s.open(sealed, orgID, loginID, "login")
}

func (s DeviceSecrets) seal(c *enrollv1.SnmpCredentials, place ...string) ([]byte, error) {
	plain, err := proto.Marshal(c)
	if err != nil {
		return nil, errors.New("enroll: the credentials can't be encoded") // and nothing about them
	}
	return s.box.Seal(plain, place...)
}

func (s DeviceSecrets) open(sealed []byte, place ...string) (*enrollv1.SnmpCredentials, error) {
	plain, err := s.box.Open(sealed, place...)
	if err != nil {
		return nil, err
	}
	c := &enrollv1.SnmpCredentials{}
	if proto.Unmarshal(plain, c) != nil {
		return nil, secrets.ErrCantOpen
	}
	return c, nil
}

// SealCommunity encrypts the community string of a VRF.
func (s DeviceSecrets) SealCommunity(community, orgID, deviceID, vrf string) ([]byte, error) {
	return s.box.Seal([]byte(community), orgID, deviceID, "vrf", vrf)
}

// OpenCommunity decrypts it.
func (s DeviceSecrets) OpenCommunity(sealed []byte, orgID, deviceID, vrf string) (string, error) {
	plain, err := s.box.Open(sealed, orgID, deviceID, "vrf", vrf)
	return string(plain), err
}

// Reseal encrypts everything again that was encrypted with a key that's on its way out. It
// returns how much that was, and how much can't be opened with any of the keys. Somebody has to
// enter those again.
func (s DeviceSecrets) Reseal(ctx context.Context, pool *pgxpool.Pool) (done, lost int, err error) {
	head := s.box.Header()
	if head == nil {
		return 0, 0, nil // there's no key to do it with
	}
	type row struct {
		org, of, vrf string
		sealed       []byte
	}
	for _, kind := range []struct {
		read, write string
		place       func(row) []string
	}{
		{
			`SELECT org_id, infrastructure_device_id, '', credentials FROM infrastructure_snmp WHERE substr(credentials, 1, $1) <> $2`,
			`UPDATE infrastructure_snmp SET credentials = $5, login_copy = CASE WHEN login_copy = credentials THEN $5 ELSE login_copy END
				WHERE org_id = $1 AND infrastructure_device_id = $2 AND $3 = '' AND credentials = $4`,
			func(r row) []string { return []string{r.org, r.of, "credentials"} },
		},
		{
			`SELECT org_id, infrastructure_device_id, '', old_credentials FROM infrastructure_snmp WHERE substr(old_credentials, 1, $1) <> $2`,
			`UPDATE infrastructure_snmp SET old_credentials = $5 WHERE org_id = $1 AND infrastructure_device_id = $2 AND $3 = '' AND old_credentials = $4`,
			func(r row) []string { return []string{r.org, r.of, "credentials"} },
		},
		{
			`SELECT org_id, infrastructure_device_id, vrf, snmp_community FROM infrastructure_vrfs WHERE substr(snmp_community, 1, $1) <> $2`,
			`UPDATE infrastructure_vrfs SET snmp_community = $5 WHERE org_id = $1 AND infrastructure_device_id = $2 AND vrf = $3 AND snmp_community = $4`,
			func(r row) []string { return []string{r.org, r.of, "vrf", r.vrf} },
		},
		{
			`SELECT org_id, login_id, '', credentials FROM snmp_logins WHERE substr(credentials, 1, $1) <> $2`,
			`UPDATE snmp_logins SET credentials = $5 WHERE org_id = $1 AND login_id = $2 AND $3 = '' AND credentials = $4`,
			func(r row) []string { return []string{r.org, r.of, "login"} },
		},
	} {
		rows, _ := pool.Query(ctx, kind.read, len(head), head)
		stale, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (x row, err error) {
			err = r.Scan(&x.org, &x.of, &x.vrf, &x.sealed)
			return x, err
		})
		if err != nil {
			return done, lost, fmt.Errorf("enroll: looking for secrets under an old key: %w", err)
		}
		for _, r := range stale {
			place := kind.place(r)
			plain, err := s.box.Open(r.sealed, place...)
			if err != nil {
				lost++
				continue
			}
			again, err := s.box.Seal(plain, place...)
			if err != nil {
				return done, lost, err
			}
			// If somebody has entered another secret meanwhile, that one stays.
			if _, err := pool.Exec(ctx, kind.write, r.org, r.of, r.vrf, r.sealed, again); err != nil {
				return done, lost, fmt.Errorf("enroll: encrypting a secret again: %w", err)
			}
			done++
		}
	}
	return done, lost, nil
}

// The methods that each interval in the database is about.
var (
	topologyMethods = []envelopev1.Method{
		envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP,
	}
	fdbMethods      = []envelopev1.Method{envelopev1.Method_METHOD_SNMP_FDB}
	neighborMethods = []envelopev1.Method{envelopev1.Method_METHOD_SNMP_NEIGHBORS}
)

var carefulNeighbors = map[string]enrollv1.CarefulNeighbors{
	"": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_UNSPECIFIED, "anyway": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_ANYWAY, "never": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_NEVER,
}

var snmpProfiles = map[string]enrollv1.SnmpProfile{
	"auto":         enrollv1.SnmpProfile_SNMP_PROFILE_AUTO,
	"standard":     enrollv1.SnmpProfile_SNMP_PROFILE_STANDARD,
	"cisco-ios":    enrollv1.SnmpProfile_SNMP_PROFILE_CISCO_IOS,
	"extreme-exos": enrollv1.SnmpProfile_SNMP_PROFILE_EXTREME_EXOS,
}

// addDevices adds the infrastructure devices that the eye polls. If the credentials of one can't
// be opened, it's there without them, and the eye says so. The rest of the config, and above all
// the exclusions, mustn't depend on that. Without a key, they're pending. With withhold, no secret is
// opened at all, and none is for a device whose login may not be used now. See mayuse, and Finisher.lookAgain.
func (c Configs) addDevices(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig, withhold bool) error {
	keys := NewDeviceSecrets(c.Secrets)
	if withhold {
		keys = NewDeviceSecrets(nil)
	}
	facts, err := mayuse.Facts(ctx, tx, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return err
	}
	may, only := map[string]mayuse.Given{}, map[string]mayuse.Only{}
	for i := range facts {
		f := &facts[i]
		f.EyeLetIn = !withhold // it may only be decided in this transaction
		may[f.ID], only[f.ID] = f.Given(), f.Only()
	}
	if err := noteTold(ctx, tx, config.GetOrgId(), facts); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `
		SELECT d.infrastructure_device_id, d.address, d.address_space_id, s.port, s.profile, s.credentials, s.topology_every, s.fdb_every, s.neighbors_every, coalesce(s.login_change_id, ''), CASE WHEN `+mayuse.OldInUse("s")+` THEN s.old_credentials END, s.careful_neighbors, s.port_health,
			coalesce((SELECT f.value FROM device_facts_now f WHERE f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = 'maker'), '')
		FROM infrastructure_devices d
		JOIN infrastructure_snmp s ON s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id
		WHERE d.org_id = $1 AND d.poller_eye_id = $2 ORDER BY d.infrastructure_device_id`, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return err
	}
	config.InfrastructureDevices, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrollv1.InfrastructureDevice, error) {
		d := &enrollv1.InfrastructureDevice{}
		var address netip.Addr
		var profile, change string
		var sealed, old []byte
		var topology, fdb, neighbors *time.Duration
		var careful, maker string
		if err := row.Scan(&d.InfrastructureDeviceId, &address, &d.AddressSpaceId, &d.Port, &profile, &sealed, &topology, &fdb, &neighbors, &change, &old, &careful, &d.PortHealth, &maker); err != nil {
			return nil, err
		}
		d.Ip, d.CarefulNeighbors = address.Unmap().AsSlice(), carefulNeighbors[careful]
		d.KnownMaker = makers.Known(maker)
		d.Profile = max(snmpProfiles[profile], enrollv1.SnmpProfile_SNMP_PROFILE_AUTO)
		// One that isn't among the facts can't be: they were read in the same transaction, under the same lock.
		mays, known := may[d.GetInfrastructureDeviceId()]
		if !known {
			return nil, fmt.Errorf("nobody has decided about the login of %s", d.GetInfrastructureDeviceId())
		}
		given := mays.Login || mays.Next
		o := only[d.GetInfrastructureDeviceId()]
		d.EngineId, d.OnlyMac, d.Tied = o.Engine, o.FirstMAC(), o.Tied
		for _, m := range o.Own {
			d.OwnMacs = append(d.OwnMacs, m)
		}
		for _, m := range o.MACs {
			d.OnlyMacs = append(d.OnlyMacs, m)
		}
		d.CredentialsPending, d.CredentialsWithheld = given && keys.Usable() != nil, withhold
		if !given && !withhold {
			d.WithheldBecause = mays.Why.Because(mayuse.About{}) // without MAC addresses, or each new one would be a new config
		}
		if !given {
			sealed = nil
		}
		open := func(sealed []byte) *enrollv1.SnmpCredentials {
			credentials, err := keys.OpenCredentials(sealed, config.GetOrgId(), d.GetInfrastructureDeviceId())
			if err != nil {
				return nil
			}
			return credentials
		}
		d.Credentials = open(sealed)
		if change != "" {
			c := &enrollv1.SnmpLoginChange{ChangeId: change, OnlyNew: true}
			if old != nil && mays.Login {
				c.OnlyNew, c.NewCredentials, d.Credentials = false, d.Credentials, open(old)
				if !mays.Next {
					c.NewCredentials = nil
				}
				if d.Credentials == nil { // the old one is lost, and the new one needn't be
					c.OnlyNew, c.NewCredentials, d.Credentials = c.NewCredentials != nil, nil, c.NewCredentials
				}
			}
			d.LoginChange = c
		}
		for _, s := range []struct {
			every   *time.Duration
			methods []envelopev1.Method
		}{{topology, topologyMethods}, {fdb, fdbMethods}, {neighbors, neighborMethods}} {
			for _, m := range s.methods {
				if s.every != nil {
					d.Schedules = append(d.Schedules, &enrollv1.Schedule{Method: m, Interval: durationpb.New(*s.every)})
				}
			}
		}
		return d, nil
	})
	if err != nil {
		return err
	}
	if err := noteMakers(ctx, tx, config); err != nil {
		return err
	}

	rows, err = tx.Query(ctx, `
		SELECT v.infrastructure_device_id, v.vrf, v.snmp_context, v.snmp_community FROM infrastructure_vrfs v
		JOIN infrastructure_devices d ON d.org_id = v.org_id AND d.infrastructure_device_id = v.infrastructure_device_id
		WHERE d.org_id = $1 AND d.poller_eye_id = $2 ORDER BY v.infrastructure_device_id, v.vrf`, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return err
	}
	var id, name, snmpContext string
	var sealed []byte
	_, err = pgx.ForEachRow(rows, []any{&id, &name, &snmpContext, &sealed}, func() error {
		i := slices.IndexFunc(config.InfrastructureDevices, func(d *enrollv1.InfrastructureDevice) bool { return d.GetInfrastructureDeviceId() == id })
		if i < 0 {
			return nil // nobody has said how to read it
		}
		d := config.InfrastructureDevices[i]
		v := &enrollv1.SnmpVrf{Name: name, Context: snmpContext}
		if sealed != nil && may[id].Login {
			community, err := keys.OpenCommunity(sealed, config.GetOrgId(), id, name)
			if err != nil {
				// With the wrong community string, it would only fail and look like something else.
				d.Credentials = nil
			}
			v.Community = community
		}
		d.Vrfs, sealed = append(d.Vrfs, v), nil
		return nil
	})
	return err
}

// noteMakers writes down which makers the config that's being written names.
func noteMakers(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	var ids, told []string
	for _, d := range config.GetInfrastructureDevices() {
		ids, told = append(ids, d.GetInfrastructureDeviceId()), append(told, d.GetKnownMaker())
	}
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp s SET told_maker = n.maker FROM unnest($2::text[], $3::text[]) AS n (id, maker)
		WHERE s.org_id = $1 AND s.infrastructure_device_id = n.id AND s.told_maker <> n.maker`, config.GetOrgId(), ids, told); err != nil {
		return fmt.Errorf("enroll: noting who made what an eye reads: %w", err)
	}
	return nil
}

// noteTold writes down what the config that's being written says about the logins of some devices: why one isn't in it,
// or who may have it.
func noteTold(ctx context.Context, tx pgx.Tx, orgID string, devices []mayuse.Device) error {
	var ids, reasons, macLists, ownLists []string
	var next []*string
	var engines [][]byte
	var macs []net.HardwareAddr
	var contested, over, tied []bool
	list := func(macs []net.HardwareAddr) string {
		parts := make([]string, len(macs))
		for i, m := range macs {
			parts[i] = m.String()
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	for _, d := range devices {
		only := d.Only()
		given := d.Given()
		ids, reasons, next = append(ids, d.ID), append(reasons, string(given.Why)), append(next, nil)
		if d.Next != nil {
			next[len(next)-1] = (*string)(&given.NextWhy)
		}
		engines, macs = append(engines, only.Engine), append(macs, only.FirstMAC())
		macLists, ownLists, tied = append(macLists, list(only.MACs)), append(ownLists, list(only.Own)), append(tied, only.Tied)
		contested, over = append(contested, d.Contested || d.ContestedSilent), append(over, d.PressOver)
	}
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp s SET withheld = n.why, next_withheld = n.next, told_engine = n.engine, told_mac = n.mac,
			told_macs = n.macs::macaddr[], told_own_macs = n.own::macaddr[], told_tied = n.tied,
			pressed_address_at = CASE WHEN NOT n.over THEN s.pressed_address_at END,
			withheld_since = CASE WHEN s.withheld = n.why THEN s.withheld_since WHEN n.why <> '' THEN now() END,
			contest_held_at = CASE WHEN n.contested THEN coalesce(s.contest_held_at, least(now(), coalesce((
				SELECT a.contest_until FROM infrastructure_devices d
				JOIN addresses a ON a.org_id = d.org_id AND a.address_space_id = d.address_space_id AND a.ip = d.address
				WHERE d.org_id = s.org_id AND d.infrastructure_device_id = s.infrastructure_device_id
			), now()))) ELSE NULL END
		FROM unnest($2::text[], $3::text[], $4::bytea[], $5::macaddr[], $6::text[], $7::boolean[], $8::text[], $9::boolean[], $10::boolean[], $11::text[]) AS n (id, why, engine, mac, macs, contested, own, tied, over, next)
		WHERE s.org_id = $1 AND s.infrastructure_device_id = n.id
			AND ((s.withheld, s.next_withheld, s.told_engine, s.told_mac, s.told_macs, s.told_own_macs, s.told_tied) IS DISTINCT FROM (n.why, n.next, n.engine, n.mac, n.macs::macaddr[], n.own::macaddr[], n.tied)
				OR (s.contest_held_at IS NOT NULL) IS DISTINCT FROM n.contested OR n.over)`,
		orgID, ids, reasons, engines, macs, macLists, contested, ownLists, tied, over, next); err != nil {
		return fmt.Errorf("enroll: noting which logins are kept back: %w", err)
	}
	return nil
}
