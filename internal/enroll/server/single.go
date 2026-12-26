package server

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
)

// SingleSecrets encrypts named SNMP logins for single devices (printers, UPSes, storage) under a
// key purpose completely separate from switch DeviceSecrets ("snmp credentials").
type SingleSecrets struct{ box *secrets.Box }

// NewSingleSecrets returns the secret box for single-device SNMP logins.
func NewSingleSecrets(keys *secrets.Keyring) SingleSecrets {
	return SingleSecrets{keys.For("single device snmp credentials")}
}

// Usable returns secrets.ErrNoKey if no encryption key is configured.
func (s SingleSecrets) Usable() error { return s.box.Usable() }

// SealLogin encrypts the credentials of a named single-device login.
func (s SingleSecrets) SealLogin(c *enrollv1.SnmpCredentials, orgID, loginID string) ([]byte, error) {
	plain, err := proto.Marshal(c)
	if err != nil {
		return nil, errors.New("enroll: the single-device credentials can't be encoded")
	}
	return s.box.Seal(plain, orgID, loginID, "single_login")
}

// OpenLogin decrypts the credentials of a named single-device login.
func (s SingleSecrets) OpenLogin(sealed []byte, orgID, loginID string) (*enrollv1.SnmpCredentials, error) {
	plain, err := s.box.Open(sealed, orgID, loginID, "single_login")
	if err != nil {
		return nil, err
	}
	c := &enrollv1.SnmpCredentials{}
	if proto.Unmarshal(plain, c) != nil {
		return nil, secrets.ErrCantOpen
	}
	return c, nil
}

// Reseal re-encrypts any single_snmp_logins encrypted with an older key.
func (s SingleSecrets) Reseal(ctx context.Context, pool *pgxpool.Pool) (done, lost int, err error) {
	head := s.box.Header()
	if head == nil {
		return 0, 0, nil
	}
	type row struct {
		org, id string
		sealed  []byte
	}
	rows, _ := pool.Query(ctx, `SELECT org_id, login_id, credentials FROM single_snmp_logins WHERE substr(credentials, 1, $1) <> $2`, len(head), head)
	stale, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (x row, err error) {
		err = r.Scan(&x.org, &x.id, &x.sealed)
		return x, err
	})
	if err != nil {
		return 0, 0, fmt.Errorf("enroll: looking for single-device secrets under an old key: %w", err)
	}
	for _, r := range stale {
		plain, err := s.box.Open(r.sealed, r.org, r.id, "single_login")
		if err != nil {
			lost++
			continue
		}
		again, err := s.box.Seal(plain, r.org, r.id, "single_login")
		if err != nil {
			return done, lost, err
		}
		if _, err := pool.Exec(ctx, `UPDATE single_snmp_logins SET credentials = $4 WHERE org_id = $1 AND login_id = $2 AND credentials = $3`,
			r.org, r.id, r.sealed, again); err != nil {
			return done, lost, fmt.Errorf("enroll: encrypting a single-device secret again: %w", err)
		}
		done++
	}
	return done, lost, nil
}

func singleIntervalSeconds(kind enrollv1.SingleDevice_Kind) uint32 {
	switch kind {
	case enrollv1.SingleDevice_KIND_UPS:
		return 60
	case enrollv1.SingleDevice_KIND_STORAGE:
		return 300
	default:
		return 900
	}
}

// addSingleDevices populates EyeConfig.SingleDevices from approved, eligible, non-auth_failed
// single_approvals joined with single_snmp_logins. Never sends credentials for unapproved eyes,
// withheld approvals, or auth_failed approvals.
func (c Configs) addSingleDevices(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig, withhold bool) (pending bool, err error) {
	keys := NewSingleSecrets(c.Secrets)
	if withhold {
		keys = NewSingleSecrets(nil)
	}
	facts, err := mayuse.SingleFacts(ctx, tx, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return false, err
	}
	for i := range facts {
		facts[i].EyeLetIn = !withhold
	}
	if err := noteSingleTold(ctx, tx, config.GetOrgId(), facts); err != nil {
		return false, err
	}
	if len(facts) == 0 {
		return false, nil
	}
	made, err := noteSingleMakers(ctx, tx, config.GetOrgId(), facts)
	if err != nil {
		return false, err
	}

	// Load encrypted single-device logins referenced by these approvals.
	loginIDs := make([]string, 0, len(facts))
	for _, f := range facts {
		if !slices.Contains(loginIDs, f.LoginID) {
			loginIDs = append(loginIDs, f.LoginID)
		}
	}
	sealedByLogin := map[string][]byte{}
	rows, err := tx.Query(ctx, `SELECT login_id, credentials FROM single_snmp_logins WHERE org_id = $1 AND login_id = ANY($2)`, config.GetOrgId(), loginIDs)
	if err != nil {
		return false, fmt.Errorf("enroll: reading single-device logins: %w", err)
	}
	var lid string
	var blob []byte
	if _, err := pgx.ForEachRow(rows, []any{&lid, &blob}, func() error {
		sealedByLogin[lid] = slices.Clone(blob)
		return nil
	}); err != nil {
		return false, fmt.Errorf("enroll: reading single-device logins: %w", err)
	}

	for _, f := range facts {
		if f.AuthFailed || withhold {
			continue
		}
		if mayuse.May(f.Asked) != mayuse.Yes {
			continue
		}
		if keys.Usable() != nil {
			pending = true
			continue
		}
		sealed := sealedByLogin[f.LoginID]
		if len(sealed) == 0 {
			continue
		}
		creds, err := keys.OpenLogin(sealed, config.GetOrgId(), f.LoginID)
		if err != nil {
			continue
		}
		only := f.Only()
		kind := enrollv1.SingleDevice_Kind(f.Kind)
		config.SingleDevices = append(config.SingleDevices, &enrollv1.SingleDevice{
			Target: &envelopev1.SingleTarget{
				DeviceId:           f.DeviceID,
				AddressSpaceId:     f.Space,
				Ip:                 f.IP.Unmap().AsSlice(),
				Port:               f.Port,
				ApprovalGeneration: f.Generation,
			},
			Kind:            kind,
			Credentials:     creds,
			EngineId:        slices.Clone(only.Engine),
			OnlyMac:         slices.Clone(only.FirstMAC()),
			IntervalSeconds: singleIntervalSeconds(kind),
			KnownMaker:      made[f.DeviceID],
		})
	}
	return pending, nil
}

// noteSingleMakers returns who made the storage boxes among these, if there are places to ask for more, and writes down that the eye is
// told so. What a box has said at another maker's place goes: it wasn't one of theirs.
func noteSingleMakers(ctx context.Context, tx pgx.Tx, orgID string, facts []mayuse.SingleDevice) (map[string]string, error) {
	made := map[string]string{}
	var ids, told []string
	for _, f := range facts {
		if enrollv1.SingleDevice_Kind(f.Kind) == enrollv1.SingleDevice_KIND_STORAGE {
			ids = append(ids, f.DeviceID)
		}
	}
	rows, _ := tx.Query(ctx, `SELECT device_id, value FROM device_facts_now WHERE org_id = $1 AND device_id = ANY ($2) AND fact = 'maker'`, orgID, ids)
	var id, maker string
	if _, err := pgx.ForEachRow(rows, []any{&id, &maker}, func() error { made[id] = makers.Known(maker); return nil }); err != nil {
		return nil, fmt.Errorf("enroll: looking who made single devices: %w", err)
	}
	for _, id := range ids {
		told = append(told, made[id])
	}
	if _, err := tx.Exec(ctx, `UPDATE single_approvals a SET told_maker = n.maker, said_model = '', said_version = '' FROM unnest($2::text[], $3::text[]) AS n (id, maker)
		WHERE a.org_id = $1 AND a.device_id = n.id AND a.told_maker <> n.maker`, orgID, ids, told); err != nil {
		return nil, fmt.Errorf("enroll: noting who made single devices: %w", err)
	}
	return made, nil
}

func noteSingleTold(ctx context.Context, tx pgx.Tx, orgID string, facts []mayuse.SingleDevice) error {
	for _, f := range facts {
		why := mayuse.May(f.Asked)
		only := f.Only()
		if why == f.Withheld && only.Equal(f.Told) {
			continue
		}
		var mac *string
		if m := only.FirstMAC(); len(m) > 0 {
			s := m.String()
			mac = &s
		}
		if _, err := tx.Exec(ctx, `UPDATE single_approvals SET withheld = $3, told_engine = $4, told_mac = $5::macaddr
			WHERE org_id = $1 AND device_id = $2`, orgID, f.DeviceID, string(why), only.Engine, mac); err != nil {
			return fmt.Errorf("enroll: recording single-device eligibility for %s: %w", f.DeviceID, err)
		}
	}
	return nil
}
