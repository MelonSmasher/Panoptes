package api

import (
	"cmp"
	"context"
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
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// Several devices can take one login. Each of them still has a copy of its credentials, encrypted for the
// device, because that's what an eye's config is made of. Whatever changes a login changes the copies too, in
// the same transaction. A device whose copy is something else has its own: see login_copy in the migration.

// sendingLogin is what somebody confirms who has a login sent to where it didn't go before.
const sendingLogin = "sending a login where it didn't go before"

// changingLogin is the same for whoever enters other credentials for a login. Whoever has a stolen session could enter some that
// they know, and everything that takes the login from then on would be sent those.
const changingLogin = "changing a login"

var errNoSuchLogin = refuse(connect.CodeNotFound, "there's no such login")

// useLogin gets the credentials of the login that a device is to take. It does nothing if a isn't about one.
func (s infrastructureService) useLogin(ctx context.Context, tx pgx.Tx, orgID string, a *access) error {
	if a == nil || a.login == "" {
		return nil
	}
	var sealed []byte
	err := tx.QueryRow(ctx, `SELECT credentials, version, username, auth_protocol, priv_protocol FROM snmp_logins WHERE org_id = $1 AND login_id = $2`,
		orgID, a.login).Scan(&sealed, &a.version, &a.username, &a.auth, &a.priv)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoSuchLogin
	}
	if err != nil {
		return fmt.Errorf("reading a login: %w", err)
	}
	if a.credentials, err = s.access.OpenLogin(sealed, orgID, a.login); err != nil {
		return s.lost(err)
	}
	return nil
}

// lost says what to do if secrets that are kept can't be opened.
func (s infrastructureService) lost(err error) error {
	if s.access.Usable() != nil {
		return s.noKey(err)
	}
	return refuse(connect.CodeFailedPrecondition, "the server can't open this login with its key any more; enter it again")
}

// checkLogin checks what somebody has entered for a login. It returns nil for nil.
func checkLogin(a *apiv1.SnmpAccess) (*access, error) {
	switch {
	case a.GetLoginId() != "":
		return nil, refuse(connect.CodeInvalidArgument, "a login can't take another one; enter an SNMPv3 user, or a community string")
	case len(a.GetCommunity().GetByVrf()) > 0:
		return nil, refuse(connect.CodeInvalidArgument, "a login has one community string; those for VRFs belong to a router")
	}
	return checkAccess(a, &infrastructure{})
}

// saveLogin writes a login. Without access, what's there of that stays. Otherwise, it's written into every device
// that takes the login, and these eyes have to be told. Each device keeps the one that worked last until it has answered to
// the new one.
func (s infrastructureService) saveLogin(ctx context.Context, tx pgx.Tx, orgID, id, name string, a *access) (eyes []string, err error) {
	taken := func(err error) error {
		if pe := (*pgconn.PgError)(nil); errors.As(err, &pe) && pe.ConstraintName == "snmp_logins_one_per_name" {
			return nameTaken("a login", name)
		}
		return fmt.Errorf("saving a login: %w", err)
	}
	if a == nil {
		if _, err := tx.Exec(ctx, `UPDATE snmp_logins SET name = $3 WHERE org_id = $1 AND login_id = $2`, orgID, id, name); err != nil {
			return nil, taken(err)
		}
		return nil, nil
	}
	// Ingest writes to the same devices, in the order in which they were read.
	if err := lockSwitches(ctx, tx, orgID); err != nil {
		return nil, err
	}
	sealed, err := s.access.SealLogin(a.credentials, orgID, id)
	if err != nil {
		return nil, s.noKey(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO snmp_logins AS l (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol, created_at, entered_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
		ON CONFLICT (org_id, login_id) DO UPDATE SET name = EXCLUDED.name, credentials = EXCLUDED.credentials, version = EXCLUDED.version, username = EXCLUDED.username,
			auth_protocol = EXCLUDED.auth_protocol, priv_protocol = EXCLUDED.priv_protocol, entered_at = EXCLUDED.entered_at, revision = l.revision + 1`,
		orgID, id, name, sealed, a.version, a.username, a.auth, a.priv, s.now()); err != nil {
		return nil, taken(err)
	}

	rows, _ := tx.Query(ctx, `
		SELECT d.infrastructure_device_id, coalesce(d.poller_eye_id, ''), CASE WHEN `+mayuse.OldInUse("i")+` THEN i.old_credentials ELSE i.credentials END
		FROM infrastructure_devices d JOIN infrastructure_snmp i USING (org_id, infrastructure_device_id)
		WHERE org_id = $1 AND i.login_id = $2 AND i.login_copy = i.credentials ORDER BY d.infrastructure_device_id COLLATE "C" FOR NO KEY UPDATE OF i`, orgID, id)
	type taker struct {
		ID, Eye string
		Now     []byte // what it's read with, encrypted
	}
	takers, err := pgx.CollectRows(rows, pgx.RowToStructByPos[taker])
	if err != nil {
		return nil, fmt.Errorf("finding out who takes a login: %w", err)
	}
	ids, sealedFor, opens := make([]string, len(takers)), make([][]byte, len(takers)), make([]bool, len(takers))
	for n, t := range takers {
		if sealedFor[n], err = s.access.SealCredentials(a.credentials, orgID, t.ID); err != nil {
			return nil, s.noKey(err)
		}
		_, err := s.access.OpenCredentials(t.Now, orgID, t.ID)
		ids[n], opens[n], eyes = t.ID, err == nil, append(eyes, t.Eye)
	}
	// The one that worked last stays: the old one during a change, and otherwise the one that it has. One that nobody has answered to
	// never does, and neither does one that can't be opened any more because its key is gone. A device that takes SNMPv3 isn't asked
	// with a community string next to that either, or whoever is silent would get it: whoever enters one has decided that it's read
	// with that from now on.
	old := mayuse.OldInUse("s")
	keeps := func(column string) string {
		return `CASE WHEN NOT n.opens THEN NULL WHEN ` + old + ` AND (s.old_version <> 'v3' OR $5 <> 'v2c') THEN s.old_` + column + `
				WHEN s.login_change_id IS NULL AND (s.version <> 'v3' OR $5 <> 'v2c') THEN s.` + column + ` END`
	}
	if _, err := tx.Exec(ctx, `
		UPDATE infrastructure_snmp s SET credentials = n.sealed, login_copy = n.sealed, version = $5, username = $6, auth_protocol = $7, priv_protocol = $8, login_change_id = $4, login_changed_at = $9, login_outdated = false,
			old_credentials = `+keeps("credentials")+`, old_version = `+keeps("version")+`, old_priv_protocol = `+keeps("priv_protocol")+`, next_withheld = NULL
		FROM unnest($2::text[], $3::bytea[], $10::boolean[]) AS n (id, sealed, opens) WHERE s.org_id = $1 AND s.infrastructure_device_id = n.id`,
		orgID, ids, sealedFor, db.NewID(), a.version, a.username, a.auth, a.priv, s.now(), opens); err != nil {
		return nil, fmt.Errorf("changing the login of some devices: %w", err)
	}
	return eyes, nil
}

// loginDevice is a device that has credentials, with what it takes to compare them.
type loginDevice struct {
	*apiv1.SnmpLogin_Device
	login  string // or "" for its own
	sealed []byte
	access *apiv1.InfrastructureDevice_Access
	change loginChange
}

// loginDevices returns all devices that have credentials, by name.
func loginDevices(ctx context.Context, q db.Querier, orgID string) ([]loginDevice, error) {
	rows, _ := q.Query(ctx, `
		SELECT d.infrastructure_device_id, d.name, d.address, a.address_space_id, a.name, e.eye_id, e.name,
			coalesce(CASE WHEN i.login_copy = i.credentials THEN i.login_id END, ''), i.credentials, i.version, i.username, i.auth_protocol, i.priv_protocol,
			(SELECT r.cidr FROM ranges r WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.cidr >>= d.address ORDER BY masklen(r.cidr) DESC LIMIT 1),
			coalesce(i.login_change_id, ''), i.login_changed_at, `+mayuse.OldInUse("i")+`, i.withheld, coalesce(i.next_withheld, ''), (`+mayuse.VersionInUse("i")+`) = 'v2c', ARRAY(SELECT m::text FROM unnest(i.approved_macs) m),
			d.out_of_service_at IS NOT NULL, EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id AND t.answered_at >= coalesce(i.login_since, '-infinity'))
		FROM infrastructure_devices d
		JOIN infrastructure_snmp i USING (org_id, infrastructure_device_id)
		JOIN address_spaces a ON a.org_id = d.org_id AND a.address_space_id = d.address_space_id
		LEFT JOIN eyes e ON e.org_id = d.org_id AND e.eye_id = d.poller_eye_id
		WHERE d.org_id = $1 ORDER BY lower(d.name), d.infrastructure_device_id`, orgID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (loginDevice, error) {
		d := loginDevice{SnmpLogin_Device: &apiv1.SnmpLogin_Device{AddressSpace: &apiv1.Named{}}, access: &apiv1.InfrastructureDevice_Access{}}
		var address netip.Addr
		var eyeID, eye *string
		var network *netip.Prefix
		err := row.Scan(&d.InfrastructureDeviceId, &d.Name, &address, &d.AddressSpace.Id, &d.AddressSpace.Name, &eyeID, &eye,
			&d.login, &d.sealed, &d.access.Version, &d.access.Username, &d.access.AuthProtocol, &d.access.PrivProtocol, &network, &d.change.id, &d.change.at, &d.change.old, &d.change.withheld, &d.change.next, &d.change.v2c, &d.change.approved, &d.OutOfService, &d.change.answered)
		d.Address = address.Unmap().String()
		if eyeID != nil && eye != nil {
			d.Poller = &apiv1.Named{Id: *eyeID, Name: *eye}
		}
		if network != nil {
			d.Network = network.String()
		}
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing who takes which login: %w", err)
	}
	return list, nil
}

// keptLogin is one with its secrets still encrypted.
type keptLogin struct {
	*apiv1.SnmpLogin
	sealed []byte
}

// listLogins returns one login, or all of them by name if id is empty.
func listLogins(ctx context.Context, q db.Querier, orgID, id string, devices []loginDevice) ([]keptLogin, error) {
	rows, _ := q.Query(ctx, `
		SELECT login_id, name, credentials, version, username, auth_protocol, priv_protocol, created_at, entered_at, revision FROM snmp_logins
		WHERE org_id = $1 AND ($2 = '' OR login_id = $2) ORDER BY lower(name), login_id`, orgID, id)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (keptLogin, error) {
		l := keptLogin{SnmpLogin: &apiv1.SnmpLogin{Access: &apiv1.InfrastructureDevice_Access{}}}
		var created, entered time.Time
		var rev int
		a := l.GetAccess()
		err := row.Scan(&l.LoginId, &l.Name, &l.sealed, &a.Version, &a.Username, &a.AuthProtocol, &a.PrivProtocol, &created, &entered, &rev)
		l.CreatedAt, l.EnteredAt = timestamp(&created), timestamp(&entered)
		l.Revision = revisionOf(l.GetName(), a, rev)
		l.Warnings = warnings(a.GetVersion(), a.GetAuthProtocol(), a.GetPrivProtocol())
		for _, d := range devices {
			if d.login == l.GetLoginId() {
				l.Devices = append(l.Devices, d.SnmpLogin_Device)
			}
		}
		return l, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing logins: %w", err)
	}
	return list, nil
}

func (s infrastructureService) getLogin(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.SnmpLogin, error) {
	devices, err := s.waitingDevices(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	l, err := only(id, errNoSuchLogin, func() ([]keptLogin, error) { return listLogins(ctx, q, orgID, id, devices) })
	return l.SnmpLogin, err
}

// spelled is something that's the same for the same credentials. It has the secrets in it, so it stays in here.
func spelled(c *enrollv1.SnmpCredentials) (string, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return "", errors.New("the credentials can't be compared") // and nothing about them
	}
	return string(raw), nil
}

// sameCredentials finds the devices that are read with the same credentials without sharing them. What can't be opened
// isn't compared.
func (s infrastructureService) sameCredentials(orgID string, logins []keptLogin, devices []loginDevice) []*apiv1.ListSnmpLoginsResponse_Same {
	groups := map[string]*apiv1.ListSnmpLoginsResponse_Same{}
	var all []*apiv1.ListSnmpLoginsResponse_Same
	group := func(c *enrollv1.SnmpCredentials, err error, access *apiv1.InfrastructureDevice_Access) *apiv1.ListSnmpLoginsResponse_Same {
		if err != nil {
			return nil
		}
		key, err := spelled(c)
		if err != nil {
			return nil
		}
		g := groups[key]
		if g == nil {
			g = &apiv1.ListSnmpLoginsResponse_Same{Access: access}
			groups[key], all = g, append(all, g)
		}
		return g
	}
	for _, l := range logins {
		c, err := s.access.OpenLogin(l.sealed, orgID, l.GetLoginId())
		if g := group(c, err, l.GetAccess()); g != nil && g.GetLogin() == nil {
			g.Login = &apiv1.Named{Id: l.GetLoginId(), Name: l.GetName()}
		}
	}
	for _, d := range devices {
		// Nobody reads a new one before somebody chooses an eye. With such, whoever has a session could try out one login
		// after the other, and see here which one is in use.
		if d.login != "" || d.GetPoller() == nil {
			continue
		}
		c, err := s.access.OpenCredentials(d.sealed, orgID, d.GetInfrastructureDeviceId())
		if g := group(c, err, d.access); g != nil {
			g.Devices = append(g.Devices, d.SnmpLogin_Device)
		}
	}
	all = slices.DeleteFunc(all, func(g *apiv1.ListSnmpLoginsResponse_Same) bool {
		return len(g.GetDevices()) == 0 || len(g.GetDevices()) == 1 && g.GetLogin() == nil
	})
	slices.SortStableFunc(all, func(a, b *apiv1.ListSnmpLoginsResponse_Same) int {
		return cmp.Compare(len(b.GetDevices()), len(a.GetDevices()))
	})
	return all
}

// ListSnmpLogins implements the service.
func (s infrastructureService) ListSnmpLogins(ctx context.Context, _ *connect.Request[apiv1.ListSnmpLoginsRequest]) (*connect.Response[apiv1.ListSnmpLoginsResponse], error) {
	who, resp := caller(ctx), &apiv1.ListSnmpLoginsResponse{}
	orgID := who.orgID
	// One moment for all of it, or a device that's being changed could be in both or in neither.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		devices, err := s.waitingDevices(ctx, tx, orgID)
		if err != nil {
			return err
		}
		logins, err := listLogins(ctx, tx, orgID, "", devices)
		if err != nil {
			return err
		}
		for _, l := range logins {
			resp.Logins = append(resp.Logins, l.SnmpLogin)
		}
		if who.confirmed(s.now()) {
			resp.Same = s.sameCredentials(orgID, logins, devices)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func loginFacts(l *apiv1.SnmpLogin) facts {
	var devices listOf
	for _, d := range l.GetDevices() {
		devices = append(devices, d.GetInfrastructureDeviceId())
	}
	return facts{"name": l.GetName(), "snmp": l.GetAccess().GetVersion(), "switches": devices}
}

// CreateSnmpLogin implements the service.
func (s infrastructureService) CreateSnmpLogin(ctx context.Context, req *connect.Request[apiv1.CreateSnmpLoginRequest]) (*connect.Response[apiv1.CreateSnmpLoginResponse], error) {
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
	id, resp := db.NewID(), &apiv1.CreateSnmpLoginResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		if _, err := s.saveLogin(ctx, tx, who.orgID, id, name, a); err != nil {
			return err
		}
		if resp.Login, err = s.getLogin(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"snmp_login.created", id, name, compare(nil, loginFacts(resp.GetLogin()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added an SNMP login", "login", id, "version", a.version, "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateSnmpLogin implements the service.
func (s infrastructureService) UpdateSnmpLogin(ctx context.Context, req *connect.Request[apiv1.UpdateSnmpLoginRequest]) (*connect.Response[apiv1.UpdateSnmpLoginResponse], error) {
	who, id := caller(ctx), req.Msg.GetLoginId()
	name, err := checkSettingName(req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	a, err := checkLogin(req.Msg.GetAccess())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateSnmpLoginResponse{}
	entered := a
	// It writes about every switch that has the login, as ingest does.
	err = s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		a = entered // it can be the second try
		old, err := s.getLogin(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		// Also if they're the ones that it has. Or somebody could find out which those are, by whether they're asked.
		if err := s.asksIf(ctx, a != nil, changingLogin); err != nil {
			return err
		}
		if a != nil {
			was := &access{login: id}
			// If it can't be opened any more, what's entered now is something else in any case.
			if err := s.useLogin(ctx, tx, who.orgID, was); err == nil && proto.Equal(was.credentials, a.credentials) {
				a = nil
			}
		}
		if a != nil && canBeGuessed(a.credentials) && !req.Msg.GetShortPassphrasesAccepted() {
			// Or the tick at the press could be walked around by changing the login afterwards.
			var goesOn bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM management_network_logins l JOIN management_networks m USING (org_id, management_network_id) WHERE l.org_id = $1 AND l.login_id = $2 AND (m.reads_since IS NOT NULL OR m.goes_on))`, who.orgID, id).Scan(&goesOn); err != nil {
				return fmt.Errorf("looking whether a login goes to new gear by itself: %w", err)
			}
			if goesOn {
				return errGuessed(name)
			}
		}
		eyes, err := s.saveLogin(ctx, tx, who.orgID, id, name, a)
		if err != nil {
			return err
		}
		if a != nil {
			if err := forgetOldLogins(ctx, tx, who.orgID, id); err != nil {
				return err
			}
			// The one that a backup had is gone, so new gear can have it again.
			if _, err := tx.Exec(ctx, `UPDATE management_networks SET outdated_logins = array_remove(outdated_logins, $2) WHERE org_id = $1 AND $2 = ANY (outdated_logins)`, who.orgID, id); err != nil {
				return fmt.Errorf("having networks go on with a login: %w", err)
			}
		}
		// Before anybody looks how far each device is, or an eye would be taken for one that has this config and says nothing.
		if err := s.tellPollers(ctx, tx, who.orgID, eyes...); err != nil {
			return err
		}
		if resp.Login, err = s.getLogin(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		before, after := loginFacts(old), loginFacts(resp.GetLogin())
		before["credentials"], after["credentials"] = long("as they were"), long("as they were")
		if a != nil {
			after["credentials"] = long("entered again")
		}
		return s.recordChange(ctx, tx, "snmp_login.changed", id, old.GetName(), before, after)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed an SNMP login", "login", id, "credentials_changed", a != nil, "devices", len(resp.GetLogin().GetDevices()), "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteSnmpLogin implements the service.
func (s infrastructureService) DeleteSnmpLogin(ctx context.Context, req *connect.Request[apiv1.DeleteSnmpLoginRequest]) (*connect.Response[apiv1.DeleteSnmpLoginResponse], error) {
	who, id := caller(ctx), req.Msg.GetLoginId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getLogin(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if n := len(old.GetDevices()); n > 0 {
			var names []string
			for _, d := range old.GetDevices()[:min(n, 3)] {
				names = append(names, d.GetName())
			}
			if n > len(names) {
				names = append(names, "others")
			}
			return refuse(connect.CodeFailedPrecondition, "%s can't be deleted while it's used, by %s; choose another login for them first", old.GetName(), strings.Join(names, ", "))
		}
		var network *netip.Prefix
		if err := tx.QueryRow(ctx, `SELECT min(m.cidr::text)::cidr FROM
            (SELECT * FROM management_network_logins UNION ALL SELECT * FROM paused_network_logins) l JOIN management_networks m USING (org_id, management_network_id) WHERE l.org_id = $1 AND l.login_id = $2`, who.orgID, id).Scan(&network); err != nil {
			return fmt.Errorf("looking for networks that take a login: %w", err)
		}
		if network != nil {
			return refuse(connect.CodeFailedPrecondition, "%s can't be deleted while the network %s takes it; choose another login there first", old.GetName(), network)
		}
		// A device that has got its own since, from a version that didn't know about logins, still points here.
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET login_id = NULL, login_copy = NULL, login_change_id = NULL, login_changed_at = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL, next_withheld = NULL WHERE org_id = $1 AND login_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting a login: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM snmp_logins WHERE org_id = $1 AND login_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting a login: %w", err)
		}
		return s.record(ctx, tx, logged{"snmp_login.deleted", id, old.GetName(), compare(loginFacts(old), nil)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted an SNMP login", "login", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteSnmpLoginResponse{}), nil
}

// PutSnmpLoginsTogether implements the service.
func (s infrastructureService) PutSnmpLoginsTogether(ctx context.Context, req *connect.Request[apiv1.PutSnmpLoginsTogetherRequest]) (*connect.Response[apiv1.PutSnmpLoginsTogetherResponse], error) {
	who, id, known := caller(ctx), req.Msg.GetLoginId(), req.Msg.GetLoginId()
	ids := slices.Compact(slices.Sorted(slices.Values(req.Msg.GetInfrastructureDeviceIds())))
	if len(ids) == 0 {
		return nil, refuse(connect.CodeInvalidArgument, "choose the devices that are to share a login")
	}
	var name string
	if id == "" {
		var err error
		if name, err = checkSettingName(req.Msg.GetName()); err != nil {
			return nil, err
		}
	}
	resp := &apiv1.PutSnmpLoginsTogetherResponse{}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		id = known // one that was made for a try that failed is gone with it
		devices, err := loginDevices(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		var shared *access
		if id != "" {
			shared = &access{login: id}
			if err := s.useLogin(ctx, tx, who.orgID, shared); err != nil {
				return err
			}
		}
		for _, one := range ids {
			i := slices.IndexFunc(devices, func(d loginDevice) bool { return d.GetInfrastructureDeviceId() == one })
			if i < 0 {
				return errNoDeviceThere
			}
			d := devices[i]
			if d.login != "" {
				return refuse(connect.CodeFailedPrecondition, "%s takes a login already", d.GetName())
			}
			c, err := s.access.OpenCredentials(d.sealed, who.orgID, one)
			switch {
			case err != nil:
				return s.lost(err)
			case shared == nil:
				shared = &access{credentials: c, version: d.access.GetVersion(), username: d.access.GetUsername(), auth: d.access.GetAuthProtocol(), priv: d.access.GetPrivProtocol()}
			case !proto.Equal(shared.credentials, c):
				return refuse(connect.CodeFailedPrecondition, "%s has another login than the rest; nothing has been changed", d.GetName())
			}
		}
		if id == "" {
			id = db.NewID()
			if _, err := s.saveLogin(ctx, tx, who.orgID, id, name, shared); err != nil {
				return err
			}
		}
		if err := lockSwitches(ctx, tx, who.orgID); err != nil {
			return err
		}
		// What each device has stays as it is, and so does the config of every eye.
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET login_id = $3, login_copy = credentials WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, who.orgID, ids, id); err != nil {
			return fmt.Errorf("sharing a login: %w", err)
		}
		if resp.Login, err = s.getLogin(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"snmp_login.put_together", id, resp.GetLogin().GetName(), compare(nil, facts{"switches": listOf(ids)})})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "had devices share an SNMP login", "login", id, "devices", len(ids), "by", who.id)
	return connect.NewResponse(resp), nil
}
