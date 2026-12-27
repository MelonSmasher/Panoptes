package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	snmpPort = 161
	maxVRFs  = 200
	// maxPortsSet is far more than the exceptions on one device should be.
	maxPortsSet, maxPortName = 1000, 255
	// The limits of SNMPv3 itself (RFC 3414 and RFC 3411), and one that's only sensible.
	minPassphrase, maxUsername, maxPassphrase = 8, 32, 255

	// deviceTestWait is how long an eye has to test a device. It takes up to 25 seconds itself.
	deviceTestWait = 28 * time.Second
)

// What the settings of a device can be, by their names here and in the database.
var (
	snmpProfiles = map[string]enrollv1.SnmpProfile{
		"auto": enrollv1.SnmpProfile_SNMP_PROFILE_AUTO, "standard": enrollv1.SnmpProfile_SNMP_PROFILE_STANDARD,
		"cisco-ios": enrollv1.SnmpProfile_SNMP_PROFILE_CISCO_IOS, "extreme-exos": enrollv1.SnmpProfile_SNMP_PROFILE_EXTREME_EXOS,
	}
	authProtocols = map[string]enrollv1.SnmpAuthProtocol{
		"md5": enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_MD5, "sha1": enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA1,
		"sha224": enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA224, "sha256": enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256,
		"sha384": enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA384, "sha512": enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA512,
	}
	privProtocols = map[string]enrollv1.SnmpPrivProtocol{
		"none": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_NONE, "des": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_DES,
		"aes128": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, "aes192": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES192,
		"aes256": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES256, "aes192-cisco": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES192_CISCO,
		"aes256-cisco": enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES256_CISCO,
	}
)

// uniqueLocal is IPv6's private address space (RFC 4193).
var uniqueLocal = netip.MustParsePrefix("fc00::/7")

// carefulAnyway is for neighbors that are asked for even where that can harm the device. See internal/snmp/careful.go.
const (
	carefulAnyway = "anyway"
	askingAnyway  = "asking a switch for something that can restart it"
)

type infrastructureService struct{ *Server }

// infrastructure is a switch or router as the database has it, without its credentials.
type infrastructure struct {
	id, name, site, space, eye, profile string
	careful                             string // "", anyway or never
	nameByHand                          bool
	address                             netip.Addr
	port                                int
	vrfs                                []*apiv1.InfrastructureSettings_Vrf
	ports                               []*apiv1.InfrastructureSettings_Port
	topology, fdb, neighbors            time.Duration // 0: the eye decides
}

// checkInfrastructure checks what can be told from a device's settings alone.
func checkInfrastructure(s *apiv1.InfrastructureSettings) (d infrastructure, err error) {
	bad := func(format string, args ...any) (infrastructure, error) {
		return d, refuse(connect.CodeInvalidArgument, format, args...)
	}
	if d.name, err = checkSettingName(s.GetName()); err != nil {
		return d, err
	}
	if d.address, err = netip.ParseAddr(strings.TrimSpace(s.GetAddress())); err != nil || d.address.Zone() != "" {
		return bad("%q isn't an IP address, such as 192.0.2.1", s.GetAddress())
	}
	d.address = d.address.Unmap()
	if special := neverSwept(netip.PrefixFrom(d.address, d.address.BitLen())); special != "" {
		return bad("%s is a %s address, so no device can be read there", d.address, special)
	}
	if s.GetPort() > 65535 {
		return bad("%d isn't a port", s.GetPort())
	}
	if d.port = int(s.GetPort()); d.port == 0 {
		d.port = snmpPort
	}
	d.site, d.space, d.eye, d.profile = s.GetSiteId(), s.GetAddressSpaceId(), s.GetPollerEyeId(), or(s.GetProfile(), "auto")
	if snmpProfiles[d.profile] == 0 {
		return bad("there's no profile %q, only %s", d.profile, names(snmpProfiles))
	}
	if d.careful = s.GetCarefulNeighbors(); d.careful != "" && d.careful != carefulAnyway && d.careful != "never" {
		return bad("neighbors that it can be risky to ask for are asked for %s, never, or if it's empty, where that's safe", carefulAnyway)
	}
	if len(s.GetVrfs()) > maxVRFs {
		return bad("a router can have up to %d VRFs here", maxVRFs)
	}
	for _, v := range s.GetVrfs() {
		name, snmpContext := strings.TrimSpace(v.GetName()), strings.TrimSpace(v.GetContext())
		switch {
		case !printable(name, maxSettingName):
			return bad("a VRF needs its name on the router, of up to %d characters", maxSettingName)
		case snmpContext != "" && !printable(snmpContext, maxSettingName):
			return bad("the SNMP context of the VRF %s is too long, or has characters that can't be printed", name)
		case slices.ContainsFunc(d.vrfs, func(o *apiv1.InfrastructureSettings_Vrf) bool { return o.GetName() == name }):
			return bad("the VRF %s is there twice", name)
		case v.GetAddressSpaceId() == "":
			return bad("the VRF %s needs an address space", name)
		}
		d.vrfs = append(d.vrfs, &apiv1.InfrastructureSettings_Vrf{Name: name, AddressSpaceId: v.GetAddressSpaceId(), Context: snmpContext})
	}
	if len(s.GetPorts()) > maxPortsSet {
		return bad("up to %d ports of a device can be set", maxPortsSet)
	}
	for _, p := range s.GetPorts() {
		name := strings.TrimSpace(p.GetName())
		switch {
		case !printable(name, maxPortName):
			return bad("a port needs its name on the device, of up to %d characters", maxPortName)
		case p.GetTreatAs() != "edge" && p.GetTreatAs() != "uplink":
			return bad("the port %s is treated as edge or as uplink", name)
		case slices.ContainsFunc(d.ports, func(o *apiv1.InfrastructureSettings_Port) bool { return o.GetName() == name }):
			return bad("the port %s is there twice", name)
		}
		d.ports = append(d.ports, &apiv1.InfrastructureSettings_Port{Name: name, TreatAs: p.GetTreatAs()})
	}
	for _, i := range []struct {
		minutes uint32
		to      *time.Duration
	}{{s.GetTopologyMinutes(), &d.topology}, {s.GetFdbMinutes(), &d.fdb}, {s.GetNeighborsMinutes(), &d.neighbors}} {
		if i.minutes > maxMinutes {
			return bad("the longest interval is %d days", maxMinutes/60/24)
		}
		*i.to = time.Duration(i.minutes) * time.Minute
	}
	return d, nil
}

func names[V any](m map[string]V) string { return strings.Join(slices.Sorted(maps.Keys(m)), ", ") }

// access is what it takes to read a device, once it's been checked. It's never logged, and
// neither is anything of it in an error.
type access struct {
	credentials *enrollv1.SnmpCredentials
	communities map[string]string // by VRF
	// login is the one that a device takes, or "" for credentials of its own. Until useLogin has been called,
	// that's all there is.
	login string
	// What may be shown.
	version, username, auth, priv string
}

// checkAccess checks what somebody has entered. It returns nil for nil.
func checkAccess(a *apiv1.SnmpAccess, d *infrastructure) (*access, error) {
	bad := func(format string, args ...any) (*access, error) {
		return nil, refuse(connect.CodeInvalidArgument, format, args...)
	}
	secret := func(s string, least int) bool {
		return len(s) >= least && len(s) <= maxPassphrase && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
	}
	if a == nil {
		return nil, nil //nolint:nilnil // see above
	}
	switch kind := a.GetKind().(type) {
	case *apiv1.SnmpAccess_User_:
		u := kind.User
		out := &access{version: "v3", username: u.GetName(), auth: or(u.GetAuthProtocol(), "sha256"), priv: or(u.GetPrivProtocol(), "aes128")}
		user := &enrollv1.SnmpUser{Name: u.GetName(), AuthProtocol: authProtocols[out.auth], PrivProtocol: privProtocols[out.priv], AuthPassphrase: u.GetAuthPassphrase()}
		switch {
		case !printable(u.GetName(), maxUsername) || len(u.GetName()) > maxUsername:
			return bad("SNMPv3 needs a user name, of up to %d characters", maxUsername)
		case user.GetAuthProtocol() == 0:
			return bad("the authentication protocol is one of %s", names(authProtocols))
		case user.GetPrivProtocol() == 0:
			return bad("the encryption is one of %s", names(privProtocols))
		case !secret(u.GetAuthPassphrase(), minPassphrase):
			return bad("the passphrase for authentication has %d to %d characters", minPassphrase, maxPassphrase)
		}
		if out.priv != "none" {
			if !secret(u.GetPrivPassphrase(), minPassphrase) {
				return bad("the passphrase for encryption has %d to %d characters", minPassphrase, maxPassphrase)
			}
			user.PrivPassphrase = u.GetPrivPassphrase()
		}
		out.credentials = &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: user}}
		return out, nil
	case *apiv1.SnmpAccess_Community_:
		c := kind.Community
		if !secret(c.GetCommunity(), 1) {
			return bad("SNMPv2c needs a community string, of up to %d characters", maxPassphrase)
		}
		out := &access{version: "v2c", communities: map[string]string{}}
		for vrf, community := range c.GetByVrf() {
			vrf = strings.TrimSpace(vrf)
			switch {
			case !slices.ContainsFunc(d.vrfs, func(v *apiv1.InfrastructureSettings_Vrf) bool { return v.GetName() == vrf }):
				return bad("there's a community string for the VRF %q, which isn't in the settings", vrf)
			case !secret(community, 1):
				return bad("the community string for the VRF %s has up to %d characters, and isn't empty", vrf, maxPassphrase)
			}
			out.communities[vrf] = community
		}
		out.credentials = &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: c.GetCommunity()}}}
		return out, nil
	case *apiv1.SnmpAccess_LoginId:
		if kind.LoginId != "" {
			return &access{login: kind.LoginId}, nil
		}
	}
	return bad("choose SNMPv3 with a user, or SNMPv2c with a community string")
}

// warnings are what somebody who uses these credentials should know.
func warnings(version, auth, priv string) []string {
	var out []string
	if version == "v2c" {
		return []string{"SNMPv2c isn't encrypted, so anybody who can listen in gets the community string."}
	}
	if priv == "none" {
		out = append(out, "Nothing that's read from this device is encrypted. Choose an encryption if the device has one.")
	}
	if auth == "md5" || priv == "des" {
		out = append(out, "MD5 and DES can be broken. Use SHA and AES if the device can.")
	}
	return out
}

// place checks a device against everything else, and fills in what was left out.
func (d *infrastructure) place(ctx context.Context, tx pgx.Tx, orgID string) error {
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return err
	}
	return d.placeIn(ctx, tx, orgID, p)
}

// placeIn is place for when the plan is there already.
func (d *infrastructure) placeIn(ctx context.Context, tx pgx.Tx, orgID string, p *plan) error {
	_, ok := p.eyes[d.eye]
	switch {
	case d.eye != "" && !ok:
		return errNoSuchEye
	case d.site == "" && !ok:
		return refuse(connect.CodeInvalidArgument, "it needs a site, or an eye that polls it")
	case d.site == "":
		if err := tx.QueryRow(ctx, `SELECT site_id FROM eyes WHERE org_id = $1 AND eye_id = $2`, orgID, d.eye).Scan(&d.site); err != nil {
			return fmt.Errorf("looking up an eye's site: %w", err)
		}
	}
	site, err := getSite(ctx, tx, orgID, d.site)
	if err != nil {
		return err
	}
	d.space = or(d.space, site.GetAddressSpace().GetId())
	space, err := getSpace(ctx, tx, orgID, d.space)
	if err != nil {
		return err
	}
	for _, v := range d.vrfs {
		if _, err := getSpace(ctx, tx, orgID, v.GetAddressSpaceId()); err != nil {
			return err
		}
	}

	if why := p.unreadable(d.eye, d.address, d.space, space.GetName()); why != "" {
		return refuse(connect.CodeInvalidArgument, "%s", why)
	}
	var excluded bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM exclusions WHERE org_id = $1 AND (address_space_id IS NULL OR address_space_id = $2) AND cidr >>= $3::inet)`,
		orgID, d.space, d.address).Scan(&excluded); err != nil {
		return fmt.Errorf("looking for exclusions: %w", err)
	}
	if excluded {
		return refuse(connect.CodeInvalidArgument, "%s is excluded, so it can't be read", d.address)
	}
	// Mutual exclusion with single-device SNMP approvals under LockSettings: reject if the address,
	// any open binding at the address (including aliases), or the linked infrastructure device (and
	// its addresses/aliases) has an active single_approvals row.
	var singleConflict bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM single_approvals sa
			WHERE sa.org_id = $1 AND (
				(sa.address_space_id = $2 AND sa.ip = $3::inet)
				OR sa.device_id IN (
					SELECT b.device_id FROM bindings b
					WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3::inet AND b.closed_at IS NULL AND b.device_id IS NOT NULL
					UNION SELECT a.new_device_id FROM bindings b
						JOIN device_aliases a ON a.org_id = b.org_id AND a.old_device_id = b.device_id
						WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3::inet AND b.closed_at IS NULL
					UNION SELECT a.old_device_id FROM bindings b
						JOIN device_aliases a ON a.org_id = b.org_id AND a.new_device_id = b.device_id
						WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3::inet AND b.closed_at IS NULL
				)
				OR ($4 <> '' AND (
					sa.device_id IN (
						SELECT i.device_id FROM infrastructure_devices i
						WHERE i.org_id = $1 AND i.infrastructure_device_id = $4 AND i.device_id IS NOT NULL
						UNION SELECT a.new_device_id FROM infrastructure_devices i
							JOIN device_aliases a ON a.org_id = i.org_id AND a.old_device_id = i.device_id
							WHERE i.org_id = $1 AND i.infrastructure_device_id = $4
						UNION SELECT a.old_device_id FROM infrastructure_devices i
							JOIN device_aliases a ON a.org_id = i.org_id AND a.new_device_id = i.device_id
							WHERE i.org_id = $1 AND i.infrastructure_device_id = $4
					)
					OR EXISTS (
						SELECT 1 FROM infrastructure_addresses ia
						WHERE ia.org_id = $1 AND ia.infrastructure_device_id = $4
							AND ia.address_space_id = sa.address_space_id AND ia.ip = sa.ip
					)
				))
			)
		)`, orgID, d.space, d.address, d.id).Scan(&singleConflict); err != nil {
		return fmt.Errorf("checking single-device SNMP approvals: %w", err)
	}
	if singleConflict {
		return refuse(connect.CodeFailedPrecondition, "%s is already read as an individual device over SNMP; stop reading it there first", d.address)
	}
	return nil
}

// unreadable says why an eye mustn't read a device at an address, or "" if it may. The credentials
// go to whoever is there, so it has to be the organization's, and in the address space that's
// meant. Without an eye, it's about any of them.
func (p *plan) unreadable(eyeID string, address netip.Addr, space, spaceName string) string {
	attached := slices.ContainsFunc(p.ranges, func(r planRange) bool {
		return r.attached && r.space == space && (eyeID == "" || r.eye == eyeID) && r.cidr.Contains(address)
	})
	allowed := append(append([]netip.Prefix{uniqueLocal}, notInternet...), p.owned...)
	eye, ok := p.eyes[eyeID]
	// Its host sends there directly, whichever address space is meant.
	elsewhere := slices.IndexFunc(p.ranges, func(r planRange) bool {
		return r.attached && r.space != space && r.eye == eyeID && r.cidr.Contains(address)
	})
	switch {
	case elsewhere >= 0 && attached:
		return fmt.Sprintf("the host of %s is attached to %s in another address space as well, so nobody can tell which of the two it would send the login for %s to", eye.Name, p.ranges[elsewhere].cidr, address)
	case elsewhere >= 0:
		return fmt.Sprintf("the host of %s is attached to %s in another address space, so it can't reach %s in %s", eye.Name, p.ranges[elsewhere].cidr, address, spaceName)
	case attached:
	case !within(netip.PrefixFrom(address, address.BitLen()), allowed):
		return fmt.Sprintf("%s is on the internet; if it belongs to you, add its network to the owned networks first", address)
	case ok && space != eye.Routed:
		return fmt.Sprintf("%s can't reach %s in %s; it only gets there through its routes, which are in another address space", eye.Name, address, spaceName)
	}
	return ""
}

// unreadableSingle is unreadable for an explicitly approved single device: in addition to the
// general address-space and ownership rules, single-device approval requires a configured range on
// the eye covering the address in that address space.
func (p *plan) unreadableSingle(eyeID string, address netip.Addr, space, spaceName string) string {
	if why := p.unreadable(eyeID, address, space, spaceName); why != "" {
		return why
	}
	covered := slices.ContainsFunc(p.ranges, func(r planRange) bool {
		return r.eye == eyeID && r.space == space && r.cidr.Contains(address)
	})
	if !covered {
		return fmt.Sprintf("%s has no range covering %s in %s", p.eyes[eyeID].Name, address, spaceName)
	}
	return ""
}

// unreadableIn is unreadable for every address of a network. An eye that's attached to a part of it in another address
// space would send to other hosts there than the ones that are meant, and their exclusions aren't those of this network.
func (p *plan) unreadableIn(eyeID string, n netip.Prefix, space, spaceName string) string {
	eye := p.eyes[eyeID]
	whole := false
	for _, r := range p.ranges {
		if !r.attached || r.eye != eyeID || !r.cidr.Overlaps(n) {
			continue
		}
		if r.space != space {
			return fmt.Sprintf("the host of %s is attached to %s in another address space, so in %s it would reach other hosts than those in %s", eye.Name, r.cidr, n, spaceName)
		}
		whole = whole || r.cidr.Bits() <= n.Bits()
	}
	switch {
	case whole:
	case !within(n, append(append([]netip.Prefix{uniqueLocal}, notInternet...), p.owned...)):
		return fmt.Sprintf("%s is on the internet, or a part of it is; if all of it belongs to you, add it to the owned networks first", n)
	case space != eye.Routed:
		return fmt.Sprintf("%s can't reach all of %s in %s; it only gets there through its routes, which are in another address space", eye.Name, n, spaceName)
	}
	return ""
}

// stillRead refuses a change after which an eye would read a device that it mustn't, or a management network would mean
// other hosts. Call it in the transaction of the change, once that's made.
func stillRead(ctx context.Context, tx pgx.Tx, orgID string) error {
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `
		SELECT d.name, d.address, d.address_space_id, a.name, d.poller_eye_id FROM infrastructure_devices d JOIN address_spaces a USING (org_id, address_space_id)
		WHERE org_id = $1 AND d.poller_eye_id IS NOT NULL ORDER BY lower(d.name)`, orgID)
	if err != nil {
		return fmt.Errorf("reading which devices are polled: %w", err)
	}
	var name, space, spaceName, eye string
	var address netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&name, &address, &space, &spaceName, &eye}, func() error {
		if why := p.unreadable(eye, address.Unmap(), space, spaceName); why != "" {
			return refuse(connect.CodeFailedPrecondition, "%s reads %s over SNMP, and couldn't after this: %s. Choose another eye for %s first, or none", p.eyes[eye].Name, name, why, name)
		}
		return nil
	}); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `
		SELECT sa.device_id, sa.ip, sa.address_space_id, a.name, sa.eye_id
		FROM single_approvals sa JOIN address_spaces a USING (org_id, address_space_id)
		WHERE sa.org_id = $1 ORDER BY sa.device_id COLLATE "C"`, orgID)
	if err != nil {
		return fmt.Errorf("reading which single devices are polled: %w", err)
	}
	if _, err := pgx.ForEachRow(rows, []any{&name, &address, &space, &spaceName, &eye}, func() error {
		if why := p.unreadableSingle(eye, address.Unmap(), space, spaceName); why != "" {
			return refuse(connect.CodeFailedPrecondition, "%s reads a device at %s over SNMP, and couldn't after this: %s. Stop reading it over SNMP first", p.eyes[eye].Name, address.Unmap(), why)
		}
		return nil
	}); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `
		SELECT m.cidr, m.address_space_id, a.name, e.eye_id FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id) JOIN address_spaces a USING (org_id, address_space_id)
		WHERE org_id = $1 ORDER BY m.cidr, e.eye_id COLLATE "C"`, orgID)
	if err != nil {
		return fmt.Errorf("reading where gear is managed: %w", err)
	}
	var network netip.Prefix
	_, err = pgx.ForEachRow(rows, []any{&network, &space, &spaceName, &eye}, func() error {
		if why := p.unreadableIn(eye, network, space, spaceName); why != "" {
			return refuse(connect.CodeFailedPrecondition, "gear is managed in %s, and %s couldn't read it after this: %s. Choose another eye for that network first, or delete it from the network gear", network, p.eyes[eye].Name, why)
		}
		return nil
	})
	return err
}

// taken says what's wrong if a device can't be saved: another has its name or its address.
func (d *infrastructure) taken(err error) error {
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && pe.ConstraintName == "infrastructure_devices_one_per_name":
		return nameTaken("a device", d.name)
	case errors.As(err, &pe) && pe.ConstraintName == "infrastructure_devices_one_per_address":
		return refuse(connect.CodeAlreadyExists, "there's already a device at %s in this address space", d.address)
	case err != nil:
		return fmt.Errorf("saving a device: %w", err)
	}
	return nil
}

// save writes everything about a device. Without access, what's there of that stays.
func (s infrastructureService) save(ctx context.Context, tx pgx.Tx, orgID string, d *infrastructure, a *access) error {
	// Whether it has been read at this address before. One whose interfaces can't be read answers without having a device.
	var knownThere bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices d LEFT JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND d.address_space_id = $3 AND d.address = $4 AND (d.device_id IS NOT NULL OR t.answered_at IS NOT NULL))`,
		orgID, d.id, d.space, d.address.Unmap()).Scan(&knownThere); err != nil {
		return fmt.Errorf("looking whether a device was read at this address before: %w", err)
	}
	var eye *string
	if d.eye != "" {
		eye = &d.eye
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, name_by_hand)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET name = EXCLUDED.name, address = EXCLUDED.address,
			site_id = EXCLUDED.site_id, address_space_id = EXCLUDED.address_space_id, poller_eye_id = EXCLUDED.poller_eye_id,
			name_by_hand = infrastructure_devices.name_by_hand OR EXCLUDED.name_by_hand`,
		orgID, d.id, d.name, d.address, d.site, d.space, eye, d.nameByHand)
	if err := d.taken(err); err != nil {
		return err
	}

	if a == nil {
		_, err = tx.Exec(ctx, `
			UPDATE infrastructure_snmp SET port = $3, profile = $4, topology_every = $5, fdb_every = $6, neighbors_every = $7, careful_neighbors = $8
			WHERE org_id = $1 AND infrastructure_device_id = $2`,
			orgID, d.id, d.port, d.profile, orNull(d.topology), orNull(d.fdb), orNull(d.neighbors), d.careful)
	} else {
		var sealed, copied []byte
		if sealed, err = s.access.SealCredentials(a.credentials, orgID, d.id); err != nil {
			return s.noKey(err)
		}
		if a.login != "" {
			copied = sealed
		}
		var approved []net.HardwareAddr
		if a.version == "v2c" && (a.login == "" || d.eye != "") {
			forInfra := ""
			if knownThere {
				forInfra = d.id
			}
			if approved, err = autoApproveMAC(ctx, tx, orgID, d.space, d.address, forInfra); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, profile, topology_every, fdb_every, neighbors_every,
				credentials, version, username, auth_protocol, priv_protocol, login_id, login_copy, approved_macs, careful_neighbors, login_since)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, nullif($13, ''), $14, coalesce($15::macaddr[], '{}'::macaddr[]), $16, $17)
			ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET port = EXCLUDED.port, profile = EXCLUDED.profile,
				topology_every = EXCLUDED.topology_every, fdb_every = EXCLUDED.fdb_every, neighbors_every = EXCLUDED.neighbors_every,
				credentials = EXCLUDED.credentials, version = EXCLUDED.version, username = EXCLUDED.username,
				auth_protocol = EXCLUDED.auth_protocol, priv_protocol = EXCLUDED.priv_protocol, login_id = EXCLUDED.login_id, login_copy = EXCLUDED.login_copy, login_since = EXCLUDED.login_since,
				login_outdated = false,
				-- Somebody has chosen just this one for the device.
				login_change_id = NULL, login_changed_at = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL, next_withheld = NULL,
				-- Which MAC addresses are the device's doesn't go by its login. If it's read at another address, whoever calls this forgets them.
				approved_macs = CASE
					WHEN EXCLUDED.version = 'v2c' AND (`+mayuse.VersionInUse("infrastructure_snmp")+`) <> 'v2c' AND cardinality(infrastructure_snmp.approved_macs) = 0 THEN EXCLUDED.approved_macs
					ELSE infrastructure_snmp.approved_macs
				END,
				careful_neighbors = EXCLUDED.careful_neighbors`,
			orgID, d.id, d.port, d.profile, orNull(d.topology), orNull(d.fdb), orNull(d.neighbors), sealed, a.version, a.username, a.auth, a.priv, a.login, copied, approved, d.careful, s.now())
	}
	if err != nil {
		return fmt.Errorf("saving how to read a device: %w", err)
	}

	list := []string{}
	for _, v := range d.vrfs {
		list = append(list, v.GetName())
	}
	if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_vrfs WHERE org_id = $1 AND infrastructure_device_id = $2 AND vrf <> ALL ($3)`, orgID, d.id, list); err != nil {
		return fmt.Errorf("saving the VRFs of a device: %w", err)
	}
	for _, v := range d.vrfs {
		var sealed []byte
		if community := a.community(v.GetName()); community != "" {
			if sealed, err = s.access.SealCommunity(community, orgID, d.id, v.GetName()); err != nil {
				return s.noKey(err)
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO infrastructure_vrfs AS v (org_id, infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (org_id, infrastructure_device_id, vrf) DO UPDATE SET address_space_id = EXCLUDED.address_space_id, snmp_context = EXCLUDED.snmp_context,
				snmp_community = CASE WHEN $7 THEN v.snmp_community ELSE EXCLUDED.snmp_community END`,
			orgID, d.id, v.GetName(), v.GetAddressSpaceId(), v.GetContext(), sealed, a == nil || a.login != "" && a.version == "v2c"); err != nil {
			return fmt.Errorf("saving the VRFs of a device: %w", err)
		}
	}
	return d.savePorts(ctx, tx, orgID)
}

func (d *infrastructure) savePorts(ctx context.Context, tx pgx.Tx, orgID string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM port_overrides WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, d.id); err != nil {
		return fmt.Errorf("saving the ports of a device: %w", err)
	}
	names, treatAs := []string{}, []string{}
	for _, p := range d.ports {
		names, treatAs = append(names, p.GetName()), append(treatAs, p.GetTreatAs())
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as)
		SELECT $1, $2, p.* FROM unnest($3::text[], $4::text[]) p`, orgID, d.id, names, treatAs); err != nil {
		return fmt.Errorf("saving the ports of a device: %w", err)
	}
	return nil
}

// community is the community string for a VRF, or "" if it has none of its own.
func (a *access) community(vrf string) string {
	if a == nil {
		return ""
	}
	return a.communities[vrf]
}

// noKey says what to do if secrets can't be kept.
func (s infrastructureService) noKey(err error) error {
	if errors.Is(err, secrets.ErrNoKey) {
		return refuse(connect.CodeFailedPrecondition, "this server can't keep secrets: its setting PANOPTES_SECRETS_KEY is missing")
	}
	return fmt.Errorf("encrypting credentials: %w", err)
}

// ---------------------------------------------------------------- reading them

// listInfrastructure returns one device, or if id is empty, all that are in service, or all that are out of it.
func (s infrastructureService) listInfrastructure(ctx context.Context, q db.Querier, orgID, id string, out bool) ([]*apiv1.InfrastructureDevice, error) {
	minutes := func(column string) string { return `coalesce(extract(epoch FROM i.` + column + `) / 60, 0)::int` }
	rows, err := q.Query(ctx, `
		SELECT d.infrastructure_device_id, d.name, d.address, d.site_id, s.name, d.address_space_id, a.name, e.eye_id, e.name, coalesce(d.device_id, ''), d.created_at, d.out_of_service_at, coalesce(d.retired_after,0), d.retired_after IS NOT NULL AND `+mayuse.StrangerAt("d")+`,
			d.by_network AND NOT d.was_by_hand AND EXISTS (SELECT 1 FROM gear_daily g WHERE g.org_id=d.org_id AND g.infrastructure_device_id=d.infrastructure_device_id AND g.closed AND g.last_version IS NULL AND g.interfaces_at IS NOT NULL AND g.asked_at>d.out_of_service_at),
            coalesce((SELECT peer.name FROM infrastructure_devices peer WHERE peer.org_id=d.org_id AND peer.infrastructure_device_id=d.partner_id AND peer.partner_id=d.infrastructure_device_id),''), nx.infrastructure_device_id, nx.name, d.displaced_at,
			CASE WHEN NOT d.by_network AND d.displaced_at IS NULL AND d.out_of_service_at IS NULL THEN (SELECT CASE WHEN `+inventory.WaitsForHardware("h")+` THEN h.part_since END FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) END,
			d.by_network AND NOT d.was_by_hand, d.other_at IS NOT NULL, coalesce(i.withheld, ''),
			EXISTS (SELECT 1 FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id AND h.engine_id IS NOT NULL),
			coalesce(array(SELECT m::text FROM unnest(i.approved_macs) m), '{}'),
			coalesce((
				SELECT b.mac::text FROM bindings b WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address
					AND b.closed_at IS NULL AND NOT b.contested AND family(b.ip) = 4 AND b.mac IS NOT NULL
					AND NOT (jsonb_array_length(b.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))
					LIMIT 1
			), ''),
			(family(d.address) = 4 AND EXISTS (SELECT 1 FROM ranges r
				WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)),
			i.version, coalesce((`+mayuse.VersionInUse("i")+`) = 'v2c', false), coalesce(i.username, ''), coalesce(i.auth_protocol, ''), coalesce(i.priv_protocol, ''), l.login_id, l.name,
			CASE WHEN i.login_copy IS DISTINCT FROM i.credentials THEN i.credentials END,
			coalesce(i.port, $3), coalesce(i.profile, 'auto'), `+minutes(`topology_every`)+`, `+minutes(`fdb_every`)+`, `+minutes(`neighbors_every`)+`, coalesce(i.careful_neighbors, ''), coalesce(CASE WHEN d.retirement_waiting_since IS NULL THEN d.retirement_question END,'')
		FROM infrastructure_devices d
		JOIN sites s ON s.org_id = d.org_id AND s.site_id = d.site_id
		JOIN address_spaces a ON a.org_id = d.org_id AND a.address_space_id = d.address_space_id
		LEFT JOIN eyes e ON e.org_id = d.org_id AND e.eye_id = d.poller_eye_id
		LEFT JOIN infrastructure_snmp i ON i.org_id = d.org_id AND i.infrastructure_device_id = d.infrastructure_device_id
		LEFT JOIN snmp_logins l ON l.org_id = i.org_id AND l.login_id = i.login_id AND i.login_copy = i.credentials
		-- See succeed in gear_successors.go.
		LEFT JOIN infrastructure_devices nx ON `+inventory.GivenWay("d")+`
			AND nx.org_id = d.org_id AND nx.address_space_id = d.address_space_id AND nx.address = d.address AND `+inventory.InService("nx")+`
		WHERE d.org_id = $1 AND (d.infrastructure_device_id = $2 OR $2 = '' AND (d.out_of_service_at IS NOT NULL) = $4 AND d.same_as IS NULL)
		ORDER BY d.out_of_service_at DESC, lower(d.name), d.infrastructure_device_id`, orgID, id, snmpPort, out)
	if err != nil {
		return nil, fmt.Errorf("listing devices: %w", err)
	}
	byID, pollers := map[string]*apiv1.InfrastructureDevice{}, map[string]bool{}
	warningsByID := map[string]string{}
	strangers, unsure := map[string]bool{}, map[string]bool{} // what's retired, and has something else at its old address, surely or perhaps
	keptBack, others, overV2C := map[string]mayuse.Reason{}, map[string]bool{}, map[string]bool{}
	ownSealed, vrfSealed := map[string][]byte{}, map[string][][]byte{}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.InfrastructureDevice, error) {
		set := &apiv1.InfrastructureSettings{}
		d := &apiv1.InfrastructureDevice{Settings: set, Site: &apiv1.Named{}, AddressSpace: &apiv1.Named{}}
		var address netip.Addr
		var eyeID, eye, version, loginID, login *string
		var created time.Time
		var outAt, displacedAt, waitsSince *time.Time
		var other bool
		var withheld mayuse.Reason
		var attachedSpace, v2c bool // v2c is for the login that it's read with now
		var sealed []byte
		var question string
		a := &apiv1.InfrastructureDevice_Access{}
		var partner string
		var nextID, nextName *string
		var stranger, unlike bool
		if err := row.Scan(&d.InfrastructureDeviceId, &set.Name, &address, &d.Site.Id, &d.Site.Name, &d.AddressSpace.Id, &d.AddressSpace.Name, &eyeID, &eye, &d.DeviceId, &created, &outAt, &d.RetiredAfterDays, &stranger, &unlike, &partner, &nextID, &nextName, &displacedAt, &waitsSince, &d.Found, &other, &withheld, &d.AnsweredV3,
			&d.ApprovedMacs, &d.CurrentMac, &attachedSpace,
			&version, &v2c, &a.Username, &a.AuthProtocol, &a.PrivProtocol, &loginID, &login, &sealed, &set.Port, &set.Profile, &set.TopologyMinutes, &set.FdbMinutes, &set.NeighborsMinutes, &set.CarefulNeighbors, &question); err != nil {
			return nil, err
		}
		d.OutOfServiceAt = timestamp(outAt)
		if nextID != nil && nextName != nil {
			d.ReplacedBy = &apiv1.Named{Id: *nextID, Name: *nextName}
		}
		if waitsSince != nil {
			decides := waitsSince.Add(hardware.Wait)
			d.DecidesAt = timestamp(&decides)
		}
		if d.GetRetiredAfterDays() > 0 {
			strangers[d.GetInfrastructureDeviceId()], unsure[d.GetInfrastructureDeviceId()] = stranger, unlike
		}
		if partner != "" && outAt == nil {
			d.Warnings = append(d.Warnings, fmt.Sprintf("This device and %s take turns at this address.", partner))
		}
		if s.cfg.ReadsGear || eyeID != nil { // otherwise nobody looks for it, and somebody has to say who reads it
			d.DisplacedAt, others[d.InfrastructureDeviceId] = timestamp(displacedAt), other
		}
		d.CreatedAt, set.Address, set.SiteId, set.AddressSpaceId = timestamp(&created), address.Unmap().String(), d.GetSite().GetId(), d.GetAddressSpace().GetId()
		if eyeID != nil && eye != nil {
			d.Poller, set.PollerEyeId = &apiv1.Named{Id: *eyeID, Name: *eye}, *eyeID
			pollers[*eyeID] = true
		}
		if version != nil {
			if a.Version, a.VersionInUse = *version, "v3"; v2c {
				a.VersionInUse = "v2c"
			}
			if loginID != nil && login != nil {
				a.Login = &apiv1.Named{Id: *loginID, Name: *login}
			}
			d.Access, d.Warnings = a, warnings(a.GetVersion(), a.GetAuthProtocol(), a.GetPrivProtocol())
			if v2c && !attachedSpace {
				if address.Unmap().Is6() {
					d.Warnings = append(d.Warnings, "Nobody checks the MAC address for IPv6, so the login goes to whoever has this address.")
				} else {
					d.Warnings = append(d.Warnings, "Nobody sees this device's MAC address, so the login goes to whoever has this address.")
				}
			}
		}
		if question != "" {
			warningsByID[d.GetInfrastructureDeviceId()] = question
		}
		byID[d.GetInfrastructureDeviceId()], keptBack[d.GetInfrastructureDeviceId()], overV2C[d.GetInfrastructureDeviceId()], ownSealed[d.GetInfrastructureDeviceId()] = d, withheld, v2c, sealed
		return d, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing devices: %w", err)
	}

	rows, err = q.Query(ctx, `
		SELECT infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community FROM infrastructure_vrfs
		WHERE org_id = $1 AND ($2 = '' OR infrastructure_device_id = $2) ORDER BY infrastructure_device_id, vrf`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing VRFs: %w", err)
	}
	var of, vrf, space, snmpContext string
	var vrfSecret []byte
	if _, err := pgx.ForEachRow(rows, []any{&of, &vrf, &space, &snmpContext, &vrfSecret}, func() error {
		d := byID[of]
		if d == nil {
			return nil // it was added just now
		}
		d.Settings.Vrfs = append(d.Settings.Vrfs, &apiv1.InfrastructureSettings_Vrf{Name: vrf, AddressSpaceId: space, Context: snmpContext})
		if len(vrfSecret) > 0 && d.GetAccess() != nil {
			d.Access.Vrfs = append(d.Access.Vrfs, vrf)
		}
		vrfSealed[of] = append(vrfSealed[of], slices.Clone(vrfSecret))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing VRFs: %w", err)
	}
	if rows, err = q.Query(ctx, `
		SELECT infrastructure_device_id, port, treat_as FROM port_overrides
		WHERE org_id = $1 AND ($2 = '' OR infrastructure_device_id = $2) ORDER BY infrastructure_device_id, port`, orgID, id); err != nil {
		return nil, fmt.Errorf("listing ports: %w", err)
	}
	var port, treatAs string
	if _, err := pgx.ForEachRow(rows, []any{&of, &port, &treatAs}, func() error {
		if d := byID[of]; d != nil {
			d.Settings.Ports = append(d.Settings.Ports, &apiv1.InfrastructureSettings_Port{Name: port, TreatAs: treatAs})
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing ports: %w", err)
	}

	for _, d := range list {
		id := d.GetInfrastructureDeviceId()
		access := d.GetAccess()
		if access.GetLogin() != nil {
			// A shared login's user or protocols belong to the login, not to each switch that takes it.
			access = &apiv1.InfrastructureDevice_Access{Login: access.GetLogin(), Vrfs: access.GetVrfs()}
		}
		d.Revision = revisionOf(d.GetSettings(), access, ownSealed[id], vrfSealed[id])
	}

	eyes := map[string]*eyeRow{}
	if len(pollers) > 0 {
		one := "" // or all of them
		if len(pollers) == 1 {
			one = slices.Collect(maps.Keys(pollers))[0]
		}
		all, err := s.listEyes(ctx, q, orgID, one)
		if err != nil {
			return nil, err
		}
		for _, e := range all {
			eyes[e.eye.GetEyeId()] = e
		}
	}
	for _, d := range list {
		judgeInfrastructure(d, eyes[d.GetPoller().GetId()], keptBack[d.GetInfrastructureDeviceId()], others[d.GetInfrastructureDeviceId()], overV2C[d.GetInfrastructureDeviceId()])
		if d.GetRetiredAfterDays() > 0 {
			switch id := d.GetInfrastructureDeviceId(); {
			case strangers[id]:
				d.Message = "Something else is at its old address now."
			case unsure[id]:
				d.Message = "Something answers at the old address, and Panoptes can't tell whether it's the same device."
			default:
				d.Message = "" // it comes back by itself, and there's nothing to do about it
			}
		}
		if !s.cfg.ReadsGear && d.GetDisplacedAt() != nil && d.GetOutOfServiceAt() == nil {
			// Its eye goes on, but nothing that it reads there is taken for its own, and nobody looks where it is.
			d.State, d.Message = apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "It isn't clear whether it's still the one that answers at its address, so nothing that's read there is kept. If it is, save its settings as they are. Otherwise, enter the address that it has now."
			if others[d.GetInfrastructureDeviceId()] {
				d.Message = "Other hardware answers at its address, so nothing that's read there is kept. Enter the address that it has now, or take it out of service."
			}
		}
		if q, ok := warningsByID[d.GetInfrastructureDeviceId()]; ok {
			if words := retirementWarning(q); words != "" {
				d.Warnings = append(d.Warnings, words)
			}
		}
	}
	return list, nil
}

// notSent says that a login isn't sent, with why and what helps. Each reason has both, and if one is without, nobody can read less because of that.
func notSent(why, help string) string {
	said := "Its login isn't sent"
	if why != "" {
		said += ", because " + why
	}
	said += "."
	if help != "" {
		said += " " + capitalized(help) + "."
	}
	return said
}

const twoAnswer = "Two devices are answering for this address at once (%s), so nothing was sent. Find out why two devices share this address before approving another MAC address."

// judgeInfrastructure fills in how reading a device goes, by what its eye said last. If its eye isn't given the login, that
// says more than what the eye makes of it. other says that other hardware has signed at its address, and v2c that it's read
// over SNMPv2c now, whatever login it's changing to.
func judgeInfrastructure(d *apiv1.InfrastructureDevice, eye *eyeRow, withheld mayuse.Reason, other, v2c bool) {
	stuck := false // it waits for something that a person has to do
	defer func() {
		switch d.GetState() {
		case apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WARNING:
			stuck = withheld != mayuse.Deleted // somebody has decided that
		case apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF:
			stuck = d.GetOutOfServiceAt() == nil && withheld != mayuse.LeftAlone // otherwise somebody has decided that
		}
		d.NeedsPerson = stuck
	}()
	say := func(state apiv1.InfrastructureState, format string, args ...any) {
		d.State, d.Message = state, fmt.Sprintf(format, args...)
	}
	switch {
	case d.GetOutOfServiceAt() != nil:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF, "It's out of service.")
		return
	case d.GetDisplacedAt() != nil && other:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "Other hardware answers at its address. It goes on by itself as soon as it turns up again.")
		return
	case d.GetDisplacedAt() != nil:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "It isn't clear whether it's still the one that answers at its address. That's being looked at, and it goes on by itself.")
		return
	case eye == nil:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF, "Nobody reads it. Choose an eye for that.")
		return
	case d.GetAccess() == nil:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF, "There's no login for it yet.")
		return
	case withheld == mayuse.Excluded:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_EXCLUDED, "")
		return
	case withheld == mayuse.LeftAlone:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF, "Its network is left alone.")
		return
	case withheld != mayuse.Yes:
		about := mayuse.About{Record: true, V2C: v2c, Approved: d.GetApprovedMacs(), Current: d.GetCurrentMac()}
		// Then approving a MAC address can help, and the page offers that.
		d.MacMismatch = withheld == mayuse.NoApprovedMAC || withheld == mayuse.OtherMAC || withheld == mayuse.Contested && about.V2C
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "%s", notSent(withheld.Because(about), withheld.Help(about)))
		return
	}
	// Only collectors belonging to this device can explain an address conflict.
	// Older eyes send only a sentence, which is still handled below.
	var conflict *eyev1.CollectorStatus
	for _, c := range eye.reported.GetCollectors() {
		if name := collectorName(c); c.GetOnDevice() && c.GetTarget() == d.GetInfrastructureDeviceId() && name != "" {
			status := statusOf(name, c)
			d.Collectors = append(d.Collectors, status)
			kind := c.GetMacMismatch()
			if v2c && status.GetState() == "error" && (kind == eyev1.MacMismatch_MAC_MISMATCH_OTHER || kind == eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE) {
				if conflict == nil || c.GetMacMismatch() == eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE {
					conflict = c
				}
			}
		}
	}
	name := eye.eye.GetName()
	switch eye.eye.GetState() {
	case apiv1.EyeState_EYE_STATE_ONLINE, apiv1.EyeState_EYE_STATE_DEGRADED:
	case apiv1.EyeState_EYE_STATE_REVOKED:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "%s has been shut out, so nobody reads it.", name)
		stuck = true
		return
	default:
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "%s is offline, so nobody reads it.", name)
		stuck = true
		return
	}
	if eye.reported.GetGuard().GetState() != eyev1.GuardState_GUARD_STATE_OK {
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "The firewall guard of %s isn't in place, so it reads nothing.", name)
		stuck = true
		return
	}
	if len(d.GetCollectors()) == 0 {
		say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "%s hasn't started with it yet.", name)
		return
	}
	d.State = apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OK
	for _, c := range d.GetCollectors() {
		if c.GetMethod() == "snmp_system" && c.GetLastFinishedAt() == nil {
			switch c.GetState() {
			case "warning":
				// It has never tried, so all it says is what it waits for: the credentials.
				say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "%s", c.GetMessage())
				return
			case "ok":
				// An eye calls everything fine that hasn't failed yet. It can be the first time, or one more try after an outage.
				say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "%s has just begun to ask it.", name)
				return
			}
		}
		state := map[string]apiv1.InfrastructureState{
			"error": apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "warning": apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WARNING,
		}[c.GetState()]
		if c.GetMethod() == "snmp_system" && c.GetState() == "disabled" { // it's never off for another reason
			state = apiv1.InfrastructureState_INFRASTRUCTURE_STATE_EXCLUDED
		}
		if state > d.GetState() {
			say(state, "%s", c.GetMessage())
		}
		if !v2c && c.GetState() == "error" {
			// The eye names who has the address. Somebody can say that it's the device all the same.
			if _, after, ok := strings.Cut(c.GetMessage(), "and the MAC address "); ok {
				raw, _, isnt := strings.Cut(after, " isn't one of the device's")
				if mac, err := parseUnicastMAC(raw); isnt && err == nil && !slices.Contains(d.GetApprovedMacs(), mac) {
					d.MacMismatch, d.CurrentMac = true, mac
				}
			}
			// The eye says why in full, and that stays with the methods. What helps is a button beside this.
			_, after, unknown := strings.Cut(c.GetMessage(), "two devices have its address (")
			switch raw, _, _ := strings.Cut(after, ")"); {
			case unknown:
				d.MacMismatch, d.CurrentMac, d.MultipleAnswers = true, "", true
				say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, twoAnswer, raw)
			case strings.Contains(c.GetMessage(), "two devices have its address"):
				say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "two devices have its address")
			case strings.HasPrefix(c.GetMessage(), "something else answers at this address now"):
				say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "another device answers at its address")
			}
			d.MaybeReplaced = d.GetMaybeReplaced() || strings.Contains(c.GetMessage(), "If it was replaced, say so on its page")
		}
		if v2c && conflict == nil && c.GetState() == "error" && strings.Contains(c.GetMessage(), "belongs to another device now") {
			d.MacMismatch = true
			if strings.Contains(c.GetMessage(), "two at once") {
				d.CurrentMac, d.MultipleAnswers = "", true
				if _, after, ok := strings.Cut(c.GetMessage(), "("); ok {
					if raw, _, ok := strings.Cut(after, ")"); ok {
						say(apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, twoAnswer, raw)
					}
				}
			} else if d.CurrentMac == "" || slices.Contains(d.ApprovedMacs, d.CurrentMac) {
				if _, after, ok := strings.Cut(c.GetMessage(), "("); ok {
					if raw, _, ok := strings.Cut(after, ")"); ok {
						if norm, err := parseUnicastMAC(raw); err == nil {
							d.CurrentMac = norm
						}
					}
				}
			}
		}
	}
	if conflict != nil {
		showAddressConflict(d, conflict)
	}
}

// showAddressConflict changes only the status displayed on the device page.
// Never present one address for approval when the report was ambiguous.
func showAddressConflict(d *apiv1.InfrastructureDevice, c *eyev1.CollectorStatus) {
	const limit = 8
	switch c.GetMacMismatch() {
	case eyev1.MacMismatch_MAC_MISMATCH_OTHER:
		if len(c.GetAnsweringMacs()) != 1 || len(c.GetAnsweringMacs()[0]) != 6 {
			return
		}
		mac, err := parseUnicastMAC(net.HardwareAddr(c.GetAnsweringMacs()[0]).String())
		if err != nil || slices.Contains(d.GetApprovedMacs(), mac) {
			return
		}
		d.MacMismatch = true
		if d.CurrentMac == "" || slices.Contains(d.GetApprovedMacs(), d.CurrentMac) {
			d.CurrentMac = mac
		}
	case eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE:
		d.MacMismatch, d.CurrentMac, d.MultipleAnswers = true, "", true
		var macs []string
		for _, raw := range c.GetAnsweringMacs() {
			if len(raw) != 6 {
				continue
			}
			if mac, err := parseUnicastMAC(net.HardwareAddr(raw).String()); err == nil {
				macs = append(macs, mac)
			}
		}
		slices.Sort(macs)
		macs = slices.Compact(macs)
		if len(macs) < 2 {
			d.Message = "Multiple devices are answering for this address at once. Check which one should use it."
			return
		}
		names := strings.Join(macs[:min(limit, len(macs))], ", ")
		if len(macs) > limit {
			names += fmt.Sprintf(" and %d more", len(macs)-limit)
		}
		if len(macs) == 2 {
			d.Message = fmt.Sprintf(twoAnswer, names)
			return
		}
		d.Message = fmt.Sprintf("Multiple devices are answering for this address at once (%s). Check which device should use it.", names)
	}
}

var errNoDeviceThere = refuse(connect.CodeNotFound, "there's no such device")

func (s infrastructureService) getInfrastructure(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.InfrastructureDevice, error) {
	return only(id, errNoDeviceThere, func() ([]*apiv1.InfrastructureDevice, error) { return s.listInfrastructure(ctx, q, orgID, id, false) })
}

// ListInfrastructureDevices implements the service.
func (s infrastructureService) ListInfrastructureDevices(ctx context.Context, req *connect.Request[apiv1.ListInfrastructureDevicesRequest]) (*connect.Response[apiv1.ListInfrastructureDevicesResponse], error) {
	list, err := s.listInfrastructure(ctx, s.pool, caller(ctx).orgID, "", req.Msg.GetOutOfService())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListInfrastructureDevicesResponse{Devices: list}), nil
}

// ---------------------------------------------------------------- changing them

// tellPollers writes new configs for the eyes that poll a device, or did.
func (s infrastructureService) tellPollers(ctx context.Context, tx pgx.Tx, orgID string, eyeIDs ...string) error {
	return s.tellEyes(ctx, tx, orgID, slices.DeleteFunc(eyeIDs, func(id string) bool { return id == "" })...)
}

// sayingItsTheSame is what somebody confirms who has a device read on where it isn't clear whether it's still that one. What's
// there gets into its history.
const sayingItsTheSame = "saying that it's still the same device at this address"

// sameAs reports whether settings are those that a device has. Whoever leaves something out takes what it has.
func sameAs(was, now *apiv1.InfrastructureSettings) bool {
	now = proto.CloneOf(now)
	now.SiteId, now.AddressSpaceId, now.Profile, now.Port = or(now.GetSiteId(), was.GetSiteId()), or(now.GetAddressSpaceId(), was.GetAddressSpaceId()), or(now.GetProfile(), was.GetProfile()), cmp.Or(now.GetPort(), was.GetPort())
	return proto.Equal(was, now)
}

// CreateInfrastructureDevice implements the service.
func (s infrastructureService) CreateInfrastructureDevice(ctx context.Context, req *connect.Request[apiv1.CreateInfrastructureDeviceRequest]) (*connect.Response[apiv1.CreateInfrastructureDeviceResponse], error) {
	who := caller(ctx)
	d, err := checkInfrastructure(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	a, err := checkAccess(req.Msg.GetAccess(), &d)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, refuse(connect.CodeInvalidArgument, "it needs a login: a shared one, an SNMPv3 user, or a community string")
	}
	d.id = db.NewID()
	d.nameByHand = true
	resp := &apiv1.CreateInfrastructureDeviceResponse{}
	requested := d
	err = s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		d = requested
		if err := d.place(ctx, tx, who.orgID); err != nil {
			return err
		}
		if err := s.asksIf(ctx, a.login != "" && d.eye != "", sendingLogin); err != nil {
			return err
		}
		if err := s.asksIf(ctx, d.careful == carefulAnyway, askingAnyway); err != nil {
			return err
		}
		if err := s.useLogin(ctx, tx, who.orgID, a); err != nil {
			return err
		}
		if err := s.save(ctx, tx, who.orgID, &d, a); err != nil {
			return err
		}
		if err := s.tellPollers(ctx, tx, who.orgID, d.eye); err != nil {
			return err
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, d.id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"switch.added", d.id, d.name, compare(nil, switchFacts(resp.GetDevice()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added a device to read over SNMP", "infrastructure_device", d.id, "eye", d.eye, "version", a.version, "login", a.login, "by", who.id)
	return connect.NewResponse(resp), nil
}

// forgetEngine is for devices whose eyes are about to be told something else. Call it before that: what they've read until
// then doesn't say any more whom the login is for, and neither may the config that's written now. Whoever calls it has locked the settings, so
// no other config is written in between, and the next one has a higher version than all until now.
//
// moved says that they're read at another address from now on, where nobody has proved anything, or that other hardware is in their place, as
// somebody has said with the password: only then is it forgotten which engine is theirs.
// another says that the address, the port or the login is another one, or that something else can be there by now. That says nothing against
// their engine, but whatever was read before that doesn't count any more.
func forgetEngine(ctx context.Context, tx pgx.Tx, orgID string, moved, another bool, ids ...string) error {
	const newest = `greatest(0, (SELECT max(c.version) FROM eye_configs c WHERE c.org_id = d.org_id AND c.eye_id = d.poller_eye_id),
				-- After an older database was restored, the eye can have a newer one than any in there.
				(SELECT h.applied_config_version FROM eye_heartbeats h WHERE h.org_id = d.org_id AND h.eye_id = d.poller_eye_id))`
	if another { // a device comes before its login, see internal/db/lock_order.go
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices d SET moved_after = greatest(d.moved_after, `+newest+`) WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2)`, orgID, ids); err != nil {
			return fmt.Errorf("noting from which config on a device's readings count: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp s SET engine_id = CASE WHEN $3 THEN NULL ELSE s.engine_id END, own_macs = CASE WHEN $3 THEN '{}' ELSE s.own_macs END,
			engine_after = (SELECT `+newest+` FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = s.infrastructure_device_id)
		WHERE s.org_id = $1 AND s.infrastructure_device_id = ANY ($2)`, orgID, ids, moved); err != nil {
		return fmt.Errorf("forgetting whom a login was for: %w", err)
	}
	if !another {
		return nil
	}
	// It can be another router now. Whether that one says whom it reaches isn't known yet.
	if _, err := tx.Exec(ctx, `DELETE FROM router_states WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, orgID, ids); err != nil {
		return fmt.Errorf("forgetting whether a router says whom it reaches: %w", err)
	}
	// What was read before says nothing about another address, port or login. Otherwise, a mistyped address would send the login to
	// everything around it: see makeNetworks. And ingest turns down whatever an eye still sends from an older config: that can be a week's worth.
	if _, err := tx.Exec(ctx, `DELETE FROM collection_coverage WHERE org_id = $1 AND target_kind = 'device' AND target = ANY ($2)`, orgID, ids); err != nil {
		return fmt.Errorf("forgetting that a device was read: %w", err)
	}
	return nil
}

// UpdateInfrastructureDevice implements the service.
func (s infrastructureService) UpdateInfrastructureDevice(ctx context.Context, req *connect.Request[apiv1.UpdateInfrastructureDeviceRequest]) (*connect.Response[apiv1.UpdateInfrastructureDeviceResponse], error) {
	who := caller(ctx)
	d, err := checkInfrastructure(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	a, err := checkAccess(req.Msg.GetAccess(), &d)
	if err != nil {
		return nil, err
	}
	d.id = req.Msg.GetInfrastructureDeviceId()
	resp := &apiv1.UpdateInfrastructureDeviceResponse{}
	requested := d
	err = s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		d = requested
		old, err := s.getInfrastructure(ctx, tx, who.orgID, d.id)
		if err != nil {
			return err
		}
		if old.GetOutOfServiceAt() != nil {
			return refuse(connect.CodeFailedPrecondition, "%s is out of service; bring it back first", old.GetSettings().GetName())
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if a == nil && old.GetAccess() == nil {
			return refuse(connect.CodeInvalidArgument, "it needs a login: a shared one, an SNMPv3 user, or a community string")
		}
		if err := d.place(ctx, tx, who.orgID); err != nil {
			return err
		}
		// Only now it's known which address space it's in, if that comes from the site or the eye. The
		// same address in another one is another device.
		was, login := old.GetSettings(), old.GetAccess().GetLogin().GetId()
		chosen := a != nil
		if a != nil && a.login != "" && a.login == login {
			a = nil // it goes on as it is, or it would be given the new one before it has it, while that's being changed
		}
		elsewhere := was.GetAddress() != d.address.String() || int(was.GetPort()) != d.port || was.GetAddressSpaceId() != d.space
		var displaced, other bool
		if err := tx.QueryRow(ctx, `SELECT displaced_at IS NOT NULL, other_at IS NOT NULL FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, d.id).Scan(&displaced, &other); err != nil {
			return fmt.Errorf("reading whether a device is still at its address: %w", err)
		}
		// Whoever has one read on at the same address says that it's still that one. Another name for it doesn't say that.
		// Another port of the same address is no other place.
		stays := displaced && d.eye != "" && was.GetAddress() == d.address.String() && was.GetAddressSpaceId() == d.space
		says := stays && (elsewhere || chosen || old.GetPoller().GetId() != d.eye || sameAs(was, req.Msg.GetSettings()))
		switch {
		case s.cfg.ReadsGear && stays:
			// What's there now would get into its history.
			return refuse(connect.CodeFailedPrecondition, "something else can be at %s now, so nobody reads %s there; it goes on by itself once it's found, or enter the address that it has now", was.GetAddress(), was.GetName())
		case stays && other && old.GetPoller() != nil:
			return refuse(connect.CodeFailedPrecondition, "other hardware answers at %s now, and what it says would get into the history of %s; enter the address that it has now, or choose no eye for it until it's back", was.GetAddress(), was.GetName())
		}
		if a == nil && login == "" && elsewhere {
			return refuse(connect.CodeInvalidArgument, "the login has to be entered again when the address, its address space or the port changes")
		}
		// Whichever eye reads it gets the credentials. Somebody could have enrolled one of their own. And they
		// go to whoever is at the address. Without an eye, neither happens. Who enters them knows them already.
		why := "giving the login of a switch to another eye"
		if elsewhere || chosen {
			why = sendingLogin
		}
		if says {
			why = sayingItsTheSame
		}
		stored := a == nil || a.login != ""
		another := old.GetPoller().GetId() != d.eye || elsewhere || a != nil && a.login != login
		if err := s.asksIf(ctx, says || stored && d.eye != "" && another, why); err != nil {
			return err
		}
		if err := s.asksIf(ctx, d.careful == carefulAnyway && was.GetCarefulNeighbors() != carefulAnyway, askingAnyway); err != nil {
			return err
		}
		if err := s.useLogin(ctx, tx, who.orgID, a); err != nil {
			return err
		}
		d.nameByHand = was.GetName() != d.name
		if err := s.save(ctx, tx, who.orgID, &d, a); err != nil {
			return err
		}
		if was.GetAddressSpaceId() != d.space {
			// Its neighbors were in the other address space. The ones that it has now come with the next
			// reading. Until then, they'd be suggested with addresses that are somebody else's here.
			if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_neighbors WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, d.id); err != nil {
				return fmt.Errorf("forgetting the neighbors of a device: %w", err)
			}
		}
		if was.GetAddress() != d.address.String() || was.GetAddressSpaceId() != d.space {
			// Moving to another address or address space clears any silent-eye contest hold from the old address
			// and resets the approved MACs. For v2c, only take the current uncontested IPv4 binding when the caller
			// entered credentials or confirmed with the password.
			var approved []net.HardwareAddr
			if d.eye != "" || (a != nil && a.login == "") {
				if approved, err = autoApproveMAC(ctx, tx, who.orgID, d.space, d.address, ""); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp s
				SET contest_held_at = NULL,
					approved_macs = CASE WHEN (`+mayuse.VersionInUse("s")+`) = 'v2c' THEN coalesce($3::macaddr[], '{}'::macaddr[]) ELSE '{}'::macaddr[] END
				WHERE s.org_id = $1 AND s.infrastructure_device_id = $2`, who.orgID, d.id, approved); err != nil {
				return fmt.Errorf("resetting the approved MACs of a device: %w", err)
			}
			from, err := netip.ParseAddr(was.GetAddress())
			if err != nil {
				return fmt.Errorf("reading a device's old address: %w", err)
			}
			if err := movedFrom(ctx, tx, who.orgID, d.id, was.GetAddressSpaceId(), from); err != nil {
				return err
			}
		}
		if another || says || !stored {
			// Somebody has set just this, with the password or with credentials that they know, so it isn't up to its management network any more, and it's where they say.
			if err := d.setByHand(ctx, tx, who.orgID); err != nil {
				return err
			}
		}
		moved := was.GetAddress() != d.address.String() || was.GetAddressSpaceId() != d.space
		if another := elsewhere || a != nil && (a.login == "" || a.login != login); another || old.GetPoller().GetId() != d.eye {
			if err := forgetEngine(ctx, tx, who.orgID, moved, another, d.id); err != nil {
				return err
			}
		}
		// If it moved from one eye to another, both have to know.
		if err := s.tellPollers(ctx, tx, who.orgID, old.GetPoller().GetId(), d.eye); err != nil {
			return err
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, d.id); err != nil {
			return err
		}
		before, after := switchFacts(old), switchFacts(resp.GetDevice())
		// Which credentials there are is nobody's business, but that somebody entered others is.
		before["credentials"], after["credentials"] = long("as they were"), long("as they were")
		if a != nil && a.login == "" {
			after["credentials"] = long("entered again")
		}
		return s.recordChange(ctx, tx, "switch.changed", d.id, old.GetSettings().GetName(), before, after)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a device that's read over SNMP", "infrastructure_device", d.id, "eye", d.eye, "credentials_changed", a != nil, "login", resp.GetDevice().GetAccess().GetLogin().GetId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// setByHand notes that an administrator has said where a device is read, by which eye and with what, and not only which
// network it's in. Whoever calls it has asked for the password, or was given the credentials.
func (d *infrastructure) setByHand(ctx context.Context, tx pgx.Tx, orgID string) error {
	if err := callOff(ctx, tx, orgID, d.id); err != nil {
		return err
	}
	// While it was looked for, something else may have got its address.
	tag, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET by_network = false, was_by_hand = false, network_withdrawn = false, displaced_at = NULL, other_at = NULL, hand_over_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, d.id)
	if err := d.taken(err); err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("noting that the device %q was set by hand: it isn't there", d.id)
	}
	// If somebody has pressed before to have it handed over to its network, this is newer. Whoever tends the tries takes the
	// network's login for that from the eye.
	if _, err := tx.Exec(ctx, `UPDATE gear_tries SET state = 'dropped', why = 'somebody has changed how it''s read meanwhile', ended_at = greatest(now(), made_at) WHERE org_id = $1 AND hand_over = $2 AND state = 'trying'`, orgID, d.id); err != nil {
		return fmt.Errorf("ending a hand-over: %w", err)
	}
	// Nor does anybody settle any more what it is.
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET first_look = false, sent_by_itself = false, stopped_by_itself = '' WHERE org_id = $1 AND infrastructure_device_id = $2 AND sent_by_itself`, orgID, d.id); err != nil {
		return fmt.Errorf("ending a first look: %w", err)
	}
	return nil
}

// DeleteInfrastructureDevice implements the service.
func (s infrastructureService) DeleteInfrastructureDevice(ctx context.Context, req *connect.Request[apiv1.DeleteInfrastructureDeviceRequest]) (*connect.Response[apiv1.DeleteInfrastructureDeviceResponse], error) {
	who, id := caller(ctx), req.Msg.GetInfrastructureDeviceId()
	err := s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getInfrastructure(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		// What a router said of its hosts goes with it. Another one that lists them may not have reached them for long, because they
		// went through this one. So it only counts from now on that it doesn't.
		if _, err := tx.Exec(ctx, `UPDATE router_listings l SET stated_from = $3 FROM router_listings r WHERE r.org_id = $1 AND r.infrastructure_device_id = $2
			AND l.org_id = $1 AND l.infrastructure_device_id <> $2 AND l.address_space_id = r.address_space_id AND l.ip = r.ip AND l.mac = r.mac
			AND l.end_at IS NULL AND l.stated_from IS NOT NULL`, who.orgID, id, s.now()); err != nil {
			return fmt.Errorf("starting over with whom the other routers reach: %w", err)
		}
		if err := callOff(ctx, tx, who.orgID, id); err != nil { // or what it's made of would be that of somebody else
			return err
		}
		// Whoever had it read, no login of a network goes to it any more. One can be on its way right now.
		trying, err := deletion.LetGoOf(ctx, tx, who.orgID, id, who.id, s.now(), true)
		if err != nil {
			return err
		}
		checking, err := endChecks(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting a device: %w", err)
		}
		if err := s.record(ctx, tx, logged{"switch.deleted", id, old.GetSettings().GetName(), compare(switchFacts(old), nil)}); err != nil {
			return err
		}
		return s.tellPollers(ctx, tx, who.orgID, append(append(trying, checking...), old.GetPoller().GetId())...)
	})
	if err != nil {
		return nil, err
	}
	s.syncDeletedGear(ctx, who.orgID)
	s.log.InfoContext(ctx, "deleted a device that was read over SNMP", "infrastructure_device", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteInfrastructureDeviceResponse{}), nil
}

// TakeInfrastructureDeviceOutOfService implements the service.
func (s infrastructureService) TakeInfrastructureDeviceOutOfService(ctx context.Context, req *connect.Request[apiv1.TakeInfrastructureDeviceOutOfServiceRequest]) (*connect.Response[apiv1.TakeInfrastructureDeviceOutOfServiceResponse], error) {
	who, id := caller(ctx), req.Msg.GetInfrastructureDeviceId()
	resp := &apiv1.TakeInfrastructureDeviceOutOfServiceResponse{}
	err := s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getInfrastructure(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if old.GetOutOfServiceAt() != nil && old.GetRetiredAfterDays() == 0 {
			resp.Device = old
			leaveOut(ctx)
			return nil
		}
		if err := callOff(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		eyes := []string{old.GetPoller().GetId()}
		if old.GetOutOfServiceAt() != nil {
			if eyes, err = s.keepOut(ctx, tx, who.orgID, id); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET out_of_service_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id, s.now()); err != nil {
			// The table takes its eye away, and remembers it.
			return fmt.Errorf("taking a device out of service: %w", err)
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"switch.out_of_service", id, old.GetSettings().GetName(), nil}); err != nil {
			return err
		}
		return s.tellPollers(ctx, tx, who.orgID, eyes...)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "took a device out of service", "infrastructure_device", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// keepOut makes a stop permanent that Panoptes has made: a person wants it out, so it doesn't come back by itself. It returns the eyes that
// are checking for it now.
func (s infrastructureService) keepOut(ctx context.Context, tx pgx.Tx, orgID, id string) ([]string, error) {
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET retired_after = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, id); err != nil {
		return nil, fmt.Errorf("keeping a device out of service: %w", err)
	}
	return endChecks(ctx, tx, orgID, id)
}

// endChecks ends the daily check of a device that's out of service, and returns the eye that has its login for that.
func endChecks(ctx context.Context, tx pgx.Tx, orgID, id string) ([]string, error) {
	rows, _ := tx.Query(ctx, `UPDATE gear_daily SET closed = true WHERE org_id = $1 AND infrastructure_device_id = $2 AND NOT closed RETURNING eye_id`, orgID, id)
	eyes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("ending the checks for a device: %w", err)
	}
	return eyes, nil
}

// BringInfrastructureDeviceBack implements the service.
func (s infrastructureService) BringInfrastructureDeviceBack(ctx context.Context, req *connect.Request[apiv1.BringInfrastructureDeviceBackRequest]) (*connect.Response[apiv1.BringInfrastructureDeviceBackResponse], error) {
	who, id := caller(ctx), req.Msg.GetInfrastructureDeviceId()
	resp := &apiv1.BringInfrastructureDeviceBackResponse{}
	err := s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getInfrastructure(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if old.GetOutOfServiceAt() == nil {
			return refuse(connect.CodeFailedPrecondition, "%s is in service", old.GetSettings().GetName())
		}
		var whole string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT w.name FROM infrastructure_devices w WHERE w.org_id = d.org_id AND w.infrastructure_device_id = d.same_as), '')
			FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = $2`, who.orgID, id).Scan(&whole); err != nil {
			return fmt.Errorf("looking up what a device is a part of: %w", err)
		}
		if whole != "" {
			return refuse(connect.CodeFailedPrecondition, "it's the same switch as %s now; undo that first", whole)
		}
		set := old.GetSettings()
		if set.PollerEyeId = req.Msg.GetPollerEyeId(); set.GetPollerEyeId() == "" {
			if err := tx.QueryRow(ctx, `SELECT coalesce(last_poller_eye_id, '') FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id).Scan(&set.PollerEyeId); err != nil {
				return fmt.Errorf("looking up who read a device: %w", err)
			}
		}
		// What was fine when it went may not be any more: the eye, its ranges and the exclusions.
		d, err := checkInfrastructure(set)
		if err != nil {
			return err
		}
		d.id = id
		if err := d.place(ctx, tx, who.orgID); err != nil {
			return err
		}
		if err := s.asksIf(ctx, d.eye != "" && old.GetAccess() != nil, sendingLogin); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE infrastructure_devices SET out_of_service_at = NULL, last_poller_eye_id = NULL, poller_eye_id = nullif($3, '')
			WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id, d.eye)
		if err := d.taken(err); err != nil {
			return err
		}
		if d.eye != "" {
			if err := d.setByHand(ctx, tx, who.orgID); err != nil {
				return err
			}
		}
		// Something else can have its address by now, and doesn't get its login.
		if err := forgetEngine(ctx, tx, who.orgID, false, true, id); err != nil {
			return err
		}
		if err := s.tellPollers(ctx, tx, who.orgID, d.eye); err != nil {
			return err
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"switch.brought_back", id, d.name, compare(nil, facts{"address": d.address.String(), "eye": resp.GetDevice().GetPoller().GetName()})})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "brought a device back into service", "infrastructure_device", id, "eye", resp.GetDevice().GetPoller().GetId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

const maxApprovedMACs = 8

func parseUnicastMAC(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 || mac.String() == "00:00:00:00:00:00" || mac[0]&1 != 0 {
		return "", refuse(connect.CodeInvalidArgument, "%q isn't a unicast MAC address, such as 00:00:5e:00:53:01", s)
	}
	return mac.String(), nil
}

// autoApproveMAC returns the single uncontested, unicast, non-self-reported IPv4 binding MAC
// at (space, addr) to auto-approve on a password-confirmed save or move, or nil. When forInfraID
// is set, that record has been read at this address before, so only a MAC counts that's surely the
// device's: in its own binding, and either listed by the device, or seen there by an eye since that
// began and before the device answered last. A MAC that nobody has goes into the device's binding too
// if it turns up there after the device has left, and so does whoever had the address before it. The
// binding and its sources can be far older than that. Nor is one approved that isn't listed and is
// another device's: it counts as this one there as long as this one answers, and can be a printer's.
func autoApproveMAC(ctx context.Context, tx pgx.Tx, orgID, space string, addr netip.Addr, forInfraID string) ([]net.HardwareAddr, error) {
	if !addr.Unmap().Is4() {
		return nil, nil
	}
	about, err := mayuse.AtAddresses(ctx, tx, orgID, space, []netip.Addr{addr})
	if err != nil {
		return nil, err
	}
	if at := about[addr.Unmap()]; at.Contested || at.ContestedSilent {
		return nil, nil
	}
	var mac net.HardwareAddr
	err = tx.QueryRow(ctx, `SELECT b.mac FROM bindings b
		WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3
			AND b.closed_at IS NULL AND NOT b.contested AND family(b.ip) = 4 AND b.mac IS NOT NULL
			AND (b.mac & '01:00:00:00:00:00'::macaddr) = '00:00:00:00:00:00'::macaddr AND b.mac <> '00:00:00:00:00:00'::macaddr
			AND NOT (jsonb_array_length(b.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))
			AND ($4 = '' OR EXISTS (SELECT 1 FROM infrastructure_devices d
				WHERE d.org_id = b.org_id AND d.infrastructure_device_id = $4 AND b.device_id = d.device_id
					AND (EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND m.mac = b.mac)
						OR EXISTS (SELECT 1 FROM infrastructure_state t JOIN sightings g ON g.org_id = t.org_id AND g.address_space_id = b.address_space_id AND g.ip = b.ip AND g.mac = b.mac AND g.seen_at >= b.opened_at AND g.seen_at < t.answered_at
							WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id AND t.answered_at > b.opened_at)
						AND NOT EXISTS (SELECT 1 FROM device_macs v WHERE v.org_id = d.org_id AND v.mac = b.mac AND v.device_id <> d.device_id AND v.address_space_id IN ('', b.address_space_id)))))
		LIMIT 1`, orgID, space, addr, forInfraID).Scan(&mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("looking up binding MAC to auto-approve: %w", err)
	}
	return []net.HardwareAddr{mac}, nil
}

// ApproveInfrastructureMac implements the service.
func (s infrastructureService) ApproveInfrastructureMac(ctx context.Context, req *connect.Request[apiv1.ApproveInfrastructureMacRequest]) (*connect.Response[apiv1.ApproveInfrastructureMacResponse], error) {
	who, id := caller(ctx), req.Msg.GetInfrastructureDeviceId()
	norm, err := parseUnicastMAC(req.Msg.GetMac())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ApproveInfrastructureMacResponse{}
	err = s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getInfrastructure(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if old.GetOutOfServiceAt() != nil {
			return refuse(connect.CodeFailedPrecondition, "%s is out of service; bring it back first", old.GetSettings().GetName())
		}
		if old.GetAccess() == nil {
			return refuse(connect.CodeFailedPrecondition, "there's no login for this device yet")
		}
		if slices.Contains(old.GetApprovedMacs(), norm) {
			resp.Device = old
			leaveOut(ctx)
			return nil
		}
		if len(old.GetApprovedMacs()) >= maxApprovedMACs {
			return refuse(connect.CodeFailedPrecondition, "a switch can have at most %d approved MAC addresses; remove an old one first", maxApprovedMACs)
		}
		if err := otherIsWanted(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if _, err := inventory.ItWasReplaced(ctx, tx, who.orgID, id, s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET approved_macs = array_append(approved_macs, $3::macaddr), stopped_by_itself = '',
				pressed_attached = EXISTS (SELECT 1 FROM infrastructure_devices d JOIN ranges r ON r.org_id = d.org_id AND r.eye_id = d.poller_eye_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address
					WHERE d.org_id = $1 AND d.infrastructure_device_id = $2)
			WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id, norm); err != nil {
			return fmt.Errorf("approving a device's MAC address: %w", err)
		}
		if err := s.tellPollers(ctx, tx, who.orgID, old.GetPoller().GetId()); err != nil {
			return err
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"switch.mac_approved", id, old.GetSettings().GetName(), facts{"mac": norm}})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "approved a MAC address for a switch", "infrastructure_device", id, "mac", norm, "by", who.id)
	return connect.NewResponse(resp), nil
}

// RemoveInfrastructureMac implements the service.
func (s infrastructureService) RemoveInfrastructureMac(ctx context.Context, req *connect.Request[apiv1.RemoveInfrastructureMacRequest]) (*connect.Response[apiv1.RemoveInfrastructureMacResponse], error) {
	who, id := caller(ctx), req.Msg.GetInfrastructureDeviceId()
	norm, err := parseUnicastMAC(req.Msg.GetMac())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.RemoveInfrastructureMacResponse{}
	err = s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getInfrastructure(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if old.GetOutOfServiceAt() != nil {
			return refuse(connect.CodeFailedPrecondition, "%s is out of service; bring it back first", old.GetSettings().GetName())
		}
		if old.GetAccess() == nil {
			return refuse(connect.CodeFailedPrecondition, "there's no login for this device yet")
		}
		if !slices.Contains(old.GetApprovedMacs(), norm) {
			resp.Device = old
			leaveOut(ctx)
			return nil
		}
		// Over SNMPv2c, the login is for nobody without one. Over SNMPv3, it's for the device that has signed there, so an approval can just end.
		if len(old.GetApprovedMacs()) <= 1 && old.GetAccess().GetVersionInUse() == "v2c" {
			return refuse(connect.CodeFailedPrecondition, "a switch must keep at least one approved MAC address; approve the new one first")
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET approved_macs = array_remove(approved_macs, $3::macaddr) WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id, norm); err != nil {
			return fmt.Errorf("removing a device's approved MAC address: %w", err)
		}
		if err := s.tellPollers(ctx, tx, who.orgID, old.GetPoller().GetId()); err != nil {
			return err
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"switch.mac_removed", id, old.GetSettings().GetName(), facts{"mac": norm}})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed an approved MAC address from a switch", "infrastructure_device", id, "mac", norm, "by", who.id)
	return connect.NewResponse(resp), nil
}

// MarkInfrastructureDeviceReplaced implements the service.
func (s infrastructureService) MarkInfrastructureDeviceReplaced(ctx context.Context, req *connect.Request[apiv1.MarkInfrastructureDeviceReplacedRequest]) (*connect.Response[apiv1.MarkInfrastructureDeviceReplacedResponse], error) {
	who, id := caller(ctx), req.Msg.GetInfrastructureDeviceId()
	resp := &apiv1.MarkInfrastructureDeviceReplacedResponse{}
	err := s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getInfrastructure(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		name := old.GetSettings().GetName()
		switch {
		case old.GetOutOfServiceAt() != nil:
			return refuse(connect.CodeFailedPrecondition, "%s is out of service; bring it back first", name)
		case old.GetPoller() == nil:
			return refuse(connect.CodeFailedPrecondition, "nobody reads %s; choose an eye for it first", name)
		case old.GetAccess() == nil:
			return refuse(connect.CodeFailedPrecondition, "there's no login for this device yet")
		case old.GetAccess().GetVersionInUse() == "v2c":
			return refuse(connect.CodeFailedPrecondition, "%s is read over SNMPv2c; approve its new MAC address instead", name)
		case old.GetDisplacedAt() != nil:
			return refuse(connect.CodeFailedPrecondition, "something else can be at %s now, so nobody reads %s there; it goes on by itself once it's found, or enter the address that it has now", old.GetSettings().GetAddress(), name)
		}
		var nothing bool
		if err := tx.QueryRow(ctx, `SELECT engine_id IS NULL AND own_macs = '{}' AND approved_macs = '{}' FROM infrastructure_snmp WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id).Scan(&nothing); err != nil {
			return fmt.Errorf("reading what's known of a device that was replaced: %w", err)
		}
		if nothing { // it's for whoever answers there already
			changed, err := inventory.ItWasReplaced(ctx, tx, who.orgID, id, s.now())
			if err != nil {
				return err
			}
			if !changed {
				resp.Device = old
				leaveOut(ctx)
				return nil
			}
			if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, id); err != nil {
				return err
			}
			return s.record(ctx, tx, logged{"switch.replaced", id, name, facts{}})
		}
		// Somebody says, with the password, which device it is. So other hardware doesn't stop its reading any more.
		d := &infrastructure{id: id, name: name}
		if err := d.setByHand(ctx, tx, who.orgID); err != nil {
			return err
		}
		if _, err := inventory.ItWasReplaced(ctx, tx, who.orgID, id, s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET approved_macs = '{}' WHERE org_id = $1 AND infrastructure_device_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("forgetting the MAC addresses of a device that was replaced: %w", err)
		}
		if err := forgetEngine(ctx, tx, who.orgID, true, true, id); err != nil {
			return err
		}
		if err := s.tellPollers(ctx, tx, who.orgID, old.GetPoller().GetId()); err != nil {
			return err
		}
		if resp.Device, err = s.getInfrastructure(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"switch.replaced", id, name, facts{}})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "a switch was replaced, somebody says", "infrastructure_device", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// ---------------------------------------------------------------- asking for something now

// ask has the eye that polls a device do something with it.
func (s infrastructureService) ask(ctx context.Context, id, action, wont string, wait time.Duration, command func(newest uint64) *eyev1.Command) (*eyev1.CommandReply, error) {
	orgID := caller(ctx).orgID
	d, err := s.getInfrastructure(ctx, s.pool, orgID, id)
	switch {
	case err != nil:
		return nil, err
	case d.GetPoller() == nil:
		return nil, refuse(connect.CodeFailedPrecondition, "nobody reads this device; choose an eye for it first")
	case d.GetAccess() == nil:
		return nil, refuse(connect.CodeFailedPrecondition, "there's no login for this device yet")
	}
	eye, err := s.getEye(ctx, s.pool, orgID, d.GetPoller().GetId())
	if err != nil {
		return nil, err
	}
	// The row comes before the command, because there's no transaction that both could be in.
	if err := s.write(ctx, func(tx pgx.Tx) error {
		return s.record(ctx, tx, logged{action, id, d.GetSettings().GetName(), nil})
	}); err != nil {
		return nil, err
	}
	return s.command(ctx, orgID, d.GetPoller().GetId(), d.GetPoller().GetName(), wont, wait, command(eye.eye.GetNewestConfigVersion()))
}

// PollInfrastructureDevice implements the service.
func (s infrastructureService) PollInfrastructureDevice(ctx context.Context, req *connect.Request[apiv1.PollInfrastructureDeviceRequest]) (*connect.Response[apiv1.PollInfrastructureDeviceResponse], error) {
	id := req.Msg.GetInfrastructureDeviceId()
	reply, err := s.ask(ctx, id, "switch.polled", "isn't collecting", commandWait, func(uint64) *eyev1.Command {
		return &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{InfrastructureDeviceIds: []string{id}}}}
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.PollInfrastructureDeviceResponse{Started: reply.GetStarted(), AlreadyRunning: reply.GetAlreadyRunning()}), nil
}

// TestInfrastructureDevice implements the service.
func (s infrastructureService) TestInfrastructureDevice(ctx context.Context, req *connect.Request[apiv1.TestInfrastructureDeviceRequest]) (*connect.Response[apiv1.TestInfrastructureDeviceResponse], error) {
	id := req.Msg.GetInfrastructureDeviceId()
	reply, err := s.ask(ctx, id, "switch.tested", "can't test it", deviceTestWait, func(newest uint64) *eyev1.Command {
		return &eyev1.Command{Command: &eyev1.Command_TestDevice{TestDevice: &eyev1.TestDevice{InfrastructureDeviceId: id, ConfigVersion: newest}}}
	})
	if err != nil {
		return nil, err
	}
	if reply.GetDeviceTest() == nil {
		return nil, refuse(connect.CodeFailedPrecondition, "the eye didn't say what it found; its program may be too old")
	}
	return connect.NewResponse(testResult(reply.GetDeviceTest())), nil
}

var checkStates = map[eyev1.DeviceCheckState]string{
	eyev1.DeviceCheckState_DEVICE_CHECK_STATE_OK: "ok", eyev1.DeviceCheckState_DEVICE_CHECK_STATE_EMPTY: "empty",
	eyev1.DeviceCheckState_DEVICE_CHECK_STATE_MISSING: "missing", eyev1.DeviceCheckState_DEVICE_CHECK_STATE_FAILED: "failed",
	eyev1.DeviceCheckState_DEVICE_CHECK_STATE_SKIPPED: "skipped",
}

// testResult puts what an eye found in the API's terms.
func testResult(t *eyev1.DeviceTest) *apiv1.TestInfrastructureDeviceResponse {
	if f := t.GetFailure(); f != nil {
		p := &apiv1.TestInfrastructureDeviceResponse_Problem{Kind: "other", Message: or(cut(f.GetMessage()), "It can't be read, and the eye doesn't say why.")}
		switch f.GetCode() {
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT:
			p.Kind = "no_answer"
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
			p.Kind = "credentials"
		}
		return &apiv1.TestInfrastructureDeviceResponse{Problem: p}
	}
	y := t.GetSystem()
	out := &apiv1.TestInfrastructureDeviceResponse{System: &apiv1.TestInfrastructureDeviceResponse_System{
		Name: cut(y.GetSysName()), Description: cut(y.GetSysDescr()), ObjectId: cut(y.GetSysObjectId()), Location: cut(y.GetSysLocation()), Contact: cut(y.GetSysContact()),
	}}
	for name, p := range snmpProfiles {
		if p == t.GetProfile() {
			out.Profile = name
		}
	}
	for _, c := range t.GetChecks() {
		method := collectorName(&eyev1.CollectorStatus{Collector: &eyev1.CollectorStatus_Method{Method: c.GetMethod()}})
		if method == "" {
			continue // it's newer than this server
		}
		out.Checks = append(out.Checks, &apiv1.TestInfrastructureDeviceResponse_Check{
			Method: method, Vrf: c.GetVrf(), State: or(checkStates[c.GetState()], "failed"), Message: cut(c.GetMessage()),
		})
	}
	return out
}
