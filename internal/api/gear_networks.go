package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// A login goes to new gear by itself in two cases, and an administrator has said so in both, with the password:
//
//   - Gear was set up by hand in a network with that login, and is read with it by that eye. Then the network is made by itself, here.
//   - Somebody has added a network with a login: see AddManagementNetworks.
//
// Whoever has a network left alone overrules both. What was found by itself is no reason for anything more: otherwise, a login would go
// from network to network.

const (
	// afterRestore is for how long after a restore no login goes to new gear by itself. Somebody can have left a network alone since the
	// backup, or taken a login away, and has the time to say so again.
	afterRestore = time.Hour
	// narrowest is how large a network can be that's made by itself, by the length of its prefix. Where only a larger range is known, it's
	// the part of it around the gear, which is a /24.
	narrowest, partAround = 22, 24
	// maxAtOnce is how many networks can be added at once.
	maxAtOnce = 250
)

// wasSetUp is an SQL condition: an administrator has set the device d up, whoever looks after it since.
var wasSetUp = mayuse.SetUp("d")

// setUpIn is an SQL condition: d was set up in the network m, and is read there with one of its logins, or was.
func setUpIn(m string) string {
	return `d.org_id = ` + m + `.org_id AND d.address_space_id = ` + m + `.address_space_id AND d.address <<= ` + m + `.cidr AND d.same_as IS NULL AND d.out_of_service_at IS NULL AND ` + wasSetUp + `
		AND EXISTS (SELECT 1 FROM infrastructure_snmp i JOIN all_logins l ON l.org_id = i.org_id AND l.login_id = i.login_id WHERE i.org_id = d.org_id AND i.infrastructure_device_id = d.infrastructure_device_id AND l.management_network_id = ` + m + `.management_network_id)`
}

// reason is gear that was set up by hand, and that's read.
type reason struct {
	id, name, space, eye, login, version, typ string
	encrypted                                 bool
	at                                        netip.Addr
	known                                     *netip.Prefix // the narrowest range that it's in
	network                                   string        // the one with its address, or ""
	alone, byItself                           bool
	// keeps says that it's no reason for anything new, and that its network keeps the login and the eye that it's read with. So it is for what was only
	// found there, for a switch that's off, also if Panoptes took it out of service, and for one that hasn't answered to its new login yet: login
	// and version are already the new ones then.
	keeps bool
	found bool // nobody has set it up
}

// sendsV2C is an SQL expression: since when, if the network m has a login with SNMPv2c, that's sent there by itself. $2 is now. Whether it is
// at all is up to sends_v2c.
const sendsV2C = `CASE WHEN EXISTS (SELECT 1 FROM management_network_logins l JOIN snmp_logins x USING (org_id, login_id)
	WHERE l.org_id = m.org_id AND l.management_network_id = m.management_network_id AND x.version = 'v2c') THEN $2::timestamptz END`

// restoredLately says whether a backup was restored within the last hour.
func (t *tender) restoredLately(ctx context.Context) (is bool, err error) {
	if t.round != nil && t.round.lately != nil {
		return *t.round.lately, nil
	}
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM restores WHERE org_id = $1 AND restored_at > $2)`, t.org, t.at.Add(-afterRestore)).Scan(&is); err != nil {
		return false, fmt.Errorf("looking whether a backup was restored: %w", err)
	}
	if t.round != nil {
		t.round.lately = &is
	}
	return is, nil
}

// goOn has networks go on where a restore has ended that. Those that somebody has left alone stay so, and those that wait for a press, too. So do those
// whose login or eye is another one since the backup: what the backup has isn't for new gear any more.
func (t *tender) goOn(ctx context.Context) error {
	return t.exec(ctx, "going on after a restore", `UPDATE management_networks m SET reads_since = coalesce(m.reads_since, $2), v2c_sent_by_itself_since = coalesce(m.v2c_sent_by_itself_since, CASE WHEN m.sends_v2c THEN `+sendsV2C+` END)
		WHERE m.org_id = $1 AND m.goes_on AND m.left_alone_at IS NULL AND m.outdated = '' AND m.reads_since IS NULL`, t.at)
}

// makeNetworks makes the networks where gear was set up by hand, and has them look after it.
func (t *tender) makeNetworks(ctx context.Context) error {
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id, d.name, d.address, d.address_space_id, coalesce(d.poller_eye_id, d.last_poller_eye_id), s.version, coalesce(CASE WHEN s.login_copy = s.credentials THEN s.login_id END, ''),
			(SELECT r.cidr FROM ranges r WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.cidr >>= d.address ORDER BY masklen(r.cidr) DESC LIMIT 1),
			coalesce(m.management_network_id, ''), m.left_alone_at IS NOT NULL, coalesce(m.by_itself, false), coalesce(y.network_type, y.type, ''), s.version = 'v3' AND s.priv_protocol NOT IN ('','none'), NOT `+wasSetUp+` OR d.retired_after IS NOT NULL OR s.login_change_id IS NOT NULL OR s.withheld <> '' OR NOT `+mayuse.ReadWell+`, NOT `+wasSetUp+`
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			LEFT JOIN device_types y ON y.org_id = d.org_id AND y.device_id = coalesce(d.device_id, (SELECT b.device_id FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND NOT b.contested LIMIT 1))
            LEFT JOIN management_networks m ON m.org_id = d.org_id AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address
		WHERE d.org_id = $1 AND NOT d.network_withdrawn AND coalesce(d.poller_eye_id, d.last_poller_eye_id) IS NOT NULL AND d.same_as IS NULL AND (d.out_of_service_at IS NULL OR d.retired_after IS NOT NULL) AND d.displaced_at IS NULL AND family(d.address) = 4 AND s.port = $2 AND NOT s.withheld = ANY ($3)
			-- A login that something has turned down isn't kept for that. What Panoptes took out of service itself was silent, and comes back with it.
			AND (s.login_change_id IS NOT NULL OR d.retired_after IS NOT NULL OR `+mayuse.NotTurnedDown+`)
			AND `+mayuse.NotDeleted+`
		ORDER BY d.address, d.infrastructure_device_id`, t.org, mayuse.Port, []string{string(mayuse.Excluded), string(mayuse.LeftAlone), string(mayuse.Deleted)})
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r reason, err error) {
		err = row.Scan(&r.id, &r.name, &r.at, &r.space, &r.eye, &r.version, &r.login, &r.known, &r.network, &r.alone, &r.byItself, &r.typ, &r.encrypted, &r.keeps, &r.found)
		r.at = r.at.Unmap()
		return r, err
	})
	if err != nil {
		return fmt.Errorf("looking for gear that was set up by hand: %w", err)
	}
	// Nobody has said anything about a network that's in none of the ranges, so nobody looks for anything there. And a login
	// that doesn't even work there is no reason to send it anywhere else.
	all = slices.DeleteFunc(all, func(r reason) bool {
		if r.alone || r.network != "" && !r.byItself || r.keeps && (r.network == "" || r.login == "") {
			return true
		}
		return !r.found && (r.known == nil || r.typ != "" && gearTypes[r.typ] == "")
	})
	if err := t.shareLogins(ctx, all); err != nil {
		return err
	}
	// Group by the existing network. A change to one device must not leave the
	// previous set of readers in place, or add a reader from a different range.
	groups := map[string][]reason{}
	for _, r := range all {
		if r.login != "" {
			groups[r.network] = append(groups[r.network], r)
		}
	}
	var fresh []reason
	for _, id := range slices.Sorted(maps.Keys(groups)) {
		if id == "" {
			continue
		}
		old, err := getManagementNetwork(ctx, t.tx, t.org, id)
		if err != nil {
			return err
		}
		m, err := checkManagementNetwork(old.GetSettings())
		if err != nil {
			return err
		}
		group := groups[id]
		// Retain the old identity for the first smaller range. Each other
		// part has to qualify in its own right.
		for _, r := range group {
			if r.found {
				continue
			}
			if p := r.rangeForGear(); p.Bits() > m.cidr.Bits() && m.cidr.Contains(p.Addr()) {
				m.cidr = p
				break
			}
		}
		var keep []reason
		for _, r := range group {
			if !m.cidr.Contains(r.at) {
				if !r.keeps {
					fresh = append(fresh, r)
				}
				continue
			}
			keep = append(keep, r)
		}
		if err := t.follow(ctx, old, m, keep); err != nil {
			return err
		}
	}
	fresh = append(fresh, groups[""]...)
	slices.SortStableFunc(fresh, encryptedFirst)
	for _, r := range fresh {
		if err := t.alone(ctx, "making a network because of gear", r.id, func(ctx context.Context) error { return t.networkFor(ctx, r) }); err != nil {
			return err
		}
	}
	return t.lookAfter(ctx)
}

// shareLogins makes a login of what each of them is read with, if it's its own. Those with the same share one, and nothing changes about how
// they're read.
func (t *tender) shareLogins(ctx context.Context, all []reason) error {
	if !slices.ContainsFunc(all, func(r reason) bool { return r.login == "" }) {
		return nil
	}
	devices, err := loginDevices(ctx, t.tx, t.org)
	if err != nil {
		return err
	}
	logins, err := listLogins(ctx, t.tx, t.org, "", nil)
	if err != nil {
		return err
	}
	// Anybody with a session can make a login, and it takes the password to put one to use. So one that nothing takes yet isn't compared, or a
	// stolen session could try out one after the other, and see here which one a device has.
	rows, _ := t.tx.Query(ctx, `SELECT login_id FROM infrastructure_snmp WHERE org_id = $1 AND login_copy = credentials UNION SELECT login_id FROM management_network_logins WHERE org_id = $1`, t.org)
	used, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("reading which logins are in use: %w", err)
	}
	known, names := map[string]string{}, map[string]bool{}
	for _, l := range logins {
		names[strings.ToLower(l.GetName())] = true
		if !slices.Contains(used, l.GetLoginId()) {
			continue
		}
		if c, err := t.access.OpenLogin(l.sealed, t.org, l.GetLoginId()); err == nil {
			if key, err := spelled(c); err == nil && known[key] == "" {
				known[key] = l.GetLoginId()
			}
		}
	}
	for i := range all {
		if all[i].login != "" {
			continue
		}
		at := slices.IndexFunc(devices, func(d loginDevice) bool { return d.GetInfrastructureDeviceId() == all[i].id })
		if at < 0 {
			continue
		}
		d := devices[at]
		c, err := t.access.OpenCredentials(d.sealed, t.org, all[i].id)
		if err != nil {
			continue
		}
		key, err := spelled(c)
		if err != nil {
			continue
		}
		id := known[key]
		if id == "" {
			name := "Network gear"
			for n := 2; names[strings.ToLower(name)]; n++ {
				name = fmt.Sprintf("Network gear %d", n)
			}
			id = db.NewID()
			if _, err := t.saveLogin(ctx, t.tx, t.org, id, name, &access{credentials: c, version: d.access.GetVersion(), username: d.access.GetUsername(), auth: d.access.GetAuthProtocol(), priv: d.access.GetPrivProtocol()}); err != nil {
				return err
			}
			if err := t.logged(ctx, logged{"snmp_login.created", id, name, compare(nil, facts{"name": name, "snmp": d.access.GetVersion(), "switches": listOf{all[i].id}})}); err != nil {
				return err
			}
			known[key], names[strings.ToLower(name)] = id, true
		}
		if err := t.exec(ctx, "sharing a login", `UPDATE infrastructure_snmp SET login_id = $3, login_copy = credentials WHERE org_id = $1 AND infrastructure_device_id = $2`, all[i].id, id); err != nil {
			return err
		}
		all[i].login = id
	}
	return nil
}

func encryptedFirst(a, b reason) int {
	if a.encrypted == b.encrypted {
		return 0
	}
	if a.encrypted {
		return -1
	}
	return 1
}

func (r reason) rangeForGear() netip.Prefix {
	if r.known.Bits() >= narrowest {
		return r.known.Masked()
	}
	return netip.PrefixFrom(r.at, partAround).Masked()
}

// follow replaces the permissions derived from manual devices as one set.
// A disabled community string stays disabled when only another setting changes.
// What was found there adds nothing, but it keeps the login and the eye that it's read with, whatever becomes of the switch that they came from.
// Otherwise, tidying up an old entry would stop what works.
func (t *tender) follow(ctx context.Context, old *apiv1.ManagementNetwork, m managementNetwork, group []reason) error {
	id, was := old.GetManagementNetworkId(), old.GetSettings()
	m.logins, m.eyes, m.sendsV2C = nil, nil, false
	// Those that it has stay in their order, or it would be another one each time a switch goes off.
	place := func(r reason) int {
		if at := slices.Index(was.GetLoginIds(), r.login); at >= 0 {
			return at
		}
		return len(was.GetLoginIds())
	}
	slices.SortStableFunc(group, func(a, b reason) int { return cmp.Or(encryptedFirst(a, b), place(a)-place(b)) })
	for _, r := range group {
		if r.keeps && (!slices.Contains(was.GetLoginIds(), r.login) || !slices.Contains(was.GetEyeIds(), r.eye)) {
			continue
		}
		if !slices.Contains(m.eyes, r.eye) && len(m.eyes) >= maxManagementEyes {
			continue
		}
		if !slices.Contains(m.logins, r.login) {
			if len(m.logins) >= maxManagementLogins {
				continue
			}
			m.logins = append(m.logins, r.login)
		}
		if !slices.Contains(m.eyes, r.eye) {
			m.eyes = append(m.eyes, r.eye)
		}
		if r.version == "v2c" && (old.GetSendsV2C() || !slices.Contains(was.GetLoginIds(), r.login)) {
			m.sendsV2C = true
		}
	}
	slices.Sort(m.eyes)
	if len(m.logins) == 0 || len(m.eyes) == 0 || was.GetCidr() == m.cidr.String() && slices.Equal(was.GetLoginIds(), m.logins) && slices.Equal(was.GetEyeIds(), m.eyes) && m.sendsV2C == old.GetSendsV2C() {
		return nil
	}
	if err := m.place(ctx, t.tx, t.org, id); err != nil {
		return err
	}
	if _, err := giveBack(ctx, t.tx, t.org, id, &m, false); err != nil {
		return err
	}
	if err := m.save(ctx, t.tx, t.org, id, m.opens(old), t.at); err != nil {
		return err
	}
	now, err := getManagementNetwork(ctx, t.tx, t.org, id)
	if err != nil {
		return err
	}
	for _, eye := range append(slices.Clone(was.GetEyeIds()), m.eyes...) {
		t.eyes[eye] = true
	}
	return t.logged(ctx, logged{"management_network.changed", id, was.GetCidr(), compare(managementFacts(old), managementFacts(now))})
}

// networkFor makes the network that a device is a reason for, or gives its login and its eye to the one that's there.
func (t *tender) networkFor(ctx context.Context, r reason) error {
	// One before it in this round can have made it.
	var id string
	err := t.tx.QueryRow(ctx, `SELECT management_network_id FROM management_networks WHERE org_id = $1 AND address_space_id = $2 AND cidr >>= $3::inet`, t.org, r.space, r.at).Scan(&id)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return t.makeNetwork(ctx, r)
	case err != nil:
		return fmt.Errorf("looking for the network of a device: %w", err)
	}
	old, err := getManagementNetwork(ctx, t.tx, t.org, id)
	if err != nil {
		return err
	}
	set := old.GetSettings()
	v2c := old.GetSendsV2C() || r.version == "v2c" && !slices.Contains(set.GetLoginIds(), r.login)
	if slices.Contains(set.GetLoginIds(), r.login) && slices.Contains(set.GetEyeIds(), r.eye) && v2c == old.GetSendsV2C() {
		return nil
	}
	m, err := checkManagementNetwork(set)
	if err != nil {
		return err
	}
	if m.sendsV2C = v2c; !slices.Contains(m.logins, r.login) {
		if len(m.logins) >= maxManagementLogins {
			return nil
		}
		m.logins = append(slices.Clone(m.logins), r.login)
	}
	if !slices.Contains(m.eyes, r.eye) {
		if len(m.eyes) >= maxManagementEyes {
			return nil
		}
		m.eyes = append(m.eyes, r.eye)
	}
	if err := m.place(ctx, t.tx, t.org, id); err != nil {
		return t.notThere(ctx, r, err)
	}
	if err := m.save(ctx, t.tx, t.org, id, true, t.at); err != nil {
		return err
	}
	is, err := getManagementNetwork(ctx, t.tx, t.org, id)
	if err != nil {
		return err
	}
	for _, eye := range is.GetSettings().GetEyeIds() {
		t.eyes[eye] = true
	}
	return t.logged(ctx, logged{"management_network.changed", id, set.GetCidr(), compare(managementFacts(old), managementFacts(is))})
}

func (t *tender) makeNetwork(ctx context.Context, r reason) error {
	if r.known == nil {
		return nil
	}
	near, err := r.at.Prefix(partAround)
	if err != nil {
		return fmt.Errorf("the network around %s: %w", r.at, err)
	}
	places := []netip.Prefix{near}
	if r.known.Bits() >= narrowest {
		places = []netip.Prefix{r.known.Masked()}
		if r.known.Bits() < partAround { // if that would overlap with one that's there
			places = append(places, near)
		}
	}
	var refused error
	for _, cidr := range places {
		m := managementNetwork{space: r.space, cidr: cidr, logins: []string{r.login}, eyes: []string{r.eye}, sendsV2C: r.version == "v2c"}
		if refused = m.place(ctx, t.tx, t.org, ""); refused != nil {
			if connect.CodeOf(refused) == connect.CodeUnknown {
				return refused // that's no refusal, but something that went wrong
			}
			continue
		}
		id := db.NewID()
		if err := m.begin(ctx, t.tx, t.org, id, true, t.at); err != nil {
			return err
		}
		is, err := getManagementNetwork(ctx, t.tx, t.org, id)
		if err != nil {
			return err
		}
		t.eyes[r.eye] = true
		return t.logged(ctx, logged{"management_network.added_by_itself", id, is.GetSettings().GetCidr(), compare(nil, managementFacts(is))})
	}
	return t.notThere(ctx, r, refused)
}

// notThere is for a network that can't be there, such as because it would overlap with another one. The device is read as before.
func (t *tender) notThere(ctx context.Context, r reason, why error) error {
	if connect.CodeOf(why) == connect.CodeUnknown {
		return why
	}
	t.log.DebugContext(ctx, "no gear is looked for around a device that was set up by hand", "infrastructure_device", r.id, "why", why)
	return nil
}

// begin saves a network that nobody has to press for.
func (m *managementNetwork) begin(ctx context.Context, tx pgx.Tx, orgID, id string, byItself bool, now time.Time) error {
	if err := m.save(ctx, tx, orgID, id, true, now); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE management_networks SET goes_on = true, reads_since = $3, by_itself = $4, left_alone_at = NULL WHERE org_id = $1 AND management_network_id = $2`, orgID, id, now, byItself); err != nil {
		return fmt.Errorf("beginning to look for gear: %w", err)
	}
	// These addresses can have been in another network, and somebody can have left one of them out there. By its MAC address, that holds in each
	// network. Where nobody sees one, it's up to the address.
	if _, err := tx.Exec(ctx, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, engine_id, wanted, despite, chosen_at, chosen_by)
		SELECT DISTINCT ON (c.about) c.org_id, $2, c.about, c.ip, c.engine_id, c.wanted, c.despite, c.chosen_at, c.chosen_by FROM gear_choices c JOIN management_networks m USING (org_id, management_network_id)
		WHERE c.org_id = $1 AND m.address_space_id = $3 AND c.ip <<= $4::cidr AND c.mac IS NULL AND c.wanted = 'leave' ORDER BY c.about, c.chosen_at DESC ON CONFLICT DO NOTHING`, orgID, id, m.space, m.cidr); err != nil {
		return fmt.Errorf("taking along what's left out: %w", err)
	}
	// So has what was tried there. Without that, whoever has refused a login would get it once more.
	if _, err := tx.Exec(ctx, `UPDATE gear_tries x SET management_network_id = $2 FROM management_networks m WHERE x.org_id = $1 AND x.state <> 'trying' AND x.address_space_id = $3 AND x.ip <<= $4::cidr AND x.management_network_id <> $2
		AND m.org_id = $1 AND m.management_network_id = x.management_network_id AND NOT m.cidr >>= x.ip`, orgID, id, m.space, m.cidr); err != nil {
		return fmt.Errorf("taking along what was tried: %w", err)
	}
	return nil
}

// lookAfter has the networks look after what was set up by hand in them, once for each change of the network. Its own login goes on until the
// network's has worked, and if that doesn't, nothing changes.
func (t *tender) lookAfter(ctx context.Context) error {
	return t.exec(ctx, "having networks look after gear", `UPDATE infrastructure_devices d SET hand_over_at = $2 FROM management_networks m, infrastructure_snmp s
		WHERE d.org_id = $1 AND m.org_id = $1 AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address AND m.goes_on AND m.left_alone_at IS NULL AND NOT d.by_network AND NOT d.network_withdrawn
			AND s.org_id = $1 AND s.infrastructure_device_id = d.infrastructure_device_id AND s.login_change_id IS NULL AND s.version = 'v3' AND s.priv_protocol NOT IN ('', 'none') AND s.port = $3 AND d.poller_eye_id IS NOT NULL AND d.out_of_service_at IS NULL AND d.displaced_at IS NULL
			AND EXISTS (SELECT 1 FROM management_network_logins l WHERE l.org_id = $1 AND l.management_network_id = m.management_network_id AND l.login_id = s.login_id)
			AND m.reads_since < $2 AND coalesce(m.widened_at, 'epoch') < $2 AND (d.hand_over_at IS NULL OR d.hand_over_at <= coalesce(m.widened_at, 'epoch'))`, t.at, mayuse.Port)
}

// AddManagementNetworks implements the service.
func (s infrastructureService) AddManagementNetworks(ctx context.Context, req *connect.Request[apiv1.AddManagementNetworksRequest]) (*connect.Response[apiv1.AddManagementNetworksResponse], error) {
	who, login := caller(ctx), req.Msg.GetLoginId()
	switch n := len(req.Msg.GetNetworks()); {
	case n == 0:
		return nil, refuse(connect.CodeInvalidArgument, "choose the networks that the login is for")
	case n > maxAtOnce:
		return nil, refuse(connect.CodeInvalidArgument, "that's more than %d networks at once", maxAtOnce)
	}
	var name string
	var a *access
	if login == "" {
		var err error
		if name, err = checkSettingName(req.Msg.GetNewLogin().GetName()); err != nil {
			return nil, err
		}
		if a, err = checkLogin(req.Msg.GetNewLogin().GetAccess()); err != nil {
			return nil, err
		}
		if a == nil {
			return nil, refuse(connect.CodeInvalidArgument, "a login needs an SNMPv3 user, or a community string")
		}
	}
	resp := &apiv1.AddManagementNetworksResponse{}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		resp.Networks = nil // it can be the second try
		if err := s.asksIf(ctx, true, openingManagement); err != nil {
			return err
		}
		id := login
		if a != nil {
			id = db.NewID()
			if _, err := s.saveLogin(ctx, tx, who.orgID, id, name, a); err != nil {
				return err
			}
			made, err := s.getLogin(ctx, tx, who.orgID, id)
			if err != nil {
				return err
			}
			if err := s.record(ctx, tx, logged{"snmp_login.created", id, name, compare(nil, loginFacts(made))}); err != nil {
				return err
			}
		}
		var version string
		if err := tx.QueryRow(ctx, `SELECT version FROM snmp_logins WHERE org_id = $1 AND login_id = $2`, who.orgID, id).Scan(&version); errors.Is(err, pgx.ErrNoRows) {
			return errNoSuchLogin
		} else if err != nil {
			return fmt.Errorf("reading a login: %w", err)
		}
		p, err := loadPlan(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		approved, err := approvedEyes(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		eyes := map[string]bool{}
		for _, n := range req.Msg.GetNetworks() {
			eye, space, err := eyeFor(ctx, tx, who.orgID, n, p, approved)
			if err != nil {
				return err
			}
			m, err := checkManagementNetwork(&apiv1.ManagementNetworkSettings{Cidr: n.GetCidr(), AddressSpaceId: space, LoginIds: []string{id}, EyeIds: []string{eye}, ReadV2CByItself: version == "v2c"})
			if err != nil {
				return err
			}
			network := db.NewID()
			if err := m.placeIn(ctx, tx, who.orgID, network, p); err != nil {
				return err
			}
			if err := m.begin(ctx, tx, who.orgID, network, false, s.now()); err != nil {
				return err
			}
			is, err := getManagementNetwork(ctx, tx, who.orgID, network)
			if err != nil {
				return err
			}
			if err := s.record(ctx, tx, logged{"management_network.added", network, is.GetSettings().GetCidr(), compare(nil, managementFacts(is))}); err != nil {
				return err
			}
			resp.Networks, eyes[eye] = append(resp.Networks, is), true
		}
		return s.tellEyes(ctx, tx, who.orgID, slices.Sorted(maps.Keys(eyes))...)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added management networks", "networks", len(resp.GetNetworks()), "by", who.id)
	return connect.NewResponse(resp), nil
}

// eyeFor chooses who reads gear in a network: an eye that's in it, or else one that gets there. One is enough, so that the login is on as few
// computers as possible.
func eyeFor(ctx context.Context, tx pgx.Tx, orgID string, n *apiv1.AddManagementNetworksRequest_Network, p *plan, in []string) (eye, space string, err error) {
	cidr, err := netip.ParsePrefix(strings.TrimSpace(n.GetCidr()))
	if err != nil {
		return "", "", refuse(connect.CodeInvalidArgument, "%q isn't a network, such as 192.0.2.0/24", n.GetCidr())
	}
	if space = n.GetAddressSpaceId(); space == "" {
		if err := tx.QueryRow(ctx, `SELECT address_space_id FROM sites WHERE org_id = $1 ORDER BY created_at, site_id LIMIT 1`, orgID).Scan(&space); err != nil {
			return "", "", fmt.Errorf("looking up the first site: %w", err)
		}
	}
	spaceName, err := getSpace(ctx, tx, orgID, space)
	if err != nil {
		return "", "", err
	}
	why, routed := "there's no eye that somebody has let in", ""
	for _, id := range in {
		if not := p.unreadableIn(id, cidr, space, spaceName.GetName()); not != "" {
			why = not
			continue
		}
		if slices.ContainsFunc(p.ranges, func(r planRange) bool { return r.attached && r.eye == id && r.space == space && r.cidr.Overlaps(cidr) }) {
			return id, space, nil
		}
		// One that has the network as a range behind a router gets there, and of the others nobody knows.
		if routed == "" && slices.ContainsFunc(p.ranges, func(r planRange) bool { return !r.attached && r.eye == id && r.space == space && r.cidr.Overlaps(cidr) }) {
			routed = id
		}
		if eye == "" {
			eye = id
		}
	}
	if routed != "" {
		eye = routed
	}
	if eye == "" {
		return "", "", refuse(connect.CodeInvalidArgument, "no eye can read gear in %s: %s", cidr, why)
	}
	return eye, space, nil
}

// lookingAgain is what somebody does who has to confirm who they are for it.
const lookingAgain = "having gear looked for in a network again"

// LeaveManagementNetworkAlone implements the service.
func (s infrastructureService) LeaveManagementNetworkAlone(ctx context.Context, req *connect.Request[apiv1.LeaveManagementNetworkAloneRequest]) (*connect.Response[apiv1.LeaveManagementNetworkAloneResponse], error) {
	who, id, alone := caller(ctx), req.Msg.GetManagementNetworkId(), req.Msg.GetAlone()
	resp := &apiv1.LeaveManagementNetworkAloneResponse{}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getManagementNetwork(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		stopped := old.GetLeftAloneAt() != nil
		unchanged := alone && stopped || !alone && !stopped && old.GetGoesOn()
		if err := s.asksIf(ctx, !alone && !unchanged, lookingAgain); err != nil {
			return err
		}
		if unchanged {
			resp.Network = old
			leaveOut(ctx)
			return nil
		}
		if !alone && (len(old.GetSettings().GetLoginIds()) == 0 || len(old.GetSettings().GetEyeIds()) == 0) {
			return refuse(connect.CodeFailedPrecondition, "edit the network to choose a login and an eye first")
		}
		if err := lockSwitches(ctx, tx, who.orgID); err != nil {
			return err
		}
		action, eyes, instead := "management_network.looked_at_again", old.GetSettings().GetEyeIds(), []string(nil)
		if alone {
			action = "management_network.left_alone"
			// Withdrawn, so that not even a deletion by an older version has the network made again.
			if _, err := giveBack(ctx, tx, who.orgID, id, nil, true); err != nil {
				return err
			}
			if err := pauseNetwork(ctx, tx, who.orgID, id, s.now()); err != nil {
				return err
			}
		} else {
			if eyes, err = s.stillReaders(ctx, tx, who.orgID, old); err != nil {
				return err
			}
			// What somebody has entered in an older version meanwhile goes, and the log says so.
			rows, _ := tx.Query(ctx, `SELECT login_id FROM management_network_logins WHERE org_id = $1 AND management_network_id = $2 AND login_id <> ALL ($3) ORDER BY login_id`, who.orgID, id, old.GetSettings().GetLoginIds())
			if instead, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
				return fmt.Errorf("looking which logins somebody has entered: %w", err)
			}
			if err := resumeNetwork(ctx, tx, who.orgID, id, eyes, s.now()); err != nil {
				return err
			}
		}
		if resp.Network, err = getManagementNetwork(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if err := s.tellEyes(ctx, tx, who.orgID, append(slices.Clone(old.GetSettings().GetEyeIds()), eyes...)...); err != nil {
			return err
		}
		var changes map[string]any
		if before := old.GetSettings(); !slices.Equal(before.GetEyeIds(), eyes) || len(instead) > 0 {
			changes = compare(facts{"eyes": listOf(before.GetEyeIds()), "logins": listOf(append(slices.Clone(before.GetLoginIds()), instead...))}, facts{"eyes": listOf(eyes), "logins": listOf(before.GetLoginIds())})
		}
		return s.record(ctx, tx, logged{action, id, old.GetSettings().GetCidr(), changes})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "a management network is left alone, or not any more", "management_network", id, "alone", alone, "by", who.id)
	return connect.NewResponse(resp), nil
}

// giveBack keeps a manually configured device working with its current login when
// its network no longer covers its address, eye or login. A deliberate edit must
// not immediately create another network around the addresses it removed.
func giveBack(ctx context.Context, tx pgx.Tx, org, id string, next *managementNetwork, edited bool) (bool, error) {
	if next == nil {
		next = &managementNetwork{}
	}
	tag, err := tx.Exec(ctx, `UPDATE infrastructure_devices d SET by_network = false, was_by_hand = false, hand_over_at = NULL,
        network_withdrawn = network_withdrawn OR $7
        FROM management_networks m
        WHERE m.org_id = $1 AND m.management_network_id = $2 AND d.org_id = $1 AND d.address_space_id = m.address_space_id
        AND d.address <<= m.cidr AND `+wasSetUp+`
        AND NOT ($3::text <> '' AND d.address_space_id = $3 AND d.address <<= $4::cidr AND coalesce(d.poller_eye_id = ANY($5::text[]),false)
          AND EXISTS (SELECT 1 FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id AND s.login_id = ANY($6::text[])))`,
		org, id, next.space, next.cidr, next.eyes, next.logins, edited)
	if err != nil {
		return false, fmt.Errorf("returning manually configured devices: %w", err)
	}
	return tag.RowsAffected() != 0, nil
}

// pauseNetwork removes the associations that the previous version uses to authorize
// a read. Only an explicit resume may put them back, including after a rollback.
func pauseNetwork(ctx context.Context, tx pgx.Tx, org, id string, at time.Time) error {
	for _, sql := range []string{
		`WITH stopped AS (DELETE FROM management_network_logins WHERE org_id = $1 AND management_network_id = $2 RETURNING *)
         INSERT INTO paused_network_logins SELECT * FROM stopped`,
		`WITH stopped AS (DELETE FROM management_network_eyes WHERE org_id = $1 AND management_network_id = $2 RETURNING *)
         INSERT INTO paused_network_eyes SELECT * FROM stopped`,
	} {
		if _, err := tx.Exec(ctx, sql, org, id); err != nil {
			return fmt.Errorf("setting aside a network's readers: %w", err)
		}
	}
	for _, sql := range []string{
		`UPDATE management_networks SET left_alone_at = coalesce(left_alone_at,$3), asks = false, reads_since = NULL, v2c_sent_by_itself_since = NULL WHERE org_id = $1 AND management_network_id = $2`,
		`UPDATE gear_tries SET state = 'dropped', why = 'somebody has left the network alone', ended_at = $3, put_away = true WHERE org_id = $1 AND management_network_id = $2 AND state = 'trying'`,
	} {
		if _, err := tx.Exec(ctx, sql, org, id, at); err != nil {
			return fmt.Errorf("leaving a network alone: %w", err)
		}
	}
	return nil
}

// stillReaders are the eyes of a network that's looked at again that can still read there. While it was left alone, one can have been shut out or
// moved, and nothing has checked that. If none is left, it's chosen as for a network that's added: whoever asks for this has given the password.
func (s infrastructureService) stillReaders(ctx context.Context, tx pgx.Tx, org string, old *apiv1.ManagementNetwork) ([]string, error) {
	set := old.GetSettings()
	m, err := checkManagementNetwork(set)
	if err != nil {
		return nil, err
	}
	p, err := loadPlan(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	approved, err := approvedEyes(ctx, tx, org)
	if err != nil {
		return nil, err
	}
	eyes := slices.DeleteFunc(slices.Clone(set.GetEyeIds()), func(id string) bool {
		return !slices.Contains(approved, id) || p.unreadableIn(id, m.cidr, m.space, old.GetAddressSpace().GetName()) != ""
	})
	if len(eyes) == 0 {
		eye, _, err := eyeFor(ctx, tx, org, &apiv1.AddManagementNetworksRequest_Network{Cidr: set.GetCidr(), AddressSpaceId: set.GetAddressSpaceId()}, p, approved)
		if err != nil {
			return nil, err
		}
		eyes = []string{eye}
	}
	m.eyes, m.sendsV2C = eyes, false
	return eyes, m.placeIn(ctx, tx, org, old.GetManagementNetworkId(), p)
}

// approvedEyes are those that somebody has let in.
func approvedEyes(ctx context.Context, tx pgx.Tx, org string) ([]string, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT eye_id COLLATE "C" FROM eye_keys WHERE org_id = $1 AND revoked_at IS NULL AND approved ORDER BY 1`, org)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("looking which eyes there are: %w", err)
	}
	return ids, nil
}

func resumeNetwork(ctx context.Context, tx pgx.Tx, org, id string, eyes []string, at time.Time) error {
	// An older version shows it without a login and an eye, and somebody can have entered some there. This goes on with what it had, which is also
	// what the page shows. Otherwise, a community string could be sent by itself that nobody has asked for.
	for _, sql := range []string{
		`DELETE FROM management_network_logins l WHERE org_id = $1 AND management_network_id = $2 AND EXISTS (SELECT 1 FROM paused_network_logins p WHERE p.org_id = $1 AND p.management_network_id = $2)`,
		`INSERT INTO management_network_logins SELECT * FROM paused_network_logins WHERE org_id = $1 AND management_network_id = $2`,
		`DELETE FROM paused_network_logins WHERE org_id = $1 AND management_network_id = $2`,
		`DELETE FROM paused_network_eyes WHERE org_id = $1 AND management_network_id = $2`,
		`DELETE FROM management_network_eyes WHERE org_id = $1 AND management_network_id = $2`,
		`UPDATE infrastructure_devices d SET network_withdrawn = false FROM management_networks m WHERE m.org_id = $1 AND m.management_network_id = $2 AND d.org_id = $1 AND d.address_space_id = m.address_space_id AND d.address <<= m.cidr`,
	} {
		if _, err := tx.Exec(ctx, sql, org, id); err != nil {
			return fmt.Errorf("restoring a network's readers: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) SELECT $1, $2, e FROM unnest($3::text[]) e`, org, id, eyes); err != nil {
		return fmt.Errorf("restoring a network's readers: %w", err)
	}
	// One that Panoptes has made goes by what's set up by hand there: which eye uses which login. Without anything like that for the eyes that it has now, it's one like any
	// other from now on, or nothing new would ever get a login. Somebody has said so now, with the password.
	//
	// One that was left alone goes on as it was, also without its community string. One that never began has nothing to go by, so all of its
	// logins count, as for one that's added. That's not so after a restore: it has begun, and only waits because of an old login.
	// Whoever has it go on then has seen that, so it doesn't wait for one of its switches either.
	if _, err := tx.Exec(ctx, `UPDATE management_networks m SET left_alone_at = NULL, outdated_logins = '{}', outdated_eyes = '{}', asks = true, goes_on = true, by_itself = m.by_itself AND m.outdated = '' AND EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = m.org_id AND d.address_space_id = m.address_space_id AND d.address <<= m.cidr AND `+wasSetUp+` AND d.poller_eye_id = ANY ($4) AND d.same_as IS NULL AND d.out_of_service_at IS NULL), reads_since = $2, widened_at = $2, sends_v2c = m.sends_v2c OR m.left_alone_at IS NULL AND NOT m.goes_on,
		v2c_sent_by_itself_since = CASE WHEN m.sends_v2c OR m.left_alone_at IS NULL AND NOT m.goes_on THEN `+sendsV2C+` END WHERE m.org_id = $1 AND m.management_network_id = $3`, org, at, id, eyes); err != nil {
		return fmt.Errorf("looking for gear again: %w", err)
	}
	return nil
}
