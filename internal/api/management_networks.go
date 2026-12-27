package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	// largestManagement is the largest management network, by the length of its prefix.
	largestManagement = 16
	// maxManagementLogins is how many logins a management network can have. A device that refuses all of them has been
	// asked as often, and may lock somebody out.
	maxManagementLogins = 5
	maxManagementEyes   = 50
)

var (
	errNoManagementNetwork = refuse(connect.CodeNotFound, "there's no such network with gear")
	// Not that it has changed: whoever then saves theirs anyway would be told the same again and again.
	errLeftAlone = refuse(connect.CodeFailedPrecondition, "somebody has left this network alone; have Panoptes look for gear here again first")
)

// managementNetwork is one, as somebody has entered it.
type managementNetwork struct {
	space, site  string
	cidr         netip.Prefix
	logins, eyes []string
	// sendsV2C says that its community string goes by itself to the gear that's found there.
	sendsV2C bool
}

func checkManagementNetwork(set *apiv1.ManagementNetworkSettings) (m managementNetwork, err error) {
	bad := func(format string, args ...any) (managementNetwork, error) {
		return m, refuse(connect.CodeInvalidArgument, format, args...)
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(set.GetCidr()))
	switch {
	case err != nil:
		return bad("%q isn't a network, such as 192.0.2.0/24", set.GetCidr())
	case !p.Addr().Is4():
		return bad("a network with gear is an IPv4 one, for now")
	case p.Bits() < largestManagement:
		return bad("%s is too large: a network with gear is a /%d at most, because each of its addresses is asked", p, largestManagement)
	}
	p = p.Masked() // as parseNetwork does
	if special := neverSwept(p); special != "" {
		return bad("%s has %s addresses, so no gear is managed there", p, special)
	}
	m = managementNetwork{space: set.GetAddressSpaceId(), site: set.GetSiteId(), cidr: p, logins: set.GetLoginIds(), eyes: slices.Clone(set.GetEyeIds()), sendsV2C: set.GetReadV2CByItself()}
	slices.Sort(m.eyes)
	switch {
	case len(m.logins) == 0:
		return bad("choose the login that gear there takes")
	case len(m.logins) > maxManagementLogins:
		return bad("a network with gear has %d logins at most, because each of them can be tried on a device", maxManagementLogins)
	case len(slices.Compact(slices.Sorted(slices.Values(m.logins)))) != len(m.logins):
		return bad("a login is there twice")
	case len(m.eyes) == 0:
		return bad("choose the eye that reads gear there")
	case len(m.eyes) > maxManagementEyes:
		return bad("a network with gear has %d eyes at most", maxManagementEyes)
	case len(slices.Compact(slices.Clone(m.eyes))) != len(m.eyes):
		return bad("an eye is there twice")
	}
	return m, nil
}

// place checks a management network against everything else, and fills in what was left out.
func (m *managementNetwork) place(ctx context.Context, tx pgx.Tx, orgID, id string) error {
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return err
	}
	return m.placeIn(ctx, tx, orgID, id, p)
}

// The plan cannot change while a batch is saved under the settings lock.
func (m *managementNetwork) placeIn(ctx context.Context, tx pgx.Tx, orgID, id string, p *plan) error {
	for _, eye := range m.eyes {
		if _, ok := p.eyes[eye]; !ok {
			return errNoSuchEye
		}
	}
	if m.site == "" {
		if err := tx.QueryRow(ctx, `SELECT site_id FROM eyes WHERE org_id = $1 AND eye_id = $2`, orgID, m.eyes[0]).Scan(&m.site); err != nil {
			return fmt.Errorf("looking up an eye's site: %w", err)
		}
	}
	site, err := getSite(ctx, tx, orgID, m.site)
	if err != nil {
		return err
	}
	m.space = or(m.space, site.GetAddressSpace().GetId())
	space, err := getSpace(ctx, tx, orgID, m.space)
	if err != nil {
		return err
	}
	for _, eye := range m.eyes {
		if why := p.unreadableIn(eye, m.cidr, m.space, space.GetName()); why != "" {
			return refuse(connect.CodeInvalidArgument, "%s", why)
		}
	}
	community := false
	for _, login := range m.logins {
		var version string
		err := tx.QueryRow(ctx, `SELECT version FROM snmp_logins WHERE org_id = $1 AND login_id = $2`, orgID, login).Scan(&version)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errNoSuchLogin
		case err != nil:
			return fmt.Errorf("reading a login: %w", err)
		case version == "v2c":
			community = true
		}
	}
	if m.sendsV2C && !community {
		return refuse(connect.CodeInvalidArgument, "there's no login with SNMPv2c among those of the network that could be sent by itself")
	}
	// One address is in one management network, or nobody could say which logins it takes.
	var other netip.Prefix
	err = tx.QueryRow(ctx, `SELECT cidr FROM management_networks WHERE org_id = $1 AND address_space_id = $2 AND cidr && $3::cidr AND management_network_id <> $4 ORDER BY cidr LIMIT 1`, orgID, m.space, m.cidr, id).Scan(&other)
	switch {
	case err == nil:
		return refuse(connect.CodeAlreadyExists, "%s overlaps with %s, which has been added already", m.cidr, other)
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("looking for other management networks: %w", err)
	}
	return nil
}

// opens reports whether a login can go somewhere with this that it couldn't go before: to another address, by another
// eye, or because another login does. If they're tried in another order, a device can get one that it wouldn't have got.
func (m *managementNetwork) opens(old *apiv1.ManagementNetwork) bool {
	if old == nil {
		return true
	}
	set := old.GetSettings()
	was, err := netip.ParsePrefix(set.GetCidr())
	more := func(is, was []string) bool {
		return slices.ContainsFunc(is, func(id string) bool { return !slices.Contains(was, id) })
	}
	return err != nil || m.space != set.GetAddressSpaceId() || m.cidr.Bits() < was.Bits() || !was.Contains(m.cidr.Addr()) ||
		!sameOrder(m.logins, set.GetLoginIds()) || more(m.eyes, set.GetEyeIds())
}

// replaces reports whether all that's new is another eye in the place of one that's gone: whoever has pressed has said that
// the network's logins may go to all that's gear in there, and that still holds. Nothing gets a login that wouldn't have.
func (m *managementNetwork) replaces(old *apiv1.ManagementNetwork) bool {
	if old == nil {
		return false
	}
	without := func(list, from []string) (n int) {
		for _, id := range list {
			if !slices.Contains(from, id) {
				n++
			}
		}
		return n
	}
	was, same := old.GetSettings().GetEyeIds(), *m
	same.eyes = was
	return !same.opens(old) && without(m.eyes, was) <= without(was, m.eyes)
}

// sameOrder reports whether some logins are among others, in the same order.
func sameOrder(some, all []string) bool {
	for _, id := range some {
		i := slices.Index(all, id)
		if i < 0 {
			return false
		}
		all = all[i+1:]
	}
	return true
}

// save writes it. opens says that a login can go somewhere with it that it couldn't go before.
func (m *managementNetwork) save(ctx context.Context, tx pgx.Tx, orgID, id string, opens bool, now time.Time) error {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, v2c_sent_by_itself_since, sends_v2c) VALUES ($1, $2, $3, $4, $5, true, CASE WHEN $8 THEN $7::timestamptz END, $8)
			-- If a login can go somewhere new, and it's one that waits for a press, somebody has to look at the list again before
			-- anything new is read. That holds for what somebody has pressed for before, too.
			ON CONFLICT (org_id, management_network_id) DO UPDATE SET address_space_id = EXCLUDED.address_space_id, cidr = EXCLUDED.cidr, site_id = EXCLUDED.site_id, v2c_by_itself = false, sends_v2c = $8,
				-- What a restore has marked as old only counts for as long as the network has it.
				outdated_logins = ARRAY(SELECT o FROM unnest(management_networks.outdated_logins) o WHERE o = ANY ($9::text[])), outdated_eyes = ARRAY(SELECT o FROM unnest(management_networks.outdated_eyes) o WHERE o = ANY ($10::text[])),
				v2c_sent_by_itself_since = CASE WHEN $8 AND NOT (management_networks.outdated_logins && $9 OR management_networks.outdated_eyes && $10) THEN coalesce(management_networks.v2c_sent_by_itself_since, $7::timestamptz) END,
				reads_since = CASE WHEN $6 AND NOT management_networks.goes_on THEN NULL ELSE management_networks.reads_since END, widened_at = CASE WHEN $6 THEN $7::timestamptz ELSE management_networks.widened_at END`,
			[]any{orgID, id, m.space, m.cidr, m.site, opens, now, m.sendsV2C, m.logins, m.eyes}},
		{`DELETE FROM management_network_logins WHERE org_id = $1 AND management_network_id = $2`, []any{orgID, id}},
		{`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) SELECT $1, $2, l.id, l.n - 1 FROM unnest($3::text[]) WITH ORDINALITY AS l (id, n)`, []any{orgID, id, m.logins}},
		{`DELETE FROM management_network_eyes WHERE org_id = $1 AND management_network_id = $2`, []any{orgID, id}},
		{`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) SELECT $1, $2, e FROM unnest($3::text[]) e`, []any{orgID, id, m.eyes}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("saving a management network: %w", err)
		}
	}
	return nil
}

// listManagementNetworks returns one, or all of them if id is empty.
func listManagementNetworks(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.ManagementNetwork, error) {
	rows, _ := q.Query(ctx, `
		-- An older version shows a network that's left alone without any, and somebody can have entered some there. What it had counts.
		WITH all_logins AS (SELECT * FROM paused_network_logins UNION ALL SELECT * FROM management_network_logins l WHERE NOT EXISTS (SELECT 1 FROM paused_network_logins p WHERE p.org_id = l.org_id AND p.management_network_id = l.management_network_id)),
             all_eyes AS (SELECT * FROM paused_network_eyes UNION ALL SELECT * FROM management_network_eyes e WHERE NOT EXISTS (SELECT 1 FROM paused_network_eyes p WHERE p.org_id = e.org_id AND p.management_network_id = e.management_network_id))
        SELECT m.management_network_id, m.cidr, a.address_space_id, a.name, s.site_id, s.name, m.asks, m.created_at, m.reads_since, m.asked_once_a_day, m.v2c_sent_by_itself_since IS NOT NULL, m.left_alone_at, m.goes_on AND m.outdated = '', m.sends_v2c, m.outdated,
			ARRAY(SELECT d.infrastructure_device_id FROM infrastructure_devices d WHERE m.by_itself AND `+setUpIn("m")+` ORDER BY lower(d.name), d.infrastructure_device_id),
			ARRAY(SELECT d.name FROM infrastructure_devices d WHERE m.by_itself AND `+setUpIn("m")+` ORDER BY lower(d.name), d.infrastructure_device_id),
			ARRAY(SELECT l.login_id FROM all_logins l WHERE l.org_id = $1 AND l.management_network_id = m.management_network_id ORDER BY l.place),
			ARRAY(SELECT x.name FROM all_logins l JOIN snmp_logins x USING (org_id, login_id) WHERE l.org_id = $1 AND l.management_network_id = m.management_network_id ORDER BY l.place),
			ARRAY(SELECT e.eye_id FROM all_eyes e WHERE e.org_id = $1 AND e.management_network_id = m.management_network_id ORDER BY e.eye_id COLLATE "C"),
			ARRAY(SELECT x.name FROM all_eyes e JOIN eyes x USING (org_id, eye_id) WHERE e.org_id = $1 AND e.management_network_id = m.management_network_id ORDER BY e.eye_id COLLATE "C")
		FROM management_networks m JOIN address_spaces a USING (org_id, address_space_id) JOIN sites s ON s.org_id = m.org_id AND s.site_id = m.site_id
		WHERE m.org_id = $1 AND ($2 = '' OR m.management_network_id = $2) ORDER BY a.name, m.cidr, m.management_network_id`, orgID, id)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.ManagementNetwork, error) {
		set := &apiv1.ManagementNetworkSettings{}
		m := &apiv1.ManagementNetwork{Settings: set, AddressSpace: &apiv1.Named{}, Site: &apiv1.Named{}}
		var cidr netip.Prefix
		var created time.Time
		var reads *time.Time
		var alone *time.Time
		var outdated string
		var logins, eyes, reasons, names []string
		if err := row.Scan(&m.ManagementNetworkId, &cidr, &m.AddressSpace.Id, &m.AddressSpace.Name, &m.Site.Id, &m.Site.Name, &m.Asks, &created, &reads, &m.AskedOnceADay, &set.ReadV2CByItself, &alone, &m.GoesOn, &m.SendsV2C, &outdated, &reasons, &names, &set.LoginIds, &logins, &set.EyeIds, &eyes); err != nil {
			return nil, err
		}
		set.Cidr, set.AddressSpaceId, set.SiteId, m.CreatedAt = cidr.String(), m.GetAddressSpace().GetId(), m.GetSite().GetId(), timestamp(&created)
		// Nobody has changed anything only because the hour after a restore is over.
		as := proto.CloneOf(set)
		as.ReadV2CByItself = m.GetSendsV2C()
		m.Revision = revisionOf(as)
		m.ReadsByItselfSince, m.LeftAloneAt = timestamp(reads), timestamp(alone)
		m.Outdated = map[string]apiv1.ManagementNetwork_Outdated{"login": apiv1.ManagementNetwork_OUTDATED_LOGIN, "eye": apiv1.ManagementNetwork_OUTDATED_EYE}[outdated]
		for i, name := range names {
			m.Because = append(m.Because, &apiv1.Named{Id: reasons[i], Name: name})
		}
		for i, name := range logins {
			m.Logins = append(m.Logins, &apiv1.Named{Id: set.GetLoginIds()[i], Name: name})
		}
		for i, name := range eyes {
			m.Eyes = append(m.Eyes, &apiv1.Named{Id: set.GetEyeIds()[i], Name: name})
		}
		return m, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing management networks: %w", err)
	}
	return list, nil
}

func getManagementNetwork(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.ManagementNetwork, error) {
	return only(id, errNoManagementNetwork, func() ([]*apiv1.ManagementNetwork, error) { return listManagementNetworks(ctx, q, orgID, id) })
}

func managementFacts(m *apiv1.ManagementNetwork) facts {
	f := facts{
		"network": m.GetSettings().GetCidr(), "address_space": m.GetAddressSpace().GetName(), "site": m.GetSite().GetName(),
		"logins": listOf(m.GetSettings().GetLoginIds()), "eyes": listOf(m.GetSettings().GetEyeIds()),
	}
	if m.GetSettings().GetReadV2CByItself() {
		f["v2c_by_itself"] = true
	}
	return f
}

// openingManagement is what somebody does who has to confirm who they are for it.
const openingManagement = "letting a login go to more devices by itself"

// ListManagementNetworks implements the service.
func (s infrastructureService) ListManagementNetworks(ctx context.Context, _ *connect.Request[apiv1.ListManagementNetworksRequest]) (*connect.Response[apiv1.ListManagementNetworksResponse], error) {
	list, err := listManagementNetworks(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	for _, m := range list {
		m.AskedOnceADay = m.GetAskedOnceADay() && s.cfg.ReadsGear // otherwise it still is, and nobody is told that it's changed
	}
	return connect.NewResponse(&apiv1.ListManagementNetworksResponse{Networks: list, ReadsGear: s.cfg.ReadsGear}), nil
}

// CreateManagementNetwork implements the service.
func (s infrastructureService) CreateManagementNetwork(ctx context.Context, req *connect.Request[apiv1.CreateManagementNetworkRequest]) (*connect.Response[apiv1.CreateManagementNetworkResponse], error) {
	m, err := s.saveManagementNetwork(ctx, "", "", req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CreateManagementNetworkResponse{Network: m}), nil
}

// UpdateManagementNetwork implements the service.
func (s infrastructureService) UpdateManagementNetwork(ctx context.Context, req *connect.Request[apiv1.UpdateManagementNetworkRequest]) (*connect.Response[apiv1.UpdateManagementNetworkResponse], error) {
	if req.Msg.GetManagementNetworkId() == "" {
		return nil, errNoManagementNetwork
	}
	m, err := s.saveManagementNetwork(ctx, req.Msg.GetManagementNetworkId(), req.Msg.GetRevision(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.UpdateManagementNetworkResponse{Network: m}), nil
}

// saveManagementNetwork adds one if id is empty, or changes it.
func (s infrastructureService) saveManagementNetwork(ctx context.Context, id, revision string, set *apiv1.ManagementNetworkSettings) (is *apiv1.ManagementNetwork, err error) {
	who := caller(ctx)
	m, err := checkManagementNetwork(set)
	if err != nil {
		return nil, err
	}
	isNew := id == ""
	if isNew {
		id = db.NewID()
	}
	entered := m
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		m = entered // place fills in its site and address space, and does so anew each time that this is tried
		var old *apiv1.ManagementNetwork
		if !isNew {
			if old, err = getManagementNetwork(ctx, tx, who.orgID, id); err != nil {
				return err
			}
			if err := unchanged(revision, old.GetRevision()); err != nil {
				return err
			}
		}
		if old.GetLeftAloneAt() != nil {
			return errLeftAlone
		}
		if err := m.place(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		// Panoptes made it because of gear that's set up by hand, and it goes by that. Whoever edits it makes it one like any other, also if
		// nothing of that is read any more. Then its login goes to all new gear there.
		// After a restore, it can also have a login from before the backup, or an eye that was replaced since. Whoever saves it means these.
		var byItself, outdated bool
		if !isNew {
			if err := tx.QueryRow(ctx, `UPDATE management_networks m SET by_itself = false, outdated_logins = '{}', outdated_eyes = '{}' FROM management_networks o WHERE m.org_id = $1 AND m.management_network_id = $2 AND o.org_id = m.org_id AND o.management_network_id = m.management_network_id RETURNING o.by_itself, o.outdated <> ''`, who.orgID, id).Scan(&byItself, &outdated); err != nil {
				return fmt.Errorf("reading who made a management network: %w", err)
			}
		}
		sends := m.sendsV2C && !old.GetSettings().GetReadV2CByItself()
		if err := s.asksIf(ctx, m.opens(old) || sends || byItself || outdated, openingManagement); err != nil {
			return err
		}
		if !isNew {
			if err := lockSwitches(ctx, tx, who.orgID); err != nil {
				return err
			}
			if _, err := giveBack(ctx, tx, who.orgID, id, &m, true); err != nil {
				return err
			}
		}
		if err := m.save(ctx, tx, who.orgID, id, m.opens(old) && !m.replaces(old), s.now()); err != nil {
			return err
		}
		if is, err = getManagementNetwork(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		// Those that ask there from now on, and those that did.
		if err := s.tellEyes(ctx, tx, who.orgID, append(slices.Clone(is.GetSettings().GetEyeIds()), old.GetSettings().GetEyeIds()...)...); err != nil {
			return err
		}
		if isNew {
			return s.record(ctx, tx, logged{"management_network.added", id, is.GetSettings().GetCidr(), compare(nil, managementFacts(is))})
		}
		return s.recordChange(ctx, tx, "management_network.changed", id, old.GetSettings().GetCidr(), managementFacts(old), managementFacts(is))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "saved a management network", "management_network", id, "new", isNew, "by", who.id)
	return is, nil
}

// startAsking is what somebody does who has to confirm who they are for it.
const startAsking = "having every address of a network asked"

// StartAskingManagementNetwork implements the service.
func (s infrastructureService) StartAskingManagementNetwork(ctx context.Context, req *connect.Request[apiv1.StartAskingManagementNetworkRequest]) (*connect.Response[apiv1.StartAskingManagementNetworkResponse], error) {
	who, id := caller(ctx), req.Msg.GetManagementNetworkId()
	resp := &apiv1.StartAskingManagementNetworkResponse{}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getManagementNetwork(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if old.GetLeftAloneAt() != nil {
			return errNetworkChanged
		}
		if old.GetAsks() {
			return refuse(connect.CodeFailedPrecondition, "the addresses of %s are asked already", old.GetSettings().GetCidr())
		}
		if _, err := tx.Exec(ctx, `UPDATE management_networks SET asks = true WHERE org_id = $1 AND management_network_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("having a management network asked: %w", err)
		}
		if err := s.tellEyes(ctx, tx, who.orgID, old.GetSettings().GetEyeIds()...); err != nil {
			return err
		}
		if resp.Network, err = getManagementNetwork(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"management_network.asked", id, old.GetSettings().GetCidr(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "the addresses of a management network are asked from now on", "management_network", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteManagementNetwork implements the service.
func (s infrastructureService) DeleteManagementNetwork(ctx context.Context, req *connect.Request[apiv1.DeleteManagementNetworkRequest]) (*connect.Response[apiv1.DeleteManagementNetworkResponse], error) {
	who, id := caller(ctx), req.Msg.GetManagementNetworkId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getManagementNetwork(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := lockSwitches(ctx, tx, who.orgID); err != nil {
			return err
		}
		hand, err := giveBack(ctx, tx, who.orgID, id, nil, true)
		if err != nil {
			return err
		}
		if hand {
			if err := pauseNetwork(ctx, tx, who.orgID, id, s.now()); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `DELETE FROM management_networks WHERE org_id = $1 AND management_network_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting a management network: %w", err)
		}
		if err := s.tellEyes(ctx, tx, who.orgID, old.GetSettings().GetEyeIds()...); err != nil {
			return err
		}
		if hand {
			return s.record(ctx, tx, logged{"management_network.left_alone", id, old.GetSettings().GetCidr(), nil})
		}
		return s.record(ctx, tx, logged{"management_network.deleted", id, old.GetSettings().GetCidr(), compare(managementFacts(old), nil)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted a management network", "management_network", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteManagementNetworkResponse{}), nil
}

// opensManagement reports whether addresses in a management network, or that of a device that's read, aren't excluded any
// more once one exclusion is another, or gone. Then logins can go there. For an exclusion that stays, now is what it is.
func opensManagement(ctx context.Context, tx pgx.Tx, orgID string, was, now *apiv1.Exclusion) (bool, error) {
	if now != nil && now.GetCidr() == was.GetCidr() && (now.GetAddressSpace() == nil || now.GetAddressSpace().GetId() == was.GetAddressSpace().GetId()) {
		return false, nil
	}
	if now != nil && (now.GetAddressSpace() == nil || was.GetAddressSpace() != nil && now.GetAddressSpace().GetId() == was.GetAddressSpace().GetId()) {
		a, aErr := netip.ParsePrefix(was.GetCidr())
		b, bErr := netip.ParsePrefix(now.GetCidr())
		if aErr == nil && bErr == nil && b.Bits() <= a.Bits() && b.Contains(a.Addr()) {
			return false, nil // it's larger
		}
	}
	var opens bool
	var space *string
	if a := was.GetAddressSpace(); a != nil {
		space = &a.Id
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM management_networks WHERE org_id = $1 AND ($2::text IS NULL OR address_space_id = $2) AND cidr && $3::cidr)
		OR EXISTS (SELECT 1 FROM infrastructure_devices WHERE org_id = $1 AND ($2::text IS NULL OR address_space_id = $2) AND address <<= $3::cidr AND poller_eye_id IS NOT NULL)
		OR EXISTS (SELECT 1 FROM single_approvals WHERE org_id = $1 AND ($2::text IS NULL OR address_space_id = $2) AND ip <<= $3::cidr AND NOT auth_failed)`, orgID, space, was.GetCidr()).Scan(&opens); err != nil {
		return false, fmt.Errorf("looking for management networks: %w", err)
	}
	return opens, nil
}
